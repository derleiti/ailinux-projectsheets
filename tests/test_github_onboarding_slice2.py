"""GitHub App onboarding Slice 2: paginated installation repo list,
explicit-selection import (private/org, idempotent, adoption without
overwriting name/goal), private mirror sync with the installation
token only in an env-config Authorization header, honest access-lost
states, flag-off 404/no columns. All GitHub API calls are mocked;
the RSA key and the mirror fixture repo are generated at test time.
No real secret is committed.
"""
import hashlib, http.client, io, json, os, subprocess, sys, tempfile
import threading, time, unittest, urllib.error
from http.server import HTTPServer
from urllib.parse import urlencode

sys.path.insert(0, "..")
import app
from app import Board, GithubAppError, SourceSyncError

STATE_SECRET = "test-state-secret-slice2"
WEBHOOK_SECRET = "test-webhook-secret-slice2"
TOKEN = "ghs_test_installation_token_slice2"
SESSION = "session-token-markus"
OTHER_SESSION = "session-token-someone"


def repo(repo_id, name, owner="derleiti", private=True, **over):
    data = {
        "id": repo_id, "name": name,
        "full_name": f"{owner}/{name}",
        "html_url": f"https://github.com/{owner}/{name}",
        "owner": {"login": owner},
        "private": private,
        "visibility": "private" if private else "public",
        "description": f"desc {name}", "language": "Python",
        "default_branch": "main", "archived": False, "fork": False,
        "open_issues_count": 2, "stargazers_count": 3,
        "forks_count": 1, "pushed_at": "2026-12-19T10:00:00Z",
    }
    data.update(over)
    return data


class Slice2Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.key_path = os.path.join(cls.tmp.name, "key.pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA",
             "-pkeyopt", "rsa_keygen_bits:2048", "-out", cls.key_path],
            check=True, capture_output=True)
        os.chmod(cls.key_path, 0o600)
        with open(cls.key_path) as fh:
            cls.private_key = fh.read()
        # Local git fixture standing in for the private repo remote
        # (test seam source_remote_override; production URL stays
        # the fixed https://github.com/<owner>/<repo>.git).
        cls.src = os.path.join(cls.tmp.name, "src")
        os.makedirs(cls.src)
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1",
                   HOME=cls.tmp.name)
        def git(*args):
            subprocess.run(["git", "-C", cls.src] + list(args),
                           check=True, capture_output=True, env=env)
        git("init", "-b", "main")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Test")
        with open(os.path.join(cls.src, "README.md"), "w") as fh:
            fh.write("# private fixture\n")
        git("add", ".")
        git("commit", "-m", "initial private commit")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def make_board(self, repos=None, **over):
        self.mirror_dir = tempfile.mkdtemp(dir=self.tmp.name)
        kwargs = dict(
            github_app_enabled=True, github_app_id="12345",
            github_app_slug="ailinux-projectsheets",
            github_app_private_key=self.private_key,
            github_app_webhook_secret=WEBHOOK_SECRET,
            github_app_state_secret=STATE_SECRET,
            mirror_dir=self.mirror_dir)
        kwargs.update(over)
        board = Board(**kwargs)
        self.repos = list(repos if repos is not None else [
            repo(101, "secret-one"),
            repo(102, "public-one", private=False),
            repo(103, "org-secret", owner="TwinWeave-AI",
                 language="Rust", archived=True, fork=True),
        ])
        self.api_calls = []
        self.api_error = None  # (path_substring, exception)

        def fake_api(method, path, bearer, body=None):
            self.api_calls.append((method, path, bearer, body))
            if self.api_error and self.api_error[0] in path:
                raise self.api_error[1]
            if path.endswith("/access_tokens"):
                return {"token": TOKEN, "expires_at": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ",
                    time.gmtime(time.time() + 3600))}
            if path.startswith("/installation/repositories"):
                page = int(path.rsplit("page=", 1)[1])
                batch = self.repos[(page - 1) * 100:page * 100]
                return {"total_count": len(self.repos),
                        "repositories": batch}
            installation_id = int(path.rsplit("/", 1)[1])
            return {"id": installation_id,
                    "account": {"login": "derleiti", "type": "User",
                                "id": 777},
                    "permissions": {"metadata": "read",
                                    "contents": "read"},
                    "repository_selection": "selected",
                    "suspended_at": None}
        board.github_app_api = fake_api
        return board

    def connect(self, board, user="markus", session=SESSION,
                installation_id=4242):
        state = board.github_state_create(user, session)
        return board.github_setup(user, session, installation_id, state)

    def db_text(self, board):
        parts = []
        tables = [r[0] for r in board.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            rows = board.db.execute(
                f"SELECT * FROM {table}").fetchall()
            parts.append(repr([tuple(r) for r in rows]))
        return "\n".join(parts)


class FlagOff(Slice2Base):
    def test_flag_off_no_columns_no_methods(self):
        board = Board()
        cols = {r[1] for r in board.db.execute(
            "PRAGMA table_info(projects)")}
        for col in ("github_owner", "github_visibility",
                    "github_installation_id", "github_access_state",
                    "github_synced_at"):
            self.assertNotIn(col, cols)
        tables = {r[0] for r in board.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertNotIn("github_installations", tables)
        for call in (
                lambda: board.github_list_installation_repositories(
                    "markus", 4242),
                lambda: board.github_import_installation_repositories(
                    "markus", 4242, [101])):
            with self.assertRaises(KeyError):
                call()


class RepoList(Slice2Base):
    def test_pagination_over_100_and_fields(self):
        repos = [repo(1000 + i, f"repo-{i:03d}") for i in range(250)]
        board = self.make_board(repos=repos)
        self.connect(board)
        listing = board.github_list_installation_repositories(
            "markus", 4242)
        self.assertEqual(250, listing["total"])
        pages = [c[1] for c in self.api_calls
                 if c[1].startswith("/installation/repositories")]
        self.assertEqual([
            "/installation/repositories?per_page=100&page=1",
            "/installation/repositories?per_page=100&page=2",
            "/installation/repositories?per_page=100&page=3"], pages)
        # installation token only as the API bearer
        self.assertTrue(all(
            c[2] == TOKEN for c in self.api_calls
            if c[1].startswith("/installation/")))
        first = listing["repositories"][0]
        self.assertEqual("private", first["visibility"])
        self.assertEqual("derleiti", first["owner"])
        self.assertEqual("Python", first["language"])
        self.assertEqual("main", first["default_branch"])
        self.assertIsNone(first["imported_project_id"])

    def test_foreign_and_inactive_installation(self):
        board = self.make_board()
        self.connect(board)
        with self.assertRaises(KeyError) as ctx:
            board.github_list_installation_repositories(
                "someone", 4242)
        self.assertIn("not_found", str(ctx.exception))
        with self.assertRaises(KeyError):
            board.github_import_installation_repositories(
                "someone", 4242, [101])
        board.github_disconnect("markus", 4242)
        with self.assertRaises(GithubAppError) as ctx:
            board.github_list_installation_repositories(
                "markus", 4242)
        self.assertIn("access lost", str(ctx.exception))

    def test_rate_limit_on_later_page_imports_nothing(self):
        repos = [repo(2000 + i, f"bulk-{i:03d}") for i in range(150)]
        board = self.make_board(repos=repos)
        self.connect(board)
        self.api_error = ("page=2", GithubAppError(
            "GitHub rate limit reached; nothing was imported or "
            "changed. Try again after 2026-12-19 20:00 UTC.",
            status=403, retry_after=600))
        with self.assertRaises(GithubAppError) as ctx:
            board.github_import_installation_repositories(
                "markus", 4242, [2000])
        self.assertIn("rate limit", str(ctx.exception))
        self.assertEqual(600, ctx.exception.retry_after)
        self.assertEqual(0, board.db.execute(
            "SELECT COUNT(*) FROM projects").fetchone()[0])

    def test_api_request_path_allowlist_and_rate_limit_headers(self):
        with self.assertRaises(GithubAppError):
            app._github_api_request("GET", "/user", "bearer")
        with self.assertRaises(GithubAppError):
            app._github_api_request(
                "GET", "/installation/repositories?per_page=1&page=1",
                "bearer")
        headers = {"X-RateLimit-Remaining": "0",
                   "X-RateLimit-Reset": str(int(time.time()) + 900)}
        error = urllib.error.HTTPError(
            "https://api.github.com/x", 403, "rate", headers,
            io.BytesIO(b"{}"))
        class FakeOpener:
            def open(self, req, timeout=None):
                raise error
        old = urllib.request.build_opener
        urllib.request.build_opener = lambda *a: FakeOpener()
        try:
            with self.assertRaises(GithubAppError) as ctx:
                app._github_api_request(
                    "GET",
                    "/installation/repositories?per_page=100&page=1",
                    TOKEN)
        finally:
            urllib.request.build_opener = old
        self.assertEqual(403, ctx.exception.status)
        self.assertGreater(ctx.exception.retry_after, 0)
        self.assertIn("rate limit", str(ctx.exception))
        self.assertNotIn(TOKEN, str(ctx.exception))


class Import(Slice2Base):
    def test_selected_only_idempotent_metadata_no_grants(self):
        board = self.make_board()
        self.connect(board)
        result = board.github_import_installation_repositories(
            "markus", 4242, [101, 103])
        self.assertEqual((2, 2, 0, 0), (result["total"],
                         result["created"], result["adopted"],
                         result["updated"]))
        names = [r[0] for r in board.db.execute(
            "SELECT name FROM projects ORDER BY id")]
        self.assertEqual(["secret-one", "org-secret"], names)
        row = board.db.execute(
            "SELECT github_repo_id,github_owner,github_visibility,"
            "github_installation_id,github_access_state,"
            "github_synced_at FROM projects WHERE name='org-secret'"
        ).fetchone()
        self.assertEqual((103, "TwinWeave-AI", "private", 4242, "ok"),
                         tuple(row)[:5])
        # F10: import is not a sync; synced_at stays NULL
        self.assertIsNone(row[5])
        entry = board.db.execute(
            "SELECT title,body FROM entries WHERE project_id="
            "(SELECT id FROM projects WHERE name='org-secret')"
        ).fetchone()
        self.assertIn("TwinWeave-AI/org-secret", entry[0])
        self.assertIn("Visibility: private", entry[1])
        self.assertIn("Installation account: derleiti (User)",
                      entry[1])
        # only the owner grant exists; import creates no AI grants
        grants = board.db.execute(
            "SELECT agent,role FROM grants").fetchall()
        self.assertEqual([("markus", "owner")] * 2,
                         [tuple(g) for g in grants])
        # owner edits name/goal; re-import must not overwrite
        pid = result["project_ids"][0]
        board.db.execute(
            "UPDATE projects SET name='My Secret',goal='mine' "
            "WHERE id=?", (pid,))
        board.db.commit()
        again = board.github_import_installation_repositories(
            "markus", 4242, [101, 103])
        self.assertEqual((0, 0, 2), (again["created"],
                         again["adopted"], again["updated"]))
        self.assertEqual(result["project_ids"],
                         again["project_ids"])
        self.assertEqual(2, board.db.execute(
            "SELECT COUNT(*) FROM projects").fetchone()[0])
        self.assertEqual(("My Secret", "mine"), tuple(board.db.execute(
            "SELECT name,goal FROM projects WHERE id=?",
            (pid,)).fetchone()))
        self.assertNotIn(TOKEN, self.db_text(board))

    def test_public_import_does_not_set_synced_at(self):
        # F10 (Mistral LOW): the public github_import() is not a
        # mirror sync and must not set github_synced_at. It stays
        # NULL after import, and a re-import after a real sync
        # (timestamp present) leaves that timestamp unchanged.
        board = self.make_board()
        board.github_fetcher = lambda username, page: (
            [repo(201, "pub-one", private=False)] if page == 1
            else [])
        result = board.github_import("markus", "derleiti")
        self.assertEqual(1, result["created"])
        pid = result["project_ids"][0]
        row = board.db.execute(
            "SELECT github_owner,github_visibility,github_synced_at "
            "FROM projects WHERE id=?", (pid,)).fetchone()
        self.assertEqual(("derleiti", "public"), tuple(row)[:2])
        self.assertIsNone(row[2])
        # Simulate the timestamp a real mirror sync would set.
        board.db.execute(
            "UPDATE projects SET github_synced_at=? WHERE id=?",
            (12345.0, pid))
        board.db.commit()
        again = board.github_import("markus", "derleiti")
        self.assertEqual(1, again["updated"])
        self.assertEqual(12345.0, board.db.execute(
            "SELECT github_synced_at FROM projects WHERE id=?",
            (pid,)).fetchone()[0])

    def test_adoption_skips_project_with_agent_grants(self):
        # Mistral F2: existing agent grants must not silently gain
        # access to private metadata/mirror via adoption.
        board = self.make_board()
        self.connect(board)
        manual_pid = board.create_project(
            "secret-one", "Handmade", "hand goal", "markus")
        board.grant("agent-x", manual_pid)
        result = board.github_import_installation_repositories(
            "markus", 4242, [101])
        self.assertEqual((1, 0), (result["created"],
                                   result["adopted"]))
        new_pid = result["project_ids"][0]
        self.assertNotEqual(manual_pid, new_pid)
        self.assertIsNone(board.db.execute(
            "SELECT github_repo_id FROM projects WHERE id=?",
            (manual_pid,)).fetchone()[0])
        self.assertEqual([], board.db.execute(
            "SELECT id FROM entries WHERE project_id=?",
            (manual_pid,)).fetchall())
        self.assertEqual([("markus", "owner")],
                         [tuple(g) for g in board.db.execute(
                             "SELECT agent,role FROM grants "
                             "WHERE project_id=?", (new_pid,))])
        # same via repo-id adoption of a public-imported project
        board.github_fetcher = lambda user, page: (
            [repo(102, "public-one", private=False)]
            if page == 1 else [])
        board.github_import("markus", "derleiti")
        pub_pid = board.db.execute(
            "SELECT id FROM projects WHERE github_repo_id=102"
        ).fetchone()[0]
        board.grant("agent-x", pub_pid)
        self.repos[1] = repo(102, "public-one", private=True)
        result = board.github_import_installation_repositories(
            "markus", 4242, [102])
        self.assertEqual((1, 0), (result["created"],
                                   result["adopted"]))
        self.assertNotEqual(pub_pid, result["project_ids"][0])
        self.assertIsNone(board.db.execute(
            "SELECT github_installation_id FROM projects "
            "WHERE id=?", (pub_pid,)).fetchone()[0])

    def test_adoption_manual_and_public_without_overwrite(self):
        board = self.make_board()
        self.connect(board)
        manual_pid = board.create_project(
            "secret-one", "Handmade", "hand goal", "markus")
        result = board.github_import_installation_repositories(
            "markus", 4242, [101])
        self.assertEqual([manual_pid], result["project_ids"])
        self.assertEqual(1, result["adopted"])
        self.assertEqual(("Handmade", "hand goal"),
                         tuple(board.db.execute(
                             "SELECT name,goal FROM projects "
                             "WHERE id=?", (manual_pid,)).fetchone()))
        # a repo that turns private after a public import is
        # adopted by repo id, name/goal kept, visibility follows
        board.github_fetcher = lambda user, page: (
            [repo(102, "public-one", private=False)]
            if page == 1 else [])
        board.github_import("markus", "derleiti")
        pub_pid = board.db.execute(
            "SELECT id FROM projects WHERE github_repo_id=102"
        ).fetchone()[0]
        board.db.execute(
            "UPDATE projects SET name='Renamed',goal='keep' "
            "WHERE id=?", (pub_pid,))
        board.db.commit()
        self.repos[1] = repo(102, "public-one", private=True)
        result = board.github_import_installation_repositories(
            "markus", 4242, [102])
        self.assertEqual([pub_pid], result["project_ids"])
        self.assertEqual(("Renamed", "keep", "private", 4242),
                         tuple(board.db.execute(
                             "SELECT name,goal,github_visibility,"
                             "github_installation_id FROM projects "
                             "WHERE id=?", (pub_pid,)).fetchone()))

    def test_empty_and_missing_selection_import_nothing(self):
        board = self.make_board()
        self.connect(board)
        with self.assertRaises(ValueError):
            board.github_import_installation_repositories(
                "markus", 4242, [])
        with self.assertRaises(GithubAppError) as ctx:
            board.github_import_installation_repositories(
                "markus", 4242, [101, 999999])
        self.assertIn("access lost", str(ctx.exception))
        self.assertEqual(0, board.db.execute(
            "SELECT COUNT(*) FROM projects").fetchone()[0])

    def test_private_metadata_not_without_grant(self):
        board = self.make_board()
        self.connect(board)
        pid = board.github_import_installation_repositories(
            "markus", 4242, [101])["project_ids"][0]
        self.assertEqual([], board.overview("agent-x")["projects"])
        with self.assertRaises(PermissionError):
            board.brief("agent-x", pid)
        with self.assertRaises(PermissionError):
            board.source_status("agent-x", pid)
        board.grant("agent-x", pid)
        status = board.source_status("agent-x", pid)
        self.assertEqual("private", status["github_visibility"])
        self.assertEqual("ok", status["github_access_state"])


class PrivateMirror(Slice2Base):
    def setUp(self):
        self.board = self.make_board()
        self.connect(self.board)
        self.pid = self.board.github_import_installation_repositories(
            "markus", 4242, [101])["project_ids"][0]
        self.board.source_remote_override = lambda o, r: self.src
        self.git_calls = []
        real_env = self.board._git_env
        def delegating(args, label, timeout, env=None):
            self.git_calls.append((list(args), label, dict(env or {})))
            proc = subprocess.run(
                args, capture_output=True, timeout=timeout,
                env=env or real_env())
            if proc.returncode != 0:
                raise SourceSyncError(
                    f"git {label} failed: "
                    + proc.stderr.decode("utf-8", "replace")[-200:])
            return proc.stdout
        self.board.git_runner = delegating

    def test_token_only_in_env_header_clone_and_fetch(self):
        status = self.board.web_source_sync("markus", self.pid)
        self.assertTrue(status["synced"])
        self.assertEqual("private", status["github_visibility"])
        self.assertEqual("ok", status["github_access_state"])
        # second sync exercises fetch
        self.board.web_source_sync("markus", self.pid)
        labels = [c[1] for c in self.git_calls]
        self.assertIn("clone", labels)
        self.assertIn("fetch", labels)
        for args, label, env in self.git_calls:
            self.assertNotIn(TOKEN, " ".join(args), (label, args))
            self.assertNotIn("extraHeader", " ".join(args))
        authed = [c for c in self.git_calls
                  if c[1] in ("clone", "fetch")]
        self.assertEqual(2, len(authed))
        for args, label, env in authed:
            self.assertEqual(
                "http.https://github.com/.extraHeader",
                env.get("GIT_CONFIG_KEY_0"))
            self.assertEqual("Authorization: Bearer " + TOKEN,
                             env.get("GIT_CONFIG_VALUE_0"))
            self.assertEqual("false",
                             env.get("GIT_CONFIG_VALUE_1"))
        with open(os.path.join(
                self.mirror_dir, f"{self.pid}.git", "config")) as fh:
            config = fh.read()
        self.assertNotIn(TOKEN, config)
        self.assertNotIn("extraHeader", config)
        self.assertNotIn(TOKEN, self.db_text(self.board))
        tree = self.board.source_tree("markus", self.pid, "")
        self.assertIn("README.md",
                      [e["name"] for e in tree["entries"]])

    def test_revoked_selection_access_lost_old_mirror_readable(self):
        self.board.web_source_sync("markus", self.pid)
        self.repos = [r for r in self.repos if r["id"] != 101]
        with self.assertRaises(SourceSyncError) as ctx:
            self.board.web_source_sync("markus", self.pid)
        self.assertIn("GitHub access lost", str(ctx.exception))
        status = self.board.source_status("markus", self.pid)
        self.assertTrue(status["synced"])  # old mirror kept
        self.assertEqual("lost", status["github_access_state"])
        self.assertIn("access lost", status["error"])
        tree = self.board.source_tree("markus", self.pid, "")
        self.assertIn("README.md",
                      [e["name"] for e in tree["entries"]])
        self.assertNotIn(TOKEN, self.db_text(self.board))

    def test_disconnected_and_rate_limit_sync(self):
        self.board.web_source_sync("markus", self.pid)
        self.api_error = ("/installation/repositories",
                          GithubAppError(
                              "GitHub rate limit reached; nothing "
                              "was imported or changed.",
                              status=403, retry_after=60))
        with self.assertRaises(SourceSyncError) as ctx:
            self.board.web_source_sync("markus", self.pid)
        self.assertIn("rate limit", str(ctx.exception))
        # rate limit is not access loss
        self.assertEqual("ok", self.board.source_status(
            "markus", self.pid)["github_access_state"])
        self.api_error = None
        self.board.github_disconnect("markus", 4242)
        self.assertEqual("lost", self.board.source_status(
            "markus", self.pid)["github_access_state"])
        with self.assertRaises(SourceSyncError) as ctx:
            self.board.web_source_sync("markus", self.pid)
        self.assertIn("access lost", str(ctx.exception))
        self.assertTrue(self.board.source_status(
            "markus", self.pid)["synced"])


class HttpRoutes(Slice2Base):
    def setUp(self):
        self.old = app.BOARD
        self.board = self.make_board()
        app.BOARD = self.board
        self.connect(self.board)
        for token, user in ((SESSION, "markus"),
                            (OTHER_SESSION, "someone")):
            self.board.db.execute(
                "INSERT INTO web_sessions(session_hash,user_login,"
                "created_at,expires_at,revoked) VALUES(?,?,?,?,0)",
                (hashlib.sha256(token.encode()).hexdigest(), user,
                 time.time(), time.time() + 3600))
        self.board.db.commit()
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        app.BOARD = self.old

    def request(self, method, path, body=None, cookie=SESSION):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        headers = {}
        if cookie:
            headers["Cookie"] = "ps_session=" + cookie
        if isinstance(body, dict):
            body = urlencode(body, doseq=True)
            headers["Content-Type"] = \
                "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode()
        result = (resp.status, dict(resp.getheaders()), data)
        conn.close()
        return result

    def test_selection_search_import_flow(self):
        csrf = self.board.web_csrf_token(SESSION)
        status, _, page = self.request("GET", "/github")
        self.assertEqual(200, status)
        self.assertIn('action="/github/repositories"', page)
        self.assertNotIn("secret-one", page)  # not loaded yet
        # CSRF required
        status, _, _ = self.request(
            "POST", "/github/repositories",
            body={"installation_id": "4242"})
        self.assertEqual(403, status)
        # selection list with search filter
        status, _, page = self.request(
            "POST", "/github/repositories",
            body={"installation_id": "4242", "csrf_token": csrf,
                  "q": "org"})
        self.assertEqual(200, status)
        self.assertIn("TwinWeave-AI/org-secret", page)
        self.assertIn('type="checkbox" name="repo_ids" '
                      'value="103"', page)
        self.assertIn("private", page)
        self.assertIn("archived", page)
        self.assertIn("fork", page)
        self.assertIn("Rust", page)
        self.assertIn("default branch main", page)
        self.assertNotIn("secret-one", page)
        self.assertNotIn(TOKEN, page)
        # import only the checked repo
        status, headers, _ = self.request(
            "POST", "/github/import",
            body={"installation_id": "4242", "csrf_token": csrf,
                  "repo_ids": ["103"]})
        self.assertEqual(303, status)
        self.assertIn("Imported+1+selected", headers["Location"])
        self.assertNotIn("org-secret", headers["Location"])
        names = [r[0] for r in self.board.db.execute(
            "SELECT name FROM projects")]
        self.assertEqual(["org-secret"], names)
        # foreign user: not_found, no repo names leaked
        other_csrf = self.board.web_csrf_token(OTHER_SESSION)
        status, _, body = self.request(
            "POST", "/github/repositories",
            body={"installation_id": "4242",
                  "csrf_token": other_csrf},
            cookie=OTHER_SESSION)
        self.assertEqual(404, status)
        self.assertIn("not_found", body)
        self.assertNotIn("org-secret", body)

    def test_flag_off_routes_404(self):
        self.board.github_app_enabled = False
        csrf = self.board.web_csrf_token(SESSION)
        for path in ("/github/repositories", "/github/import"):
            status, _, _ = self.request(
                "POST", path,
                body={"installation_id": "4242", "csrf_token": csrf,
                      "repo_ids": ["101"]})
            self.assertEqual(404, status, path)


if __name__ == "__main__":
    unittest.main()
