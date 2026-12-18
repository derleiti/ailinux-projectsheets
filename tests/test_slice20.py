"""Slice 20: sourcecode rubric, read-only mirror + browser.

Markus 2026-12-18 13:05 CET: import the full source code of the
projects into a ProjectSheets sourcecode section. Architecture:
Git stays the truth, a bare mirror per project lives server-side,
the board DB stores only sync status. Owner syncs by click, agents
with a grant read via source_status/source_tree/source_file.
Editing (branch/PR), tests and deploy gates are later slices.
Fixture repos are local; no network.
"""
import http.client, os, subprocess, sys, tempfile, threading, time
import unittest
from http.server import HTTPServer
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app
from app import Board, BASE_URL, sign_wordpress_assertion

SECRET = "slice20-test-secret"


def git(cwd, *args):
    subprocess.run(["git", "-C", cwd] + list(args), check=True,
                   capture_output=True)


def make_repo(path):
    os.makedirs(path)
    subprocess.run(["git", "init", "-q", "-b", "main", path],
                   check=True, capture_output=True)
    git(path, "config", "user.email", "t@example.invalid")
    git(path, "config", "user.name", "Test")
    with open(os.path.join(path, "README.md"), "w") as f:
        f.write("# Demo\nHello source.\n")
    os.makedirs(os.path.join(path, "src"))
    with open(os.path.join(path, "src", "main.py"), "w") as f:
        f.write("print('hi')\nprint('bye')\n")
    with open(os.path.join(path, "bin.dat"), "wb") as f:
        f.write(b"\x00\x01\x02binary")
    with open(os.path.join(path, "big.txt"), "w") as f:
        f.write("x" * 300000)
    os.symlink("/etc/passwd", os.path.join(path, "link"))
    git(path, "add", "-A")
    git(path, "commit", "-qm", "initial commit")
    return path


class Slice20Mirror(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src = make_repo(os.path.join(self.tmp.name, "src"))
        self.b = Board(mirror_dir=os.path.join(self.tmp.name, "mirrors"))
        self.pid = self.b.create_project(
            "demo", "demo", "", "markus")
        self.b.db.execute(
            "UPDATE projects SET github_url=?,github_repo_id=42 "
            "WHERE id=?", ("https://github.com/derleiti/demo", self.pid))
        self.b.db.execute(
            "INSERT INTO grants(agent,project_id,role) VALUES(?,?,?)",
            ("nova", self.pid, "agent"))
        self.b.db.commit()
        self.b.source_remote_override = lambda owner, repo: self.src

    def tearDown(self):
        self.tmp.cleanup()

    def test_sync_status_tree_file_readme(self):
        before = self.b.source_status("nova", self.pid)
        self.assertFalse(before["synced"])
        self.assertEqual("never", before["status"])
        self.assertEqual("derleiti/demo", before["repository"])
        with self.assertRaises(app.SourceSyncError):
            self.b.source_tree("nova", self.pid)
        status = self.b.web_source_sync("markus", self.pid)
        self.assertTrue(status["synced"])
        self.assertEqual("main", status["branch"])
        self.assertEqual(40, len(status["commit"]))
        self.assertEqual("initial commit", status["commit_subject"])
        self.assertEqual("README.md", status["readme_path"])
        tree = self.b.source_tree("nova", self.pid)
        names = {e["name"]: e["kind"] for e in tree["entries"]}
        self.assertEqual("dir", names["src"])
        self.assertEqual("file", names["README.md"])
        self.assertEqual("symlink", names["link"])
        sub = self.b.source_tree("nova", self.pid, "src")
        self.assertEqual(["src/main.py"],
                         [e["name"] for e in sub["entries"]])
        page = self.b.source_tree("nova", self.pid, "", limit=2)
        self.assertTrue(page["truncated"])
        self.assertEqual(2, len(page["entries"]))
        f = self.b.source_file("nova", self.pid, "src/main.py")
        self.assertIn("print('hi')", f["content"])
        readme = self.b.web_source_readme("markus", self.pid)
        self.assertIn("Hello source.", readme["content"])
        # MCP dispatch + annotations
        via = app.tool_dispatch(self.b, "nova", "source_status",
                                {"project_id": self.pid})
        self.assertTrue(via["synced"])
        tools = {t["name"]: t for t in app.mcp_tools_list()}
        self.assertEqual(44, len(tools))
        for name in ("source_status", "source_tree", "source_file"):
            self.assertTrue(
                tools[name]["annotations"]["readOnlyHint"], name)
        # audit recorded
        actions = [r[0] for r in self.b.db.execute(
            "SELECT action FROM audit WHERE project_id=?", (self.pid,))]
        self.assertIn("source_sync", actions)

    def test_resync_picks_up_new_commit(self):
        first = self.b.web_source_sync("markus", self.pid)
        with open(os.path.join(self.src, "src", "main.py"), "a") as f:
            f.write("print('new')\n")
        git(self.src, "add", "-A")
        git(self.src, "commit", "-qm", "second")
        second = self.b.web_source_sync("markus", self.pid)
        self.assertNotEqual(first["commit"], second["commit"])
        self.assertIn("new", self.b.source_file(
            "nova", self.pid, "src/main.py")["content"])

    def test_isolation_foreign_agent_and_owner(self):
        self.b.web_source_sync("markus", self.pid)
        with self.assertRaises(PermissionError):
            self.b.source_status("mallory", self.pid)
        with self.assertRaises(PermissionError):
            self.b.source_file("mallory", self.pid, "README.md")
        with self.assertRaises(PermissionError):
            self.b.web_source_sync("mallory", self.pid)
        with self.assertRaises(PermissionError):
            self.b.web_source_tree("mallory", self.pid)
        anon = app.web_ui(self.b).decode()
        self.assertNotIn("demo", anon)
        self.assertNotIn("Source code", anon)
        owner = app.web_ui(self.b, user="markus", csrf="x").decode()
        self.assertIn("Source code", owner)
        self.assertIn("Browse source code", owner)
        self.assertIn("Hello source.", owner)

    def test_path_traversal_and_kinds(self):
        self.b.web_source_sync("markus", self.pid)
        for bad in ("../etc/passwd", "/etc/passwd", ".git/config",
                    "src//main.py", "src/./main.py", "src\\main.py",
                    "src/", ""):
            with self.assertRaises((ValueError, app.SourceSyncError),
                                   msg=bad):
                self.b.source_file("nova", self.pid, bad)
        with self.assertRaises(ValueError):
            self.b.source_file("nova", self.pid, "src")  # directory
        with self.assertRaises(ValueError):
            self.b.source_tree("nova", self.pid, "README.md")  # file
        with self.assertRaises(ValueError):
            self.b.source_file("nova", self.pid, "nope.txt")
        link = self.b.source_file("nova", self.pid, "link")
        self.assertEqual("symlink", link["kind"])
        self.assertEqual("/etc/passwd", link["content"])  # not followed
        binary = self.b.source_file("nova", self.pid, "bin.dat")
        self.assertTrue(binary["binary"])
        self.assertIsNone(binary["content"])
        big = self.b.source_file("nova", self.pid, "big.txt")
        self.assertTrue(big["too_large"])
        self.assertIsNone(big["content"])
        self.assertEqual(300000, big["size"])

    def test_no_github_metadata_and_url_manipulation(self):
        pid2 = self.b.create_project("plain", "plain", "", "markus")
        with self.assertRaises(app.SourceSyncError):
            self.b.web_source_sync("markus", pid2)
        for bad in ("http://github.com/derleiti/demo",
                    "https://evil.example/derleiti/demo",
                    "https://github.com/derleiti/demo/extra",
                    "https://user@github.com/derleiti/demo",
                    "https://github.com/derleiti/demo?x=1",
                    "https://github.com/-bad/demo",
                    "https://github.com/derleiti/..",
                    "git@github.com:derleiti/demo.git", ""):
            self.assertIsNone(app.parse_github_repo(bad), bad)
            self.b.db.execute(
                "UPDATE projects SET github_url=? WHERE id=?",
                (bad, self.pid))
            self.b.db.commit()
            with self.assertRaises(app.SourceSyncError, msg=bad):
                self.b.web_source_sync("markus", self.pid)
        self.assertFalse(os.path.exists(self.b._mirror_path(self.pid)))
        self.assertEqual(
            "https://github.com/derleiti/demo.git",
            app.source_clone_url("derleiti", "demo"))

    def test_git_failure_keeps_old_mirror(self):
        first = self.b.web_source_sync("markus", self.pid)

        def failing(args, label, timeout):
            if label == "fetch":
                raise app.SourceSyncError("git fetch failed: boom")
            proc = subprocess.run(args, capture_output=True,
                                  timeout=timeout)
            if proc.returncode != 0:
                raise app.SourceSyncError("git failed")
            return proc.stdout
        self.b.git_runner = failing
        with self.assertRaises(app.SourceSyncError):
            self.b.web_source_sync("markus", self.pid)
        self.b.git_runner = None
        status = self.b.source_status("nova", self.pid)
        self.assertEqual("error", status["status"])
        self.assertEqual(first["commit"], status["commit"])
        # old mirror still readable at the old commit
        tree = self.b.source_tree("nova", self.pid)
        self.assertIn("README.md",
                      [e["name"] for e in tree["entries"]])
        again = self.b.web_source_sync("markus", self.pid)
        self.assertTrue(again["synced"])
        self.assertEqual(first["commit"], again["commit"])


class Slice20Http(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src = make_repo(os.path.join(self.tmp.name, "src"))
        self.board = Board(
            wordpress_proof_secret=SECRET,
            mirror_dir=os.path.join(self.tmp.name, "mirrors"))
        self.pid = self.board.create_project("demo", "demo", "", "markus")
        self.board.db.execute(
            "UPDATE projects SET github_url=? WHERE id=?",
            ("https://github.com/derleiti/demo", self.pid))
        self.board.db.commit()
        self.board.source_remote_override = lambda o, r: self.src
        self.old = app.BOARD
        app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.form = {"Content-Type": "application/x-www-form-urlencoded"}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        app.BOARD = self.old
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r.status, dict(r.getheaders()), data

    def login_cookie(self, user="markus", sub_id=1):
        start = self.board.web_login_start()
        now = int(time.time())
        payload = {"iss": "https://ailinux.me",
                   "site": "https://ailinux.me", "aud": BASE_URL,
                   "purpose": "projectsheets_web_login",
                   "request_id": start["challenge"],
                   "decision": "approve", "sub": user,
                   "sub_id": sub_id, "is_admin": True,
                   "roles": ["administrator"], "iat": now,
                   "exp": now + 300,
                   "nonce": "nonce-slice20-" + str(time.time_ns())}
        result = self.board.web_login_complete(
            start["challenge"], start["csrf_token"],
            {"assertion": sign_wordpress_assertion(payload, SECRET)})
        return result["session_token"]

    def test_sync_and_browse_routes(self):
        # anonymous: sync 401, browse redirects to login, no content
        body = urlencode({"project_id": self.pid, "csrf_token": "x"})
        status, _, _ = self.req("POST", "/web/source/sync", body,
                                self.form)
        self.assertEqual(401, status)
        status, hdrs, data = self.req(
            "GET", f"/web/source?project_id={self.pid}")
        self.assertEqual(303, status)
        self.assertEqual("/login", hdrs["Location"])
        self.assertNotIn(b"README", data)
        token = self.login_cookie()
        hdrs = dict(self.form)
        hdrs["Cookie"] = f"ps_session={token}"
        # wrong CSRF
        status, _, _ = self.req("POST", "/web/source/sync", body, hdrs)
        self.assertEqual(403, status)
        self.assertFalse(
            self.board.web_source_status("markus", self.pid)["synced"])
        # correct CSRF syncs
        body = urlencode({
            "project_id": self.pid,
            "csrf_token": self.board.web_csrf_token(token)})
        status, hdrs_out, _ = self.req("POST", "/web/source/sync",
                                       body, hdrs)
        self.assertEqual(303, status)
        self.assertIn("Source+mirror+synced", hdrs_out["Location"])
        # browse tree and file with line numbers
        status, _, data = self.req(
            "GET", f"/web/source?project_id={self.pid}", headers=hdrs)
        self.assertEqual(200, status)
        self.assertIn(b"README.md", data)
        self.assertIn(b"src/", data)
        status, _, data = self.req(
            "GET", f"/web/source?project_id={self.pid}&path=src%2Fmain.py",
            headers=hdrs)
        self.assertEqual(200, status)
        self.assertIn(b"print(&#x27;hi&#x27;)", data)
        # traversal via route is a browser error, no file content
        status, _, data = self.req(
            "GET",
            f"/web/source?project_id={self.pid}&path=..%2F..%2Fetc%2Fpasswd",
            headers=hdrs)
        self.assertEqual(400, status)
        self.assertNotIn(b"root:", data)
        # foreign owner cannot browse
        other = self.login_cookie(user="mallory", sub_id=2)
        hdrs2 = {"Cookie": f"ps_session={other}"}
        status, _, data = self.req(
            "GET", f"/web/source?project_id={self.pid}", headers=hdrs2)
        self.assertEqual(403, status)
        self.assertNotIn(b"README", data)


if __name__ == "__main__":
    unittest.main()
