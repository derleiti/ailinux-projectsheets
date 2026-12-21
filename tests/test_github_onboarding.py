"""GitHub App onboarding Slice 1: dark flag, signed state, verified
setup, local disconnect, dark webhook, RAM-only token service.

All GitHub API calls are mocked; the RSA key is generated in a temp
dir at test time. No real secret is committed.
"""
import base64, hashlib, hmac, http.client, json, os, shutil, subprocess
import sys, tempfile, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import urlencode

sys.path.insert(0, "..")
import app
from app import Board, GithubAppConfigError, web_ui

STATE_SECRET = "test-state-secret-value"
WEBHOOK_SECRET = "test-webhook-secret-value"
INSTALLATION_TOKEN = "installation-token-test-value"
SESSION = "session-token-markus"
OTHER_SESSION = "session-token-someone"


def b64url_decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class GithubBoardBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.key_path = os.path.join(cls.tmp.name, "key.pem")
        cls.pub_path = os.path.join(cls.tmp.name, "key.pub.pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA",
             "-pkeyopt", "rsa_keygen_bits:2048", "-out", cls.key_path],
            check=True, capture_output=True)
        os.chmod(cls.key_path, 0o600)
        subprocess.run(
            ["openssl", "rsa", "-in", cls.key_path, "-pubout",
             "-out", cls.pub_path], check=True, capture_output=True)
        with open(cls.key_path) as fh:
            cls.private_key = fh.read()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def make_board(self, **over):
        kwargs = dict(
            github_app_enabled=True, github_app_id="12345",
            github_app_slug="ailinux-projectsheets",
            github_app_private_key=self.private_key,
            github_app_webhook_secret=WEBHOOK_SECRET,
            github_app_state_secret=STATE_SECRET)
        kwargs.update(over)
        board = Board(**kwargs)
        self.api_calls = []
        self.token_counter = [0]

        def fake_api(method, path, bearer, body=None):
            self.api_calls.append((method, path, bearer, body))
            if path.endswith("/access_tokens"):
                self.token_counter[0] += 1
                return {"token": INSTALLATION_TOKEN + "-"
                        + str(self.token_counter[0]),
                        "expires_at": time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ",
                            time.gmtime(time.time() + 3600))}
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
        return board.github_setup(user, session, installation_id, state,
                                  is_admin=True)

    def db_text(self, board):
        parts = []
        for table in ("github_installations", "audit", "grants"):
            try:
                rows = board.db.execute(
                    f"SELECT * FROM {table}").fetchall()
            except Exception:
                continue
            parts.append(repr([tuple(r) for r in rows]))
        return "\n".join(parts)


class FlagOff(GithubBoardBase):
    def test_flag_off_no_routes_no_table_no_ui(self):
        board = Board()  # flag default off, no config
        self.assertFalse(board.github_app_enabled)
        tables = {r[0] for r in board.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertNotIn("github_installations", tables)
        page = web_ui(board, user="markus", csrf="x").decode()
        self.assertNotIn('href="/github"', page)
        with self.assertRaises(KeyError):
            board.github_list_installations("markus")

    def test_flag_on_without_secret_is_honest_config_error(self):
        board = Board(github_app_enabled=True, github_app_id="1",
                      github_app_slug="ailinux-projectsheets",
                      github_app_private_key=self.private_key,
                      github_app_state_secret="")
        with self.assertRaises(GithubAppConfigError) as ctx:
            board.github_require_configured()
        self.assertIn("PROJECTSHEETS_GITHUB_APP_STATE_SECRET",
                      str(ctx.exception))
        with self.assertRaises(GithubAppConfigError):
            board.github_state_create("markus", SESSION)


class StateAndSetup(GithubBoardBase):
    def test_state_tampered_expired_foreign(self):
        board = self.make_board()
        now = int(time.time())
        state = board.github_state_create("markus", SESSION, now=now)
        board.github_state_verify(state, "markus", SESSION, now=now)
        tampered = state[:-2] + ("aa" if not state.endswith("aa")
                                 else "bb")
        for bad_state, user, session, at in (
                (tampered, "markus", SESSION, now),
                (state, "markus", SESSION, now + 601),
                (state, "markus", OTHER_SESSION, now),
                (state, "someone", SESSION, now),
                ("", "markus", SESSION, now),
                ("not-a-state", "markus", SESSION, now)):
            with self.assertRaises(PermissionError,
                                   msg=(bad_state, user, at)):
                board.github_state_verify(bad_state, user, session,
                                          now=at)

    def test_forged_installation_without_state_never_stored(self):
        board = self.make_board()
        for state in ("", "forged.state"):
            with self.assertRaises(PermissionError):
                board.github_setup("markus", SESSION, 9999, state,
                                   is_admin=True)
        self.assertEqual([], board.github_list_installations("markus"))
        self.assertEqual([], self.api_calls)  # state checked first

    def test_setup_verifies_and_stores_no_grants_no_secrets(self):
        board = self.make_board()
        result = self.connect(board)
        self.assertEqual("derleiti", result["account_login"])
        self.assertEqual("User", result["account_type"])
        self.assertEqual("active", result["status"])
        self.assertEqual({"metadata": "read", "contents": "read"},
                         result["permissions"])
        # verified via App JWT, not via any user token
        method, path, bearer, _ = self.api_calls[0]
        self.assertEqual(("GET", "/app/installations/4242"),
                         (method, path))
        self.assertEqual(3, len(bearer.split(".")))
        # connecting creates no grants and imports nothing
        self.assertEqual(0, board.db.execute(
            "SELECT COUNT(*) FROM grants").fetchone()[0])
        self.assertEqual(0, board.db.execute(
            "SELECT COUNT(*) FROM projects").fetchone()[0])
        text = self.db_text(board)
        for secret in (STATE_SECRET, WEBHOOK_SECRET,
                       INSTALLATION_TOKEN, self.private_key.strip()):
            self.assertNotIn(secret, text)
        self.assertIn("github_installation_connected", text)

    def test_setup_rejects_write_permissions(self):
        board = self.make_board()
        board.github_app_api = lambda m, p, b, body=None: {
            "id": 4242,
            "account": {"login": "derleiti", "type": "User", "id": 7},
            "permissions": {"metadata": "read", "contents": "write"},
            "repository_selection": "selected"}
        state = board.github_state_create("markus", SESSION)
        with self.assertRaises(ValueError):
            board.github_setup("markus", SESSION, 4242, state,
                               is_admin=True)
        self.assertEqual([], board.github_list_installations("markus"))

    def test_other_user_cannot_steal_or_disconnect(self):
        board = self.make_board()
        self.connect(board)
        # same installation, other user with own valid state: not_found
        state = board.github_state_create("someone", OTHER_SESSION)
        with self.assertRaises(KeyError) as ctx:
            board.github_setup("someone", OTHER_SESSION, 4242, state)
        self.assertIn("not_found", str(ctx.exception))
        self.assertEqual([], board.github_list_installations("someone"))
        with self.assertRaises(KeyError) as ctx:
            board.github_disconnect("someone", 4242)
        self.assertIn("not_found", str(ctx.exception))
        with self.assertRaises(KeyError):
            board.github_installation_token("someone", 4242)
        row = board.github_list_installations("markus")[0]
        self.assertEqual("active", row["status"])
        # own disconnect: local only, status flips, audit written
        result = board.github_disconnect("markus", 4242)
        self.assertEqual("disconnected", result["status"])
        self.assertIn("github_installation_disconnected",
                      self.db_text(board))
        with self.assertRaises(KeyError):
            board.github_installation_token("markus", 4242)


class TokenService(GithubBoardBase):
    def test_jwt_claims_window_and_rs256_signature(self):
        board = self.make_board()
        now = int(time.time())
        token = board.github_app_jwt(now=now)
        header_b64, payload_b64, signature_b64 = token.split(".")
        header = json.loads(b64url_decode(header_b64))
        payload = json.loads(b64url_decode(payload_b64))
        self.assertEqual({"alg": "RS256", "typ": "JWT"}, header)
        self.assertEqual("12345", payload["iss"])
        self.assertEqual(now - 60, payload["iat"])
        self.assertEqual(now + 540, payload["exp"])
        self.assertEqual(600, payload["exp"] - payload["iat"])
        # verify RS256 with openssl + generated public key
        sig_path = os.path.join(self.tmp.name, "sig.bin")
        with open(sig_path, "wb") as fh:
            fh.write(b64url_decode(signature_b64))
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", self.pub_path,
             "-signature", sig_path],
            input=(header_b64 + "." + payload_b64).encode(),
            capture_output=True)
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertIn(b"Verified OK", proc.stdout)

    def test_rs256_openssl_fallback_and_key_file_mode(self):
        signature = app._github_rs256_sign(
            b"signing.input", private_key_path=self.key_path,
            _force_openssl=True)
        self.assertTrue(signature)
        loose = os.path.join(self.tmp.name, "loose.pem")
        shutil.copy(self.key_path, loose)
        os.chmod(loose, 0o644)
        with self.assertRaises(GithubAppConfigError):
            app._github_rs256_sign(b"x", private_key_path=loose)

    def test_installation_token_ram_cache_and_refresh(self):
        board = self.make_board()
        self.connect(board)
        first = board.github_installation_token("markus", 4242)
        second = board.github_installation_token("markus", 4242)
        self.assertEqual(first, second)
        token_calls = [c for c in self.api_calls
                       if c[1].endswith("/access_tokens")]
        self.assertEqual(1, len(token_calls))  # cached
        self.assertEqual(
            ("POST", "/app/installations/4242/access_tokens"),
            token_calls[0][:2])
        # near expiry (within refresh skew) -> fresh token fetched
        third = board.github_installation_token(
            "markus", 4242, now=time.time() + 3600)
        self.assertNotEqual(first, third)
        self.assertNotIn(first, self.db_text(board))
        self.assertNotIn(third, self.db_text(board))


class Webhook(GithubBoardBase):
    def sign(self, body, secret=WEBHOOK_SECRET):
        return "sha256=" + hmac.new(
            secret.encode(), body, hashlib.sha256).hexdigest()

    def test_webhook_signature_dark(self):
        board = self.make_board()
        body = b'{"action":"created"}'
        self.assertTrue(board.github_webhook_verify(
            body, self.sign(body)))
        for bad in (self.sign(body, "wrong"), "", "sha1=abc",
                    self.sign(b"other")):
            with self.assertRaises(PermissionError):
                board.github_webhook_verify(body, bad)


class HttpRoutes(GithubBoardBase):
    def setUp(self):
        self.old = app.BOARD
        self.board = self.make_board()
        app.BOARD = self.board
        for token, user, is_admin in ((SESSION, "markus", 1),
                                      (OTHER_SESSION, "someone", 0)):
            self.board.db.execute(
                "INSERT INTO web_sessions(session_hash,user_login,"
                "created_at,expires_at,revoked,is_admin) "
                "VALUES(?,?,?,?,0,?)",
                (hashlib.sha256(token.encode()).hexdigest(), user,
                 time.time(), time.time() + 3600, is_admin))
        self.board.db.commit()
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        app.BOARD = self.old

    def request(self, method, path, body=None, cookie=SESSION,
                headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        all_headers = dict(headers or {})
        if cookie:
            all_headers["Cookie"] = "ps_session=" + cookie
        if isinstance(body, dict):
            body = urlencode(body)
            all_headers["Content-Type"] = \
                "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=all_headers)
        resp = conn.getresponse()
        data = resp.read().decode()
        result = (resp.status, dict(resp.getheaders()), data)
        conn.close()
        return result

    def test_flag_off_routes_404(self):
        self.board.github_app_enabled = False
        for method, path in (("GET", "/github"),
                             ("GET", "/github/connect"),
                             ("GET", "/github/setup?installation_id=1"),
                             ("POST", "/github/disconnect"),
                             ("POST", "/github/webhook")):
            status, _, _ = self.request(method, path, body={})
            self.assertEqual(404, status, (method, path))

    def test_connect_setup_overview_disconnect_flow(self):
        status, headers, _ = self.request("GET", "/github/connect")
        self.assertEqual(303, status)
        location = headers["Location"]
        self.assertTrue(location.startswith(
            "https://github.com/apps/ailinux-projectsheets/"
            "installations/new?state="), location)
        state = location.split("state=", 1)[1]
        self.board.github_state_verify(state, "markus", SESSION)
        # forged setup without state: rejected, nothing stored
        status, _, _ = self.request(
            "GET", "/github/setup?installation_id=9999")
        self.assertEqual(403, status)
        self.assertEqual([], self.board.github_list_installations(
            "markus"))
        # real setup redirect
        status, headers, _ = self.request(
            "GET", "/github/setup?installation_id=4242&state=" + state)
        self.assertEqual(303, status)
        self.assertTrue(headers["Location"].startswith("/github"))
        status, _, page = self.request("GET", "/github")
        self.assertEqual(200, status)
        self.assertIn("derleiti", page)
        self.assertIn('action="/github/disconnect"', page)
        self.assertIn('href="/github/connect"', page)
        for secret in (STATE_SECRET, WEBHOOK_SECRET,
                       INSTALLATION_TOKEN):
            self.assertNotIn(secret, page)
        # main UI links to /github only while flag is on
        status, _, home = self.request("GET", "/")
        self.assertIn('href="/github"', home)
        # disconnect needs CSRF; foreign user gets not_found
        csrf = self.board.web_csrf_token(SESSION)
        status, _, _ = self.request(
            "POST", "/github/disconnect",
            body={"installation_id": "4242"})
        self.assertEqual(403, status)
        other_csrf = self.board.web_csrf_token(OTHER_SESSION)
        status, _, body = self.request(
            "POST", "/github/disconnect",
            body={"installation_id": "4242", "csrf_token": other_csrf},
            cookie=OTHER_SESSION)
        self.assertEqual(404, status)
        self.assertIn("not_found", body)
        status, headers, _ = self.request(
            "POST", "/github/disconnect",
            body={"installation_id": "4242", "csrf_token": csrf})
        self.assertEqual(303, status)
        self.assertEqual(
            "disconnected",
            self.board.github_list_installations("markus")[0]["status"])

    def test_webhook_http_dark(self):
        self.connect(self.board)
        audit_before = self.board.db.execute(
            "SELECT COUNT(*) FROM audit").fetchone()[0]
        body = b'{"action":"created","installation":{"id":4242}}'
        signature = "sha256=" + hmac.new(
            WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
        status, _, _ = self.request(
            "POST", "/github/webhook", body=body, cookie=None,
            headers={"X-Hub-Signature-256": signature,
                     "Content-Type": "application/json"})
        self.assertEqual(202, status)
        status, _, _ = self.request(
            "POST", "/github/webhook", body=body, cookie=None,
            headers={"X-Hub-Signature-256": "sha256=" + "0" * 64,
                     "Content-Type": "application/json"})
        self.assertEqual(401, status)
        # dark: valid delivery changed nothing
        self.assertEqual(audit_before, self.board.db.execute(
            "SELECT COUNT(*) FROM audit").fetchone()[0])
        self.assertEqual(
            "active",
            self.board.github_list_installations("markus")[0]["status"])

    def test_unauthenticated_redirects_to_login(self):
        status, headers, _ = self.request("GET", "/github", cookie=None)
        self.assertEqual(303, status)
        self.assertEqual("/login", headers["Location"])


if __name__ == "__main__":
    unittest.main()


class OwnerOnlyClaim(GithubBoardBase):
    """Entry 311 HIGH: only board owner/admin may claim."""

    def test_non_owner_claim_own_or_foreign_rejected_not_found(self):
        board = self.make_board()
        # non-owner with own valid state, unclaimed installation
        state = board.github_state_create("someone", OTHER_SESSION)
        with self.assertRaises(KeyError) as ctx:
            board.github_setup("someone", OTHER_SESSION, 4242, state)
        self.assertIn("not_found", str(ctx.exception))
        self.assertEqual([], board.github_list_installations("someone"))
        self.assertEqual([], self.api_calls)  # rejected before GitHub
        # owner claims; non-owner retry on the claimed installation
        # gets the identical not_found (no existence leak)
        self.connect(board)
        state = board.github_state_create("someone", OTHER_SESSION)
        with self.assertRaises(KeyError) as ctx:
            board.github_setup("someone", OTHER_SESSION, 4242, state)
        self.assertIn("not_found", str(ctx.exception))
        self.assertEqual("active",
                         board.github_list_installations("markus")[0]
                         ["status"])
        text = self.db_text(board)
        self.assertIn("github_claim_rejected", text)
        self.assertIn("reason=not_owner", text)
        for secret in (STATE_SECRET, WEBHOOK_SECRET,
                       INSTALLATION_TOKEN):
            self.assertNotIn(secret, text)

    def test_non_owner_connect_url_rejected_owner_ok(self):
        board = self.make_board()
        with self.assertRaises(KeyError):
            board.github_connect_url("someone", OTHER_SESSION)
        url = board.github_connect_url("markus", SESSION,
                                       is_admin=True)
        self.assertIn("/installations/new?state=", url)

    def test_project_ownership_alone_is_not_enough(self):
        board = self.make_board()
        board.create_project("eigen", "Eigen", "", "someone")
        self.assertTrue(board.owner_projects("someone"))
        state = board.github_state_create("someone", OTHER_SESSION)
        with self.assertRaises(KeyError):
            board.github_setup("someone", OTHER_SESSION, 4242, state)
        self.assertEqual([], board.github_list_installations("someone"))

    def test_session_is_admin_defaults_false(self):
        board = self.make_board()
        cols = {r[1] for r in board.db.execute(
            "PRAGMA table_info(web_sessions)")}
        self.assertIn("is_admin", cols)
        board.db.execute(
            "INSERT INTO web_sessions(session_hash,user_login,"
            "created_at,expires_at,revoked,wp_user_id) "
            "VALUES(?,?,?,?,0,?)",
            (hashlib.sha256(b"legacy").hexdigest(), "markus",
             time.time(), time.time() + 3600, 1))
        board.db.commit()
        info = board.web_session_info("legacy")
        self.assertFalse(info["is_admin"])  # re-login required


class HttpOwnerOnlyClaim(GithubBoardBase):
    def test_non_owner_http_connect_and_setup_404(self):
        board = self.make_board()
        old = app.BOARD
        app.BOARD = board
        board.db.execute(
            "INSERT INTO web_sessions(session_hash,user_login,"
            "created_at,expires_at,revoked,is_admin) "
            "VALUES(?,?,?,?,0,0)",
            (hashlib.sha256(OTHER_SESSION.encode()).hexdigest(),
             "someone", time.time(), time.time() + 3600))
        board.db.commit()
        server = HTTPServer(("127.0.0.1", 0), app.H)
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            state = board.github_state_create("someone",
                                              OTHER_SESSION)
            for path in ("/github/connect",
                         "/github/setup?installation_id=4242&state="
                         + state):
                conn = http.client.HTTPConnection(
                    "127.0.0.1", server.server_address[1], timeout=10)
                conn.request("GET", path, headers={
                    "Cookie": "ps_session=" + OTHER_SESSION})
                resp = conn.getresponse(); resp.read(); conn.close()
                self.assertEqual(404, resp.status, path)
            self.assertEqual(
                [], board.github_list_installations("someone"))
        finally:
            server.shutdown(); app.BOARD = old
