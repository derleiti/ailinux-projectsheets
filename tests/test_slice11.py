"""Slice 11: web-UI owner login (WP proof) + owner-only web writes."""
import http.client, json, sys, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import urlencode

sys.path.insert(0, "..")
import app
from app import (Board, BASE_URL, login_ui, web_ui,
                 mock_wordpress_admin_proof_verifier,
                 sign_wordpress_assertion)

SECRET = "test-secret-not-a-real-credential-0123456789"


def assertion(challenge, **over):
    now = int(time.time())
    payload = {"iss": "https://ailinux.me", "site": "https://ailinux.me",
               "aud": BASE_URL, "purpose": "projectsheets_web_login",
               "request_id": challenge, "decision": "approve",
               "sub": "markus", "is_admin": True,
               "roles": ["administrator"], "iat": now, "exp": now + 300,
               "nonce": "nonce-login-0123456789abcdef"}
    payload.update(over)
    return sign_wordpress_assertion(payload, SECRET)


class Slice11Board(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_secret=SECRET)
        self.pid = self.b.create_project("alpha", "Alpha", "Ziel", "markus")
        self.other = self.b.create_project("beta", "Beta", "Ziel", "someone")
        self.b.grant("agent-x", self.pid, "agent")

    def login(self):
        start = self.b.web_login_start()
        result = self.b.web_login_complete(
            start["challenge"], start["csrf_token"],
            {"assertion": assertion(start["challenge"])})
        return start, result

    def test_login_session_hash_only_and_logout(self):
        start, result = self.login()
        token = result["session_token"]
        self.assertEqual("markus", result["user"])
        self.assertEqual("markus", self.b.web_session_user(token))
        rows = self.b.db.execute(
            "SELECT session_hash FROM web_sessions").fetchall()
        self.assertNotIn(token, [r[0] for r in rows])
        # challenge is one-time
        with self.assertRaises(PermissionError):
            self.b.web_login_complete(
                start["challenge"], start["csrf_token"],
                {"assertion": assertion(
                    start["challenge"],
                    nonce="nonce-login-replay-0123456789")})
        self.assertTrue(self.b.web_logout(token)["logged_out"])
        self.assertIsNone(self.b.web_session_user(token))

    def test_purpose_separation_and_bad_proofs(self):
        start = self.b.web_login_start()
        for over in ({"purpose": "projectsheets_consent"},
                     {"decision": "deny"},
                     {"is_admin": False, "roles": ["subscriber"]},
                     {"request_id": "foreign"},
                     {"nonce": "short"}):
            with self.assertRaises(PermissionError, msg=str(over)):
                self.b.web_login_complete(
                    start["challenge"], start["csrf_token"],
                    {"assertion": assertion(start["challenge"], **over)})
        # wrong CSRF never reaches the proof check
        with self.assertRaises(PermissionError):
            self.b.web_login_complete(
                start["challenge"], "wrong",
                {"assertion": assertion(start["challenge"])})
        # no secret/verifier = live gate, login refused
        with self.assertRaises(PermissionError):
            Board().web_login_start()

    def test_owner_only_writes(self):
        pid = self.b.web_create_project("markus", "Neues Projekt", "Ziel")
        self.assertEqual("markus", self.b.db.execute(
            "SELECT owner FROM projects WHERE id=?", (pid,)).fetchone()[0])
        eid = self.b.web_create_entry(
            "markus", self.pid, "todo", "Web-Eintrag", "Text", "hoch", "deploy")
        entry = self.b.web_update_entry(
            "markus", eid, {"title": "Web-Eintrag v2"}, 1,
            evidence="live geprüft", status="erledigt")
        self.assertEqual("erledigt", entry["status"])  # owner closes gate
        mid = self.b.web_chat_post("markus", self.pid, "Hallo Board", [eid])
        self.assertGreater(mid, 0)
        # other owner, agent and stranger write nothing via web
        for user in ("someone", "agent-x", "stranger"):
            with self.assertRaises(PermissionError, msg=user):
                self.b.web_create_entry(user, self.pid, "todo", "Nope")
            with self.assertRaises(PermissionError, msg=user):
                self.b.web_update_entry(user, eid, {"title": "Nope"}, 99)
            with self.assertRaises(PermissionError, msg=user):
                self.b.web_chat_post(user, self.pid, "Nope")
        with self.assertRaises(PermissionError):
            self.b.web_create_entry("markus", self.other, "todo", "Nope")
        # version conflict + secret content rejected
        eid2 = self.b.web_create_entry("markus", self.pid, "todo", "Zwei")
        with self.assertRaises(ValueError):
            self.b.web_update_entry("markus", eid2, {"title": "X"}, 99)
        with self.assertRaises(ValueError):
            self.b.web_chat_post("markus", self.pid, "password=hunter2")

    def test_csrf_and_ui_forms_only_for_owner(self):
        _, result = self.login()
        token = result["session_token"]
        csrf = self.b.web_csrf_token(token)
        self.b.check_web_csrf(token, csrf)
        for bad in ("", "wrong", None):
            with self.assertRaises(PermissionError):
                self.b.check_web_csrf(token, bad)
        page = web_ui(self.b, user="markus", csrf=csrf).decode()
        self.assertIn('action="/web/projects"', page)
        self.assertIn('action="/web/entries"', page)
        self.assertIn('action="/web/chat"', page)
        self.assertIn("csrf_token", page)
        anon = web_ui(self.b).decode()
        self.assertIn('href="/login"', anon)
        self.assertNotIn('action="/web/entries"', anon)
        login = login_ui(self.b).decode()
        self.assertIn("projectsheets_login", login)
        self.assertNotIn('type="password"', login)


class Slice11Http(unittest.TestCase):
    def setUp(self):
        self.board = Board(
            wordpress_proof_verifier=mock_wordpress_admin_proof_verifier())
        self.pid = self.board.create_project("alpha", "Alpha", "g", "markus")
        self.old = app.BOARD
        app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse(); data = r.read(); conn.close()
        return r.status, dict(r.getheaders()), data

    def test_login_write_logout_flow(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        status, headers, data = self.req("GET", "/login")
        self.assertEqual(200, status)
        self.assertIn(b"projectsheets_login", data)
        self.assertIn("form-action 'self' https://ailinux.me https://login.ailinux.me",
                      headers["Content-Security-Policy"])
        # unauthenticated write refused
        status, _, _ = self.req("POST", "/web/entries", urlencode(
            {"project_id": self.pid, "sheet": "todo", "title": "Nope"}), form)
        self.assertEqual(403, status)
        # login via mock proof (test only) sets HttpOnly cookie
        start = self.board.web_login_start()
        status, headers, _ = self.req("POST", "/login/callback", urlencode(
            {"challenge": start["challenge"],
             "csrf_token": start["csrf_token"],
             "mock": "true", "wordpress_user": "markus"}), form)
        self.assertEqual(303, status)
        cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        session = cookie.split(";")[0]
        token = session.split("=", 1)[1]
        csrf = self.board.web_csrf_token(token)
        auth = dict(form, Cookie=session)
        # write without CSRF refused, with CSRF works
        status, _, _ = self.req("POST", "/web/entries", urlencode(
            {"project_id": self.pid, "sheet": "todo", "title": "Nope"}), auth)
        self.assertEqual(403, status)
        status, headers, _ = self.req("POST", "/web/entries", urlencode(
            {"csrf_token": csrf, "project_id": self.pid, "sheet": "todo",
             "title": "Per Web erstellt"}), auth)
        self.assertEqual(303, status)
        status, _, data = self.req("GET", "/", headers={"Cookie": session})
        self.assertEqual(200, status)
        self.assertIn("Per Web erstellt".encode(), data)
        self.assertIn(b'action="/web/chat"', data)
        # chat + project create
        status, _, _ = self.req("POST", "/web/chat", urlencode(
            {"csrf_token": csrf, "project_id": self.pid,
             "body": "Hallo aus dem Web"}), auth)
        self.assertEqual(303, status)
        status, _, _ = self.req("POST", "/web/projects", urlencode(
            {"csrf_token": csrf, "name": "Web Projekt", "goal": "Ziel"}), auth)
        self.assertEqual(303, status)
        names = [p["name"] for p in self.board.owner_projects("markus")]
        self.assertIn("Web Projekt", names)
        # logout kills the session
        status, headers, _ = self.req(
            "POST", "/logout", urlencode({"csrf_token": csrf}), auth)
        self.assertEqual(303, status)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        status, _, _ = self.req("POST", "/web/chat", urlencode(
            {"csrf_token": csrf, "project_id": self.pid, "body": "Nope"}),
            auth)
        self.assertEqual(403, status)


if __name__ == "__main__":
    unittest.main()
