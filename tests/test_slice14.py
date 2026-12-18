"""Slice 14: consent double-submit must not strand the browser on raw JSON.

Live bug 2026-12-18 11:48 CET: first decide-session approved and issued
a code, a second submit of the same selection hit the consumed consent
session and returned {"error": "consent login required"}, overwriting
the redirect to the client callback. The code was never exchanged.
"""
import base64, hashlib, http.client, sys, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, "..")
import app
from app import Board, BASE_URL, RESOURCE_URL, OAUTH_SCOPE, sign_wordpress_assertion

SECRET = "slice14-" + "test-only"


def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def assertion(request_id, sub="alice", sub_id=7):
    now = int(time.time())
    payload = {"iss": "https://ailinux.me", "site": "https://ailinux.me",
               "aud": BASE_URL, "purpose": "projectsheets_consent",
               "request_id": request_id, "decision": "login",
               "sub": sub, "sub_id": sub_id, "is_admin": False,
               "roles": ["subscriber"], "iat": now, "exp": now + 300,
               "nonce": "nonce-" + str(time.time_ns())}
    return sign_wordpress_assertion(payload, SECRET)


class ConsentDoubleSubmitHttp(unittest.TestCase):
    def setUp(self):
        self.board = Board(wordpress_proof_secret=SECRET)
        self.mine = self.board.create_project("alpha", "Alpha", "g", "alice",
                                              owner_wp_id=7)
        self.foreign = self.board.create_project("beta", "BetaSecret", "g",
                                                 "markus", owner_wp_id=1)
        self.old = app.BOARD
        app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.form = {"Content-Type": "application/x-www-form-urlencoded"}

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse(); data = r.read(); conn.close()
        return r.status, dict(r.getheaders()), data

    def login_cookie(self, rid):
        csrf = self.board.consent_csrf_token(rid)
        status, headers, _ = self.req(
            "POST", "/oauth/consent/login-callback", urlencode(
                {"request_id": rid, "csrf_token": csrf,
                 "assertion": assertion(rid)}), self.form)
        self.assertEqual(303, status)
        set_cookie = headers["Set-Cookie"]
        self.assertIn("Path=/oauth", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)
        return set_cookie.split(";")[0]  # ps_consent=<value>

    def oauth_req(self):
        client = self.board.oauth_register_client("ChatGPT",
                                                  ["https://c.example/cb"])
        req = self.board.oauth_create_request(
            client["client_id"], "https://c.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "st", "chatgpt-x")
        return client, req["request_id"]

    def test_double_submit_redirects_both_times_fresh_code_wins(self):
        client, rid = self.oauth_req()
        # pre-login: no project names
        status, _, data = self.req("GET", f"/oauth/consent?request_id={rid}")
        self.assertEqual(200, status)
        self.assertNotIn(b"Alpha", data)
        self.assertNotIn(b"BetaSecret", data)
        cookie = self.login_cookie(rid)
        token = cookie.split("=", 1)[1]
        # selection page with cookie: own project only
        status, _, data = self.req(
            "GET", f"/oauth/consent?request_id={rid}",
            headers={"Cookie": cookie})
        self.assertEqual(200, status)
        self.assertIn(b"Alpha", data)
        self.assertNotIn(b"BetaSecret", data)
        body = urlencode({"request_id": rid,
                          "csrf_token": self.board.consent_session_csrf(token),
                          "approved": "true",
                          "projectsheets_projects": str(self.mine)})
        headers = dict(self.form, Cookie=cookie)
        codes = []
        for _ in range(2):  # double tap / resubmit of the same form
            status, hdrs, data = self.req(
                "POST", "/oauth/consent/decide-session", body, headers)
            self.assertEqual(302, status, data)
            loc = hdrs["Location"]
            self.assertTrue(loc.startswith("https://c.example/cb?"), loc)
            codes.append(parse_qs(urlparse(loc).query)["code"][0])
        self.assertNotEqual(codes[0], codes[1])
        # first code was invalidated by the re-issue, second exchanges
        with self.assertRaises(PermissionError):
            self.board.oauth_exchange_code(
                codes[0], client["client_id"], "https://c.example/cb",
                "v" * 50, RESOURCE_URL)
        tokens = self.board.oauth_exchange_code(
            codes[1], client["client_id"], "https://c.example/cb",
            "v" * 50, RESOURCE_URL)
        self.assertEqual("alice::chatgpt-x",
                         self.board.agent_for(tokens["access_token"]))

    def test_bogus_or_expired_session_is_html_not_json(self):
        _, rid = self.oauth_req()
        body = urlencode({"request_id": rid, "csrf_token": "x",
                          "approved": "true",
                          "projectsheets_projects": str(self.mine)})
        status, hdrs, data = self.req(
            "POST", "/oauth/consent/decide-session", body,
            dict(self.form, Cookie="ps_consent=bogus"))
        self.assertEqual(401, status)
        self.assertIn("text/html", hdrs.get("Content-Type", ""))
        self.assertNotIn(b'"error"', data)
        self.assertIn("Anmeldung".encode(), data)
        # expired real session: same human-readable 401
        cookie = self.login_cookie(rid)
        token = cookie.split("=", 1)[1]
        self.board.db.execute(
            "UPDATE consent_sessions SET expires_at=? WHERE request_id=?",
            (time.time() - 1, rid))
        self.board.db.commit()
        body = urlencode(
            {"request_id": rid,
             "csrf_token": self.board.consent_session_csrf(token),
             "approved": "true",
             "projectsheets_projects": str(self.mine)})
        status, hdrs, data = self.req(
            "POST", "/oauth/consent/decide-session", body,
            dict(self.form, Cookie=cookie))
        self.assertEqual(401, status)
        self.assertIn("text/html", hdrs.get("Content-Type", ""))
        self.assertNotIn(b'"error"', data)

    def test_denied_double_submit_stays_denied(self):
        _, rid = self.oauth_req()
        cookie = self.login_cookie(rid)
        token = cookie.split("=", 1)[1]
        body = urlencode(
            {"request_id": rid,
             "csrf_token": self.board.consent_session_csrf(token),
             "approved": "false"})
        headers = dict(self.form, Cookie=cookie)
        for _ in range(2):
            status, hdrs, data = self.req(
                "POST", "/oauth/consent/decide-session", body, headers)
            self.assertEqual(302, status, data)
            self.assertIn("error=access_denied", hdrs["Location"])


if __name__ == "__main__":
    unittest.main()
