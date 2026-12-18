"""Slice 15: consent resubmit must survive the success cookie clearing.

Live bug 2026-12-18 12:02 CET (after Slice 14 deployed): Markus
approved in the ChatGPT custom tab at 12:02:02, code issued but
never exchanged, browser stranded on the HTML error page
"Deine Anmeldung ... ist abgelaufen oder wurde schon verwendet".
Cause: the decide-session success response clears the ps_consent
cookie (Max-Age=0), so a resubmit that reaches the server after
that response was processed (double tap queued behind the first
navigation, back-navigation form resubmission, custom-tab restore)
arrives WITHOUT the cookie. Slice 14's idempotent repeat required
exactly that cookie, so it raised "consent login required" and
overwrote the callback redirect. Its tests reused the cookie
manually and never modelled the jar honouring Max-Age=0.

Fix: the selection form carries a signed, request-bound repeat
proof (HMAC over request_id + session hash, no raw session token
in the page). A cookieless resubmit with that proof + the session
CSRF re-issues a fresh code for the SAME approved request inside
the session window. Anything else stays 401.
"""
import base64, hashlib, http.client, re, sys, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, "..")
import app
from app import Board, BASE_URL, RESOURCE_URL, OAUTH_SCOPE, sign_wordpress_assertion

SECRET = "slice15-test-secret"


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


class Jar:
    """Minimal cookie jar honouring Max-Age=0 like a real browser."""

    def __init__(self):
        self.cookies = {}

    def store(self, headers):
        raw = headers.get("Set-Cookie")
        if not raw:
            return
        pair, _, attrs = raw.partition(";")
        name, _, value = pair.partition("=")
        if "Max-Age=0" in attrs or not value:
            self.cookies.pop(name.strip(), None)
        else:
            self.cookies[name.strip()] = value.strip()

    def header(self):
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())


class ConsentResubmitCookielessHttp(unittest.TestCase):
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
        self.jar = Jar()

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None, jar=True):
        hdrs = dict(headers or {})
        if jar and self.jar.cookies:
            hdrs["Cookie"] = self.jar.header()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=hdrs)
        r = conn.getresponse(); data = r.read(); conn.close()
        hdrs_out = dict(r.getheaders())
        if jar:
            self.jar.store(hdrs_out)
        return r.status, hdrs_out, data

    def oauth_req(self):
        client = self.board.oauth_register_client("ChatGPT",
                                                  ["https://c.example/cb"])
        req = self.board.oauth_create_request(
            client["client_id"], "https://c.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "st", "chatgpt-x")
        return client, req["request_id"]

    def login_and_selection_form(self, rid):
        csrf = self.board.consent_csrf_token(rid)
        status, _, _ = self.req(
            "POST", "/oauth/consent/login-callback", urlencode(
                {"request_id": rid, "csrf_token": csrf,
                 "assertion": assertion(rid)}), self.form)
        self.assertEqual(303, status)
        self.assertIn("ps_consent", self.jar.cookies)
        status, _, data = self.req("GET", f"/oauth/consent?request_id={rid}")
        self.assertEqual(200, status)
        self.assertIn(b"Alpha", data)
        self.assertNotIn(b"BetaSecret", data)
        fields = dict(re.findall(
            r'<input type="hidden" name="([^"]+)" value="([^"]*)"',
            data.decode()))
        return fields

    def test_resubmit_after_cookie_cleared_still_redirects(self):
        client, rid = self.oauth_req()
        # pre-login: no project names
        status, _, data = self.req("GET", f"/oauth/consent?request_id={rid}")
        self.assertEqual(200, status)
        self.assertNotIn(b"Alpha", data)
        fields = self.login_and_selection_form(rid)
        body = urlencode({**fields, "approved": "true",
                          "projectsheets_projects": str(self.mine)})
        codes = []
        for _ in range(2):
            # second pass: jar honoured Max-Age=0, request is cookieless,
            # exactly Markus' 12:02 chain
            status, hdrs, data = self.req(
                "POST", "/oauth/consent/decide-session", body, self.form)
            self.assertEqual(302, status, data)
            loc = hdrs["Location"]
            self.assertTrue(loc.startswith("https://c.example/cb?"), loc)
            codes.append(parse_qs(urlparse(loc).query)["code"][0])
        self.assertNotIn("ps_consent", self.jar.cookies)
        self.assertNotEqual(codes[0], codes[1])
        with self.assertRaises(PermissionError):
            self.board.oauth_exchange_code(
                codes[0], client["client_id"], "https://c.example/cb",
                "v" * 50, RESOURCE_URL)
        tokens = self.board.oauth_exchange_code(
            codes[1], client["client_id"], "https://c.example/cb",
            "v" * 50, RESOURCE_URL)
        self.assertEqual("alice::chatgpt-x",
                         self.board.agent_for(tokens["access_token"]))

    def test_cookieless_resubmit_without_proof_stays_401_html(self):
        _, rid = self.oauth_req()
        fields = self.login_and_selection_form(rid)
        body = urlencode({**fields, "approved": "true",
                          "projectsheets_projects": str(self.mine)})
        status, _, _ = self.req(
            "POST", "/oauth/consent/decide-session", body, self.form)
        self.assertEqual(302, status)
        # strip every proof the form carried: must not re-issue
        bare = {k: v for k, v in fields.items()
                if k in ("request_id", "csrf_token")}
        body = urlencode({**bare, "approved": "true",
                          "projectsheets_projects": str(self.mine)})
        status, hdrs, data = self.req(
            "POST", "/oauth/consent/decide-session", body, self.form)
        self.assertEqual(401, status)
        self.assertIn("text/html", hdrs.get("Content-Type", ""))
        self.assertNotIn(b'"error"', data)

    def test_cookieless_resubmit_wrong_proof_or_csrf_rejected(self):
        _, rid = self.oauth_req()
        fields = self.login_and_selection_form(rid)
        body = urlencode({**fields, "approved": "true",
                          "projectsheets_projects": str(self.mine)})
        status, _, _ = self.req(
            "POST", "/oauth/consent/decide-session", body, self.form)
        self.assertEqual(302, status)
        for mutate in ("proof", "csrf"):
            bad = dict(fields)
            if mutate == "csrf":
                bad["csrf_token"] = "0" * 64
            else:
                for k in list(bad):
                    if k not in ("request_id", "csrf_token"):
                        bad[k] = "0" * 64
            body = urlencode({**bad, "approved": "true",
                              "projectsheets_projects": str(self.mine)})
            status, _, data = self.req(
                "POST", "/oauth/consent/decide-session", body, self.form)
            self.assertIn(status, (401, 403), (mutate, status, data))

    def test_denied_cookieless_resubmit_stays_denied(self):
        _, rid = self.oauth_req()
        fields = self.login_and_selection_form(rid)
        body = urlencode({**fields, "approved": "false"})
        for _ in range(2):
            status, hdrs, data = self.req(
                "POST", "/oauth/consent/decide-session", body, self.form)
            self.assertEqual(302, status, data)
            self.assertIn("error=access_denied", hdrs["Location"])

    def test_expired_session_cookieless_resubmit_rejected(self):
        _, rid = self.oauth_req()
        fields = self.login_and_selection_form(rid)
        body = urlencode({**fields, "approved": "true",
                          "projectsheets_projects": str(self.mine)})
        status, _, _ = self.req(
            "POST", "/oauth/consent/decide-session", body, self.form)
        self.assertEqual(302, status)
        self.board.db.execute(
            "UPDATE consent_sessions SET expires_at=? WHERE request_id=?",
            (time.time() - 1, rid))
        self.board.db.commit()
        status, _, data = self.req(
            "POST", "/oauth/consent/decide-session", body, self.form)
        self.assertEqual(401, status, data)


if __name__ == "__main__":
    unittest.main()
