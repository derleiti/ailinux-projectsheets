"""Slice 16: consent Approve redirect must pass CSP form-action; UI English.

Live bug 2026-12-18 12:15 CET: Markus tapped "Freigeben" on the
ChatGPT consent page and nothing visibly happened. DB/audit proof:
consent requested 12:14:57, login 12:15:02, approve 12:15:05 for
project 1, then repeated reissues at 12:15:06/06/07 (further taps),
but no token and no grant. The decide-session POSTs arrived and
were approved every time; the browser silently blocked the 302
redirect to https://chatgpt.com/... because the consent page CSP
form-action allowed only 'self', https://ailinux.me and
https://login.ailinux.me. CSP form-action governs the whole
redirect chain after a form submission, so the callback origin
must be in the consent page policy. Fix: form-action additionally
carries exactly the validated redirect_uri origin of this request
(no blanket https:), and the Apache vhost must not intersect it
with the global snippet CSP on /oauth/consent.

Markus also asked for the whole login/UI in English.
"""
import base64, hashlib, http.client, re, sys, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, "..")
import app
from app import Board, BASE_URL, RESOURCE_URL, OAUTH_SCOPE, sign_wordpress_assertion

SECRET="slice16-test-secret"
CALLBACK="https://chatgpt.com/connector/oauth/callback"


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


def form_action_sources(csp):
    for directive in csp.split(";"):
        parts = directive.split()
        if parts and parts[0] == "form-action":
            return parts[1:]
    return []


def browser_allows_form_redirect(csp, page_origin, target_url):
    """CSP form-action decision for a form POST + redirect chain."""
    sources = form_action_sources(csp)
    if not sources:
        return True
    t = urlparse(target_url)
    origin = f"{t.scheme}://{t.netloc}"
    for src in sources:
        if src == "'self'" and origin == page_origin:
            return True
        if src == origin:
            return True
        if src.endswith(":") and t.scheme == src[:-1]:
            return True
    return False


class ConsentFormActionCspHttp(unittest.TestCase):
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
        self.cookie = ""

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None):
        hdrs = dict(headers or {})
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=hdrs)
        r = conn.getresponse(); data = r.read(); conn.close()
        hdrs_out = dict(r.getheaders())
        raw = hdrs_out.get("Set-Cookie", "")
        if raw.startswith("ps_consent=") and "Max-Age=0" not in raw:
            self.cookie = raw.split(";")[0]
        return r.status, hdrs_out, data

    def oauth_req(self):
        client = self.board.oauth_register_client("ChatGPT", [CALLBACK])
        req = self.board.oauth_create_request(
            client["client_id"], CALLBACK, OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "st", "chatgpt-x")
        return client, req["request_id"]

    def login(self, rid):
        csrf = self.board.consent_csrf_token(rid)
        status, _, _ = self.req(
            "POST", "/oauth/consent/login-callback", urlencode(
                {"request_id": rid, "csrf_token": csrf,
                 "assertion": assertion(rid)}), self.form)
        self.assertEqual(303, status)

    def test_approve_redirect_passes_consent_page_csp(self):
        client, rid = self.oauth_req()
        # pre-login consent page: English, no project names, and its
        # CSP must already allow the callback redirect chain
        status, hdrs, data = self.req("GET", f"/oauth/consent?request_id={rid}")
        self.assertEqual(200, status)
        self.assertNotIn(b"Alpha", data)
        self.assertNotIn(b"BetaSecret", data)
        self.assertIn(b"Sign in with your AILinux account first", data)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertTrue(
            browser_allows_form_redirect(csp, BASE_URL, CALLBACK), csp)
        sources = form_action_sources(csp)
        self.assertIn("https://chatgpt.com", sources)
        self.assertNotIn("https:", sources)
        self.assertEqual(
            {"'self'", "https://projectsheets.ailinux.me",
         "https://ailinux.me", "https://login.ailinux.me",
             "https://chatgpt.com"}, set(sources))
        # after login: English selection form with Approve/Deny
        self.login(rid)
        status, hdrs, data = self.req("GET", f"/oauth/consent?request_id={rid}")
        self.assertEqual(200, status)
        self.assertIn(b"Alpha", data)
        self.assertNotIn(b"BetaSecret", data)
        self.assertIn(b">Approve</button>", data)
        self.assertIn(b">Deny</button>", data)
        self.assertNotIn("Freigeben".encode(), data)
        csp = hdrs.get("Content-Security-Policy", "")
        fields = dict(re.findall(
            r'<input type="hidden" name="([^"]+)" value="([^"]*)"',
            data.decode()))
        body = urlencode({**fields, "approved": "true",
                          "projectsheets_projects": str(self.mine)})
        status, hdrs, data = self.req(
            "POST", "/oauth/consent/decide-session", body, self.form)
        self.assertEqual(302, status, data)
        loc = hdrs["Location"]
        self.assertTrue(loc.startswith(CALLBACK + "?"), loc)
        # the browser decision that stranded Markus at 12:15
        self.assertTrue(
            browser_allows_form_redirect(csp, BASE_URL, loc), (csp, loc))
        code = parse_qs(urlparse(loc).query)["code"][0]
        tokens = self.board.oauth_exchange_code(
            code, client["client_id"], CALLBACK, "v" * 50, RESOURCE_URL)
        self.assertEqual("alice::chatgpt-x",
                         self.board.agent_for(tokens["access_token"]))

    def test_deny_redirect_passes_consent_page_csp(self):
        _, rid = self.oauth_req()
        self.login(rid)
        status, hdrs, data = self.req("GET", f"/oauth/consent?request_id={rid}")
        csp = hdrs.get("Content-Security-Policy", "")
        fields = dict(re.findall(
            r'<input type="hidden" name="([^"]+)" value="([^"]*)"',
            data.decode()))
        body = urlencode({**fields, "approved": "false"})
        status, hdrs, data = self.req(
            "POST", "/oauth/consent/decide-session", body, self.form)
        self.assertEqual(302, status, data)
        self.assertIn("error=access_denied", hdrs["Location"])
        self.assertTrue(browser_allows_form_redirect(
            csp, BASE_URL, hdrs["Location"]))

    def test_login_and_web_ui_english(self):
        status, _, data = self.req("GET", "/login")
        self.assertEqual(200, status)
        self.assertIn(b"Sign in via login.ailinux.me", data)
        self.assertIn(b"Create an AILinux account", data)
        self.assertNotIn("anmelden".encode(), data)
        status, _, data = self.req("GET", "/")
        self.assertEqual(200, status)
        self.assertIn(b"sign in with your AILinux account", data)
        self.assertNotIn(b"Alpha", data)  # anonymous: no projects

    def test_foreign_session_error_page_english_401(self):
        _, rid = self.oauth_req()
        body = urlencode({"request_id": rid, "approved": "true",
                          "csrf_token": "0" * 64})
        status, hdrs, data = self.req(
            "POST", "/oauth/consent/decide-session", body, self.form)
        self.assertIn(status, (401, 403))
        self.assertIn("text/html", hdrs.get("Content-Type", ""))
        self.assertIn(b"That did not work", data)
        self.assertNotIn("Das hat nicht geklappt".encode(), data)


if __name__ == "__main__":
    unittest.main()
