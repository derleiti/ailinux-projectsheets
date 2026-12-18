"""Slice 12: login.ailinux.me portal for web login + MCP consent."""
import base64, hashlib, http.client, sys, threading, unittest
from http.server import HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse
sys.path.insert(0, "..")
import app
from app import (Board, RESOURCE_URL, OAUTH_SCOPE, consent_ui, login_ui,
                 login_portal_url)

SECRET = "slice12-test-secret"

def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()

class Slice12Board(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_secret=SECRET)
        self.pid = self.b.create_project("alpha", "Alpha", "g", "markus")
        self.client = self.b.oauth_register_client(
            "Muse", ["https://c.example/cb"])
        self.req = self.b.oauth_create_request(
            self.client["client_id"], "https://c.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "st")
        self.csrf = self.b.consent_csrf_token(self.req["request_id"])

    def test_login_ui_portal_and_register_links(self):
        page = login_ui(self.b).decode()
        self.assertIn("https://login.ailinux.me/?redirect=", page)
        self.assertIn("tab=register", page)
        self.assertIn("AILinux-Konto erstellen", page)
        self.assertIn("Direkt über WordPress (Fallback)", page)
        self.assertNotIn('type="password"', page)
        # redirect target is exactly the WP proof URL, challenge-bound
        href = page.split('href="https://login.ailinux.me/?', 1)[1].split('"', 1)[0]
        q = parse_qs("redirect=" + href.split("redirect=", 1)[1].split("&amp;")[0])
        proof = urlparse(q["redirect"][0])
        self.assertEqual(("https", "ailinux.me"), (proof.scheme, proof.netloc))
        pq = parse_qs(proof.query)
        self.assertIn("projectsheets_login", pq)
        self.assertIn("projectsheets_csrf", pq)

    def test_consent_portal_url_carries_selection(self):
        url = self.b.consent_login_portal_url(
            self.req["request_id"], self.csrf, [self.pid], "", tab="register")
        u = urlparse(url)
        self.assertEqual(("https", "login.ailinux.me"), (u.scheme, u.netloc))
        q = parse_qs(u.query)
        self.assertEqual(["register"], q["tab"])
        proof = urlparse(q["redirect"][0])
        self.assertEqual("ailinux.me", proof.netloc)
        pq = parse_qs(proof.query)
        self.assertEqual([self.req["request_id"]], pq["projectsheets_consent"])
        self.assertEqual([str(self.pid)], pq["projectsheets_projects"])
        page = consent_ui(self.b, self.req["request_id"]).decode()
        self.assertIn('action="/oauth/consent/login-start"', page)
        self.assertIn('value="register"', page)
        self.assertNotIn('type="password"', page)

    def test_consent_portal_negatives(self):
        with self.assertRaises(PermissionError):  # bad CSRF
            self.b.consent_login_portal_url(
                self.req["request_id"], "wrong", [self.pid])
        with self.assertRaises(ValueError):  # unknown project
            self.b.consent_login_portal_url(
                self.req["request_id"], self.csrf, [9999])
        with self.assertRaises(ValueError):  # bad tab = no open redirect knob
            self.b.consent_login_portal_url(
                self.req["request_id"], self.csrf, [self.pid], tab="evil")
        with self.assertRaises(ValueError):  # secret-like new project name
            self.b.consent_login_portal_url(
                self.req["request_id"], self.csrf, [],
                new_project_name="password=hunter2")
        with self.assertRaises(ValueError):  # portal must be https
            Board(login_portal_url="http://evil.example")

    def test_portal_url_helper_only_proof_redirect(self):
        url = login_portal_url(self.b, [("projectsheets_login", "x")])
        q = parse_qs(urlparse(url).query)
        self.assertTrue(q["redirect"][0].startswith("https://ailinux.me/?"))

class Slice12Http(unittest.TestCase):
    def setUp(self):
        self.board = Board(wordpress_proof_secret=SECRET)
        self.pid = self.board.create_project("alpha", "Alpha", "g", "markus")
        client = self.board.oauth_register_client(
            "Muse", ["https://c.example/cb"])
        self.req = self.board.oauth_create_request(
            client["client_id"], "https://c.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "st")
        self.old = app.BOARD
        app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown(); app.BOARD = self.old

    def post(self, path, form):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", path, urlencode(form, doseq=True),
                     {"Content-Type": "application/x-www-form-urlencoded"})
        r = conn.getresponse(); body = r.read(); conn.close()
        return r.status, dict(r.getheaders()), body

    def test_consent_login_start_redirect_and_csp(self):
        csrf = self.board.consent_csrf_token(self.req["request_id"])
        status, headers, _ = self.post("/oauth/consent/login-start", {
            "request_id": self.req["request_id"], "csrf_token": csrf,
            "projectsheets_projects": [str(self.pid)], "tab": "login"})
        self.assertEqual(302, status)
        loc = urlparse(headers["Location"])
        self.assertEqual("login.ailinux.me", loc.netloc)
        self.assertIn("https://login.ailinux.me",
                      headers["Content-Security-Policy"])
        # bad CSRF: no redirect to portal
        status, headers, _ = self.post("/oauth/consent/login-start", {
            "request_id": self.req["request_id"], "csrf_token": "wrong",
            "projectsheets_projects": [str(self.pid)]})
        self.assertNotEqual(302, status)

if __name__ == "__main__":
    unittest.main()
