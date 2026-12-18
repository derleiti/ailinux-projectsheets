import base64, hashlib, os, sys, time, unittest
sys.path.insert(0, "..")
from app import (Board, RESOURCE_URL, OAUTH_SCOPE, BASE_URL, consent_ui,
                 sign_wordpress_assertion, assert_mock_not_on_public)

SECRET = "test-secret-not-a-real-credential-0123456789"

def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()

class Slice7WordPressProof(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_secret=SECRET)
        self.pid = self.b.create_project("alpha", "Alpha", "Ziel", "markus")
        client = self.b.oauth_register_client("Nova", ["https://c.example/cb"])
        self.client = client
        self.verifier = "v" * 50
        self.req = self.b.oauth_create_request(
            client["client_id"], "https://c.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce(self.verifier), "S256", "s", "nova-oauth",
            [self.pid], "agent")

    def assertion(self, **over):
        now = int(time.time())
        payload = {"iss": "https://ailinux.me", "site": "https://ailinux.me",
                   "aud": BASE_URL, "purpose": "projectsheets_consent",
                   "request_id": self.req["request_id"], "decision": "approve",
                   "sub": "markus", "is_admin": True,
                   "roles": ["administrator"], "iat": now, "exp": now + 300,
                   "nonce": "nonce-0123456789abcdef"}
        payload.update(over)
        return sign_wordpress_assertion(payload, over.pop("secret", SECRET)
                                        if "secret" in over else SECRET)

    def test_valid_assertion_approves_and_tokens(self):
        page = consent_ui(self.b, self.req["request_id"]).decode()
        self.assertIn("/oauth/consent/login-start", page)
        self.assertIn("csrf_token", page)
        self.assertNotIn('type="password"', page)
        approved = self.b.oauth_approve_with_proof(
            self.req["request_id"], {"assertion": self.assertion()})
        tokens = self.b.oauth_exchange_code(
            approved["code"], self.client["client_id"],
            "https://c.example/cb", self.verifier, RESOURCE_URL)
        self.assertEqual("nova-oauth", self.b.agent_for(tokens["access_token"]))

    def test_replay_expired_wrong_nonce_nonadmin_foreign_request(self):
        good = self.assertion()
        self.b.oauth_approve_with_proof(self.req["request_id"],
                                        {"assertion": good})
        # replay: nonce already consumed (also request decided)
        with self.assertRaises(PermissionError):
            self.b._verify_wordpress_assertion(
                self.req["request_id"], {"assertion": good}, True)
        now = int(time.time())
        for over in ({"exp": now - 1, "iat": now - 301},
                     {"nonce": "short"},
                     {"is_admin": False, "roles": ["subscriber"]},
                     {"request_id": "req_foreign"},
                     {"decision": "deny"},
                     {"iss": "https://evil.example",
                      "site": "https://evil.example"},
                     {"aud": "https://evil.example"}):
            with self.assertRaises(PermissionError, msg=str(over)):
                self.b._verify_wordpress_assertion(
                    self.req["request_id"], {"assertion": self.assertion(**over)},
                    True)
        bad_sig = sign_wordpress_assertion(
            {"iss": "https://ailinux.me"}, "wrong-secret")
        with self.assertRaises(PermissionError):
            self.b._verify_wordpress_assertion(
                self.req["request_id"], {"assertion": bad_sig}, True)

    def test_no_secret_no_approval_and_csrf(self):
        b = Board()
        pid = b.create_project("p", "P", "g", "markus")
        client = b.oauth_register_client("X", ["https://x.example/cb"])
        req = b.oauth_create_request(
            client["client_id"], "https://x.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "s", "agent-x", [pid])
        with self.assertRaises(PermissionError):
            b.oauth_approve_with_proof(req["request_id"],
                                       {"assertion": self.assertion()})
        token = self.b.consent_csrf_token(self.req["request_id"])
        self.b.check_consent_csrf(self.req["request_id"], token)
        for bad in ("", "wrong", None):
            with self.assertRaises(PermissionError):
                self.b.check_consent_csrf(self.req["request_id"], bad)

    def test_mock_on_public_refused(self):
        with self.assertRaises(RuntimeError):
            assert_mock_not_on_public("https://projectsheets.ailinux.me",
                                      mode="mock")
        self.assertTrue(assert_mock_not_on_public(
            "http://127.0.0.1:8765", mode="mock"))
        self.assertTrue(assert_mock_not_on_public(
            "https://projectsheets.ailinux.me", mode=""))

    def test_deny_assertion(self):
        denied = self.b.oauth_approve_with_proof(
            self.req["request_id"],
            {"assertion": self.assertion(decision="deny",
                                         nonce="nonce-deny-0123456789")},
            approved=False)
        self.assertEqual("access_denied", denied["error"])

if __name__ == "__main__":
    unittest.main()
