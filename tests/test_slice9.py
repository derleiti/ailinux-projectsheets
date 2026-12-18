import base64, hashlib, sys, time, unittest
sys.path.insert(0, "..")
import app
from app import (Board, RESOURCE_URL, OAUTH_SCOPE, BASE_URL, consent_ui,
                 sign_wordpress_assertion)

SECRET = "slice9-test-secret"

def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()

class Slice9UnknownClient(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_secret=SECRET)
        self.verifier = "v" * 50

    def authorize(self, **kw):
        args = dict(client_id="projectsheets.ailinux.me",
                    redirect_uri="https://agent.meta.ai/api/hatch/oauth/callback",
                    scope=OAUTH_SCOPE, resource=RESOURCE_URL,
                    code_challenge=pkce(self.verifier),
                    code_challenge_method="S256", state="st")
        args.update(kw)
        return self.b.oauth_create_request(**args)

    def assertion(self, req, **over):
        now = int(time.time())
        payload = {"iss": "https://ailinux.me", "site": "https://ailinux.me",
                   "aud": BASE_URL, "purpose": "projectsheets_consent",
                   "request_id": req["request_id"], "decision": "approve",
                   "sub": "markus", "is_admin": True,
                   "roles": ["administrator"], "iat": now, "exp": now + 300,
                   "nonce": "nonce-" + str(time.time_ns())}
        payload.update(over)
        return sign_wordpress_assertion(payload, SECRET)

    def test_unknown_client_id_auto_provisioned_consent_still_gates(self):
        # Observed 2026-12-17: Muse card skipped DCR, sent issuer
        # domain as client_id, authorize died with unknown client_id.
        pid = self.b.create_project("alpha", "Alpha", "g", "markus")
        req = self.authorize()
        d = self.b.oauth_consent_details(req["request_id"])
        self.assertEqual("agent.meta.ai", d["client"])
        self.assertEqual(
            "https://agent.meta.ai/api/hatch/oauth/callback",
            d["redirect_uri"])
        page = consent_ui(self.b, req["request_id"]).decode()
        self.assertIn("agent.meta.ai/api/hatch/oauth/callback", page)
        # No grant before approval, approval still needs WP proof +
        # signed project selection.
        with self.assertRaises(PermissionError):
            self.b.oauth_approve_with_proof(
                req["request_id"], {"assertion": self.assertion(req)})
        approved = self.b.oauth_approve_with_proof(
            req["request_id"],
            {"assertion": self.assertion(req, project_ids=[pid])})
        tokens = self.b.oauth_exchange_code(
            approved["code"], "projectsheets.ailinux.me",
            "https://agent.meta.ai/api/hatch/oauth/callback",
            self.verifier, RESOURCE_URL)
        self.assertTrue(self.b.agent_for(tokens["access_token"]))

    def test_auto_provision_rejects_bad_redirect_and_client_id(self):
        for kw in (dict(redirect_uri="http://evil.example/cb"),
                   dict(redirect_uri="https://ailinux.me/cb"),
                   dict(redirect_uri="https://projectsheets.ailinux.me/cb"),
                   dict(redirect_uri="https://x.example/cb#frag"),
                   dict(client_id="bad id with spaces"),
                   dict(client_id="")):
            with self.assertRaises((PermissionError, ValueError), msg=str(kw)):
                self.authorize(**kw)

    def test_second_authorize_same_client_other_redirect_rejected(self):
        self.authorize()
        with self.assertRaises(PermissionError):
            self.authorize(redirect_uri="https://other.example/cb")

    def test_dcr_without_client_name_and_metadata_echo(self):
        c = self.b.oauth_register_client(
            "", ["https://agent.meta.ai/api/hatch/oauth/callback"],
            ["authorization_code", "refresh_token"], ["code"], "none",
            "projectsheets")
        self.assertEqual("agent.meta.ai", c["client_name"])
        self.assertEqual(OAUTH_SCOPE, c["scope"])
        self.assertIn("client_id_issued_at", c)
        req = self.authorize(client_id=c["client_id"])
        self.assertEqual("pending_human_consent", req["status"])

    def test_dcr_rejects_unsupported_metadata(self):
        # Slice 18: client_secret_basic and unknown scopes are now
        # accepted (secret issued / scope normalized); grant and
        # response types we never issue stay rejected.
        for kw in (dict(grant_types=["client_credentials"]),
                   dict(response_types=["token"]),
                   dict(token_endpoint_auth_method="private_key_jwt")):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.b.oauth_register_client(
                    "X", ["https://x.example/cb"], **kw)

if __name__ == "__main__":
    unittest.main()
