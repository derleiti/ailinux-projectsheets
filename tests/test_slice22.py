"""Slice 22: mobile-usable consent page.

Live 2026-12-18: on Markus's phone the consent page rendered at
desktop width (no viewport meta, no CSS), cut off horizontally with
a tiny Approve button below 16 project checkboxes, so Approve looked
unpressable. Decide POSTs did arrive; the page must fit the phone.
"""
import base64, hashlib, os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import (Board, BASE_URL, RESOURCE_URL, OAUTH_SCOPE, consent_ui,
                 sign_wordpress_assertion)

SECRET = "slice22-secret"


def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


class ConsentMobile(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_secret=SECRET)
        self.pid = self.b.create_project("alpha", "Alpha", "g", "alice",
                                         owner_wp_id=7)
        client = self.b.oauth_register_client(
            "Grok", ["https://grok.com/connectors-oauth-exchange-code/"])
        self.req = self.b.oauth_create_request(
            client["client_id"],
            "https://grok.com/connectors-oauth-exchange-code/",
            OAUTH_SCOPE, RESOURCE_URL, pkce("v" * 50), "S256", "st",
            "grok-x")

    def assert_mobile(self, page):
        self.assertIn('name="viewport"', page)
        self.assertIn("width=device-width", page)
        self.assertIn("overflow-wrap:anywhere", page)
        self.assertIn("min-height:52px", page)      # tap-sized buttons
        self.assertIn("width:22px;height:22px", page)  # tap-sized boxes

    def test_pre_login_page_is_mobile(self):
        page = consent_ui(self.b, self.req["request_id"]).decode()
        self.assert_mobile(page)
        self.assertNotIn("Alpha", page)  # still no leak before login

    def test_selection_page_is_mobile_with_approve(self):
        csrf = self.b.consent_csrf_token(self.req["request_id"])
        now = int(time.time())
        assertion = sign_wordpress_assertion(
            {"iss": "https://ailinux.me", "site": "https://ailinux.me",
             "aud": BASE_URL, "purpose": "projectsheets_consent",
             "request_id": self.req["request_id"], "decision": "login",
             "sub": "alice", "sub_id": 7, "is_admin": False,
             "roles": ["subscriber"], "iat": now, "exp": now + 300,
             "nonce": "n-" + str(time.time_ns())}, SECRET)
        login = self.b.consent_login_complete(
            self.req["request_id"], csrf, {"assertion": assertion})
        info = self.b.consent_session_info(self.req["request_id"],
                                           login["consent_token"])
        page = consent_ui(self.b, self.req["request_id"],
                          consent_info=info,
                          consent_token=login["consent_token"]).decode()
        self.assert_mobile(page)
        self.assertIn("Alpha", page)
        self.assertIn('<button type="submit" name="approved" '
                      'value="true">Approve</button>', page)
        self.assertNotIn("disabled", page)


if __name__ == "__main__":
    unittest.main()
