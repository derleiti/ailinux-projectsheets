"""Regression 2026-12-19: Approve button dead in Chrome.

Console: form data to https://projectsheets.ailinux.me/oauth/consent/
decide-session blocked by form-action 'self' https://ailinux.me
https://login.ailinux.me https://agent.meta.ai, and Cloudflare-
injected inline scripts blocked by script-src 'none' .../bridge.js.
Follow-up 2026-12-19 15:36 CET: POST arrived, Chrome blocked a
later redirect hop beyond the client callback. Origin lists cannot
enumerate other parties' chains, so consent form-action is
'self' https:; script-src 'none', no unsafe-inline for scripts.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / "app.py").read_text()


class ConsentCspRegressionTests(unittest.TestCase):
    def test_oauth_form_action_covers_redirect_chain(self):
        self.assertIn("form-action 'self' https:;", APP)
        # web UI policy stays narrow with explicit own origin
        self.assertGreaterEqual(
            APP.count("form-action 'self' https://projectsheets.ailinux.me"), 1)

    def test_script_src_none_explicit_no_unsafe_inline(self):
        self.assertIn("script-src 'none'", APP)
        self.assertNotIn("script-src 'unsafe-inline'", APP)

    def test_consent_forms_absolute_to_base_url(self):
        self.assertIn('action="{BASE_URL}/oauth/consent/decide-session"', APP)
        self.assertIn('action="{BASE_URL}/oauth/consent/login-start"', APP)

    def test_no_inline_scripts_in_app(self):
        self.assertNotIn("<script", APP)


if __name__ == "__main__":
    unittest.main()
