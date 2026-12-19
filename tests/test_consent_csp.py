"""Regression 2026-12-19: Approve button dead in Chrome.

Console: form data to https://projectsheets.ailinux.me/oauth/consent/
decide-session blocked by form-action 'self' https://ailinux.me
https://login.ailinux.me https://agent.meta.ai, and Cloudflare-
injected inline scripts blocked by script-src 'none' .../bridge.js.
Fix: own origin explicit in form-action (never rely on 'self'
alone), absolute consent form actions, explicit script-src 'none'
(pages ship no JavaScript; injected inline scripts stay blocked).
No blanket https: and no unsafe-inline for scripts.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / "app.py").read_text()


class ConsentCspRegressionTests(unittest.TestCase):
    def test_form_action_lists_own_origin_explicitly(self):
        self.assertGreaterEqual(
            APP.count("form-action 'self' https://projectsheets.ailinux.me"), 2)

    def test_script_src_none_explicit_no_unsafe_inline(self):
        self.assertIn("script-src 'none'", APP)
        self.assertNotIn("script-src 'unsafe-inline'", APP)
        self.assertNotIn("form-action 'self' https:;", APP)

    def test_consent_forms_absolute_to_base_url(self):
        self.assertIn('action="{BASE_URL}/oauth/consent/decide-session"', APP)
        self.assertIn('action="{BASE_URL}/oauth/consent/login-start"', APP)

    def test_no_inline_scripts_in_app(self):
        self.assertNotIn("<script", APP)


if __name__ == "__main__":
    unittest.main()
