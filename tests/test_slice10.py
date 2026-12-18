"""Slice 10: consent CSP must let the form reach ailinux.me, narrowly."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class ConsentCspTests(unittest.TestCase):
    def test_app_oauth_csp_form_action_narrow(self):
        app = (ROOT / "app.py").read_text()
        self.assertIn("form-action 'self' https://ailinux.me https://login.ailinux.me;", app)
        self.assertNotIn("form-action 'self' https:;", app)

    def test_wp_plugin_keeps_https_for_client_callback_redirect(self):
        # Chrome checks form-action across the whole redirect chain:
        # auto-post to projectsheets decide, then 302 to the client's
        # registered callback (arbitrary https origin). Narrowing the
        # plugin CSP would silently block that final redirect.
        php = (ROOT / "wordpress" / "projectsheets-owner.php").read_text()
        self.assertIn("form-action 'self' https:;", php)


if __name__ == "__main__":
    unittest.main()
