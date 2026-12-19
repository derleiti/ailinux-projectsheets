"""Slice 24: themes (light/dark/system + curated palettes + random),
Berlin time, mobile tab wrapping, overview dedupe.

Random only picks another curated palette; contrast of every
palette/mode pair that carries text is pinned >= 4.5:1. Theme
choice persists in a cookie, works without JavaScript, and the
return path can never leave the site.
"""
import http.client
import re
import threading
import unittest
from datetime import datetime, timezone
from http.server import HTTPServer
from urllib.parse import urlencode

import app
from app import Board, web_ui, login_ui, consent_ui


def _lum(hex_color):
    h = hex_color.lstrip("#")
    rgb = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    rgb = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
           for c in rgb]
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def _contrast(a, b):
    x, y = _lum(a), _lum(b)
    return (max(x, y) + 0.05) / (min(x, y) + 0.05)


class Slice24Themes(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.pid = self.b.create_project("alpha", "Alpha", "g", "markus")
        self.b.create_entry("markus", self.pid, "todo", "Gate entry",
                            "decide", priority="kritisch",
                            gate="merge_deploy")
        self.b.create_entry("markus", self.pid, "todo", "Hot entry",
                            "fix", priority="hoch")
        self.b.create_entry("markus", self.pid, "status",
                            "Status entry", "green")

    def page(self, theme, tab="overview"):
        return web_ui(self.b, user="markus", csrf="x", tab=tab,
                      theme=theme).decode()

    def test_at_least_six_palettes_each_light_and_dark(self):
        self.assertGreaterEqual(len(app.THEME_PALETTES), 6)
        for key, pal in app.THEME_PALETTES.items():
            for scheme in ("light", "dark"):
                page = self.page((scheme, key, "tok"))
                self.assertIn(f'data-theme-mode="{scheme}"', page)
                self.assertIn(f'data-theme-palette="{key}"', page)
                self.assertIn(pal[scheme]["accent"], page)
                self.assertIn(pal["label"], page)
            self.assertIn("Random colors", self.page(("light", key, "t")))

    def test_system_mode_uses_prefers_color_scheme(self):
        page = self.page(("system", "ocean", "tok"))
        self.assertIn("color-scheme:light dark", page)
        self.assertIn("@media (prefers-color-scheme:dark)", page)
        dark = self.page(("dark", "ocean", "tok"))
        self.assertIn("color-scheme:dark", dark)
        self.assertNotIn("@media (prefers-color-scheme:dark)", dark)
        light = self.page(("light", "ocean", "tok"))
        self.assertIn("color-scheme:light;", light)
        self.assertNotIn("@media (prefers-color-scheme:dark)", light)

    def test_contrast_every_palette_and_mode(self):
        pairs = [("text", "bg"), ("text", "surface"),
                 ("text", "surface2"), ("muted", "bg"),
                 ("muted", "surface"), ("accent2", "bg"),
                 ("accent2", "surface"), ("on-accent", "accent"),
                 ("on-accent2", "accent2")]
        for key, pal in app.THEME_PALETTES.items():
            for scheme in ("light", "dark"):
                merged = dict(app._SEMANTIC_LIGHT if scheme == "light"
                              else app._SEMANTIC_DARK)
                merged.update(pal[scheme])
                for fg, bg in pairs:
                    self.assertGreaterEqual(
                        _contrast(merged[fg], merged[bg]), 4.5,
                        f"{key}/{scheme} {fg} on {bg}")
                for fg, bg in (("gate", "gate-bg"), ("crit", "crit-bg"),
                               ("high", "high-bg"), ("ok", "ok-bg"),
                               ("info", "info-bg")):
                    self.assertGreaterEqual(
                        _contrast(merged[fg], merged[bg]), 4.5,
                        f"{key}/{scheme} badge {fg}")
                for top in ("top1", "top2"):
                    self.assertGreaterEqual(
                        _contrast("#ffffff", merged[top]), 4.5,
                        f"{key}/{scheme} topbar {top}")

    def test_invalid_theme_falls_back_to_default(self):
        self.assertEqual(app.parse_theme("bogus:nope"),
                         app.DEFAULT_THEME)
        self.assertEqual(app.parse_theme(""), app.DEFAULT_THEME)
        self.assertEqual(app.parse_theme("dark:ocean"),
                         ("dark", "ocean"))
        self.assertEqual(app.parse_theme("dark"), ("dark", "ailinux"))
        page = self.page(("bogus", "nope", "tok"))
        self.assertIn('data-theme-mode="system"', page)
        self.assertIn('data-theme-palette="ailinux"', page)

    def test_random_palette_is_other_and_curated(self):
        for current in app.THEME_PALETTES:
            for _ in range(20):
                picked = app.random_palette(current)
                self.assertIn(picked, app.THEME_PALETTES)
                self.assertNotEqual(picked, current)

    def test_return_to_never_leaves_site(self):
        for bad in ("https://evil.example/", "//evil.example/",
                    "/\\evil", "javascript:alert(1)", "/admin",
                    "/oauth/token", "", None, "/\nSet-Cookie: x"):
            self.assertEqual(app.validate_return_to(bad), "/", bad)
        self.assertEqual(app.validate_return_to("/?tab=todo"),
                         "/?tab=todo")
        self.assertEqual(
            app.validate_return_to("/oauth/consent?request_id=abc"),
            "/oauth/consent?request_id=abc")
        self.assertEqual(app.validate_return_to("/login"), "/login")

    def test_theme_form_on_login_and_anonymous(self):
        login = login_ui(self.b, theme=("dark", "rose", "tok")).decode()
        self.assertIn('action="/theme"', login)
        self.assertIn("Random colors", login)
        self.assertIn('data-theme-palette="rose"', login)
        anon = web_ui(self.b, theme=("light", "forest", "tok")).decode()
        self.assertIn('action="/theme"', anon)
        self.assertNotIn("Alpha", anon)

    def test_overview_no_duplicate_entries(self):
        page = self.page(("light", "ailinux", "tok"))
        self.assertEqual(page.count("<h3>Gate entry</h3>"), 1)
        self.assertEqual(page.count("<h3>Hot entry</h3>"), 1)
        self.assertIn("Latest activity", page)
        self.assertEqual(page.count("<h3>Status entry</h3>"), 1)

    def test_berlin_time_winter_and_summer(self):
        winter = datetime(2026, 12, 18, 15, 0,
                          tzinfo=timezone.utc).timestamp()
        self.assertEqual(app._fmt_ts(winter), "2026-12-18 16:00 CET")
        summer = datetime(2026, 7, 18, 15, 0,
                          tzinfo=timezone.utc).timestamp()
        self.assertEqual(app._fmt_ts(summer), "2026-07-18 17:00 CEST")
        self.assertEqual(app._fmt_ts(0), "-")
        self.assertNotIn(" UTC", self.page(("light", "ailinux", "t")))

    def test_mobile_tabs_wrap_not_hidden_scroll(self):
        self.assertIn(".tabs{flex-wrap:wrap;overflow-x:visible}",
                      app.UI_CSS)
        self.assertNotIn(".tabs{flex-wrap:nowrap", app.UI_CSS)


class Slice24Http(unittest.TestCase):
    def setUp(self):
        self.board = Board(
            wordpress_proof_verifier=app.mock_wordpress_admin_proof_verifier())
        self.pid = self.board.create_project("alpha", "Alpha", "g",
                                             "markus")
        self.old = app.BOARD
        app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse(); data = r.read()
        headers = r.getheaders(); conn.close()
        return r.status, headers, data

    @staticmethod
    def header(headers, name):
        return [v for k, v in headers if k.lower() == name.lower()]

    def theme_session(self):
        status, headers, data = self.req("GET", "/login")
        self.assertEqual(200, status)
        cookies = self.header(headers, "Set-Cookie")
        csrf_cookie = [c for c in cookies
                       if c.startswith("ps_theme_csrf=")]
        self.assertEqual(len(csrf_cookie), 1)
        self.assertIn("SameSite=Lax", csrf_cookie[0])
        self.assertIn("Secure", csrf_cookie[0])
        self.assertIn("HttpOnly", csrf_cookie[0])
        token = re.search(rb'action="/theme".*?name="csrf_token" '
                          rb'value="([0-9a-f]+)"', data, re.S).group(1)
        return csrf_cookie[0].split(";")[0], token.decode()

    def test_theme_post_cookie_persistence_and_random(self):
        cookie, token = self.theme_session()
        form = {"Content-Type": "application/x-www-form-urlencoded",
                "Cookie": cookie}
        status, headers, _ = self.req("POST", "/theme", urlencode(
            {"csrf_token": token, "mode": "dark", "palette": "ocean",
             "action": "apply", "return_to": "/?tab=todo"}), form)
        self.assertEqual(303, status)
        self.assertEqual(self.header(headers, "Location"),
                         ["/?tab=todo"])
        theme_cookie = [c for c in self.header(headers, "Set-Cookie")
                        if c.startswith("ps_theme=")]
        self.assertEqual(len(theme_cookie), 1)
        self.assertIn("ps_theme=dark:ocean", theme_cookie[0])
        self.assertIn("SameSite=Lax", theme_cookie[0])
        self.assertIn("Secure", theme_cookie[0])
        self.assertIn("Path=/", theme_cookie[0])
        self.assertIn("Max-Age=", theme_cookie[0])
        # persisted choice renders on the next page
        status, _, data = self.req(
            "GET", "/", headers={"Cookie": cookie + "; ps_theme=dark:ocean"})
        self.assertIn(b'data-theme-mode="dark"', data)
        self.assertIn(b'data-theme-palette="ocean"', data)
        self.assertNotIn(b"Alpha", data)  # anonymous still sees nothing
        # random picks a different curated palette, keeps mode
        status, headers, _ = self.req("POST", "/theme", urlencode(
            {"csrf_token": token, "mode": "dark", "palette": "ocean",
             "action": "random", "return_to": "/"}),
            dict(form, Cookie=cookie + "; ps_theme=dark:ocean"))
        self.assertEqual(303, status)
        picked = [c for c in self.header(headers, "Set-Cookie")
                  if c.startswith("ps_theme=")][0]
        mode, palette = app.parse_theme(
            picked.split(";")[0].split("=", 1)[1])
        self.assertEqual(mode, "dark")
        self.assertIn(palette, app.THEME_PALETTES)
        self.assertNotEqual(palette, "ocean")

    def test_theme_post_csrf_and_open_redirect_guards(self):
        cookie, token = self.theme_session()
        form = {"Content-Type": "application/x-www-form-urlencoded",
                "Cookie": cookie}
        # no / wrong CSRF token -> refused, no theme cookie
        for bad in ("", "0" * 64):
            status, headers, _ = self.req("POST", "/theme", urlencode(
                {"csrf_token": bad, "mode": "dark",
                 "palette": "ocean", "return_to": "/"}), form)
            self.assertEqual(403, status)
            self.assertFalse([c for c in self.header(headers, "Set-Cookie")
                              if c.startswith("ps_theme=")])
        # external return target falls back to /
        status, headers, _ = self.req("POST", "/theme", urlencode(
            {"csrf_token": token, "mode": "light", "palette": "rose",
             "action": "apply",
             "return_to": "https://evil.example/phish"}), form)
        self.assertEqual(303, status)
        self.assertEqual(self.header(headers, "Location"), ["/"])
        # invalid mode/palette fall back to defaults in the cookie
        status, headers, _ = self.req("POST", "/theme", urlencode(
            {"csrf_token": token, "mode": "bogus", "palette": "nope",
             "action": "apply", "return_to": "/login"}), form)
        self.assertEqual(303, status)
        picked = [c for c in self.header(headers, "Set-Cookie")
                  if c.startswith("ps_theme=")][0]
        self.assertIn("ps_theme=system:ailinux", picked)

    def test_consent_page_themed_csp_unchanged(self):
        reg = self.board.oauth_register_client(
            "TestAI", ["https://chatgpt.com/callback"])
        req = self.board.oauth_create_request(
            reg["client_id"], "https://chatgpt.com/callback",
            "projectsheets", app.RESOURCE_URL, "x" * 43, "S256",
            "state1", None, None, "agent")
        status, headers, data = self.req(
            "GET", "/oauth/consent?request_id=" + req["request_id"],
            headers={"Cookie": "ps_theme=dark:violet"})
        self.assertEqual(200, status)
        self.assertIn(b'data-theme-palette="violet"', data)
        self.assertIn(b"Random colors", data)
        self.assertNotIn(b"Alpha", data)
        csps = self.header(headers, "Content-Security-Policy")
        self.assertEqual(len(csps), 1)
        self.assertIn("form-action 'self' https://projectsheets.ailinux.me "
                      "https://ailinux.me https://login.ailinux.me https://chatgpt.com",
                      csps[0])


if __name__ == "__main__":
    unittest.main()
