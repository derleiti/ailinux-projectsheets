"""Slice 23: human-readable web UI (tabs, highlights, cards).

Server-rendered, no JavaScript, no external assets. These tests pin
the visible structure and prove the old safety rules still hold:
anonymous sees no project names and no write forms, foreign projects
stay invisible, everything user-controlled stays escaped, and every
pre-existing form action is still reachable from some tab.
"""
import re
import unittest

import app
from app import Board, web_ui, login_ui


class Slice23Ui(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.pid = self.b.create_project(
            "alpha", "Alpha", "Ship the UI", "markus")
        self.pid2 = self.b.create_project(
            "beta", "BetaSecret", "foreign", "alice")
        self.gate = self.b.create_entry(
            "markus", self.pid, "todo", "Merge gate decision",
            "Please decide. " * 60, priority="kritisch",
            gate="merge_deploy")
        self.hot = self.b.create_entry(
            "markus", self.pid, "todo", "Urgent fix", "broken",
            priority="hoch")
        self.b.create_entry(
            "markus", self.pid, "status", "Slice deployed", "green")
        self.b.grant("nova", self.pid)
        self.b.create_entry(
            "markus", self.pid, "todo", "<script>alert(1)</script>",
            "xss <img src=x onerror=alert(1)>")

    def page(self, tab="overview", **kw):
        return web_ui(self.b, user="markus", csrf="csrf-x",
                      tab=tab, **kw).decode()

    def test_overview_highlights_and_tabs(self):
        page = self.page()
        for label in ("Overview", "Projects", "Tasks", "Status",
                      "Goals", "Design", "Implementation", "Prompts",
                      "Chat", "Audit", "Source code", "Connect AI",
                      "Settings"):
            self.assertIn(label, page)
        self.assertIn("Needs your decision", page)
        self.assertIn("Gates waiting for you", page)
        self.assertIn("Merge gate decision", page)
        self.assertIn("Gate: waiting for you (merge_deploy)", page)
        self.assertIn("critical priority", page)
        self.assertIn("High priority", page)
        self.assertIn("Urgent fix", page)
        self.assertIn("Latest activity", page)
        self.assertIn("Slice deployed", page)
        self.assertIn('aria-current="page"', page)
        self.assertIn('name="viewport"', page)
        self.assertIn("Signed in as markus", page)
        self.assertIn('action="/logout"', page)

    def test_tab_counts_and_deep_links(self):
        page = self.page("todo")
        self.assertIn("/?tab=todo", page)
        self.assertIn("/?tab=status", page)
        # 3 open tasks (gate + hot + xss entry)
        self.assertRegex(page, r'Tasks<span class="count[^"]*">3</span>')
        self.assertIn("/?tab=projects", page)
        # unknown tab falls back to overview, never errors
        self.assertIn("Needs your decision", self.page("bogus"))

    def test_entry_cards_truncate_and_keep_edit(self):
        page = self.page("todo")
        self.assertIn("Full text", page)
        self.assertIn("Edit entry #", page)
        self.assertIn('action="/web/entries/update"', page)
        self.assertIn('action="/web/entries/delete"', page)
        # shortened preview plus full text behind <details>
        self.assertIn("…", page)
        self.assertGreater(page.count("Please decide."), 10)

    def test_escaping_everywhere(self):
        for tab in ("overview", "todo", "projects", "chat"):
            page = self.page(tab)
            self.assertNotIn("<script>alert", page, tab)
            self.assertNotIn("<img src=x", page, tab)
        self.assertIn("&lt;script&gt;", self.page("todo"))

    def test_anonymous_and_foreign_isolation(self):
        anon = web_ui(self.b).decode()
        self.assertNotIn("Alpha", anon)
        self.assertNotIn("BetaSecret", anon)
        self.assertNotIn('action="/web/entries"', anon)
        self.assertNotIn('action="/web/import/github"', anon)
        self.assertNotIn("Source code", anon)
        self.assertIn('href="/login"', anon)
        for tab in ("overview", "projects", "todo", "status",
                    "chat", "source", "connect", "settings"):
            self.assertNotIn("BetaSecret", self.page(tab), tab)
        # a foreign project id in the URL selects nothing foreign
        page = self.page("todo", project_id=self.pid2)
        self.assertNotIn("BetaSecret", page)

    def test_project_search_and_cards(self):
        page = self.page("projects", q="alpha")
        self.assertIn("Alpha", page)
        self.assertIn("Ship the UI", page)
        self.assertIn("gate(s) waiting for you", page)
        none = self.page("projects", q="no-such-project")
        self.assertIn("No project matches", none)
        self.assertNotIn("Alpha", none.split("No project matches")[1])

    def test_all_forms_still_reachable(self):
        actions = set()
        for tab in ("overview", "projects", "todo", "status",
                    "ziele", "design", "implementierung",
                    "folgeprompts", "chat", "audit", "source",
                    "connect", "settings"):
            actions.update(re.findall(
                r'action="(/[^"]+)"', self.page(tab)))
        for expected in ("/logout", "/web/import/github",
                         "/web/projects", "/web/projects/update",
                         "/web/projects/delete", "/web/entries",
                         "/web/entries/update", "/web/entries/delete",
                         "/web/chat", "/web/auto-reprompt",
                         "/web/grants/delete"):
            self.assertIn(expected, actions)
        # follow-up and chat edit/delete need rows to render
        self.b.web_chat_post("markus", self.pid, "hello team")
        chat = self.page("chat")
        self.assertIn('action="/web/chat/update"', chat)
        self.assertIn('action="/web/chat/delete"', chat)
        self.assertIn("Group chat", chat)
        prompts = self.page("folgeprompts")
        self.assertIn("Follow-up prompt store", prompts)

    def test_no_external_assets_no_javascript(self):
        for tab in ("overview", "todo", "connect"):
            page = self.page(tab)
            self.assertNotIn("<script", page, tab)
            self.assertNotIn("<link", page, tab)
            self.assertNotIn("<img", page, tab)
            self.assertNotRegex(page, r'(src|href)="https?://[^"]*'
                                      r'\.(css|js|png|jpg|svg|woff)')
        self.assertIn(app.RESOURCE_URL, self.page("connect"))
        self.assertIn("Connect your AI", self.page("connect"))

    def test_login_page_styled_without_password(self):
        page = login_ui(self.b).decode()
        self.assertIn('name="viewport"', page)
        self.assertIn("AILinux ProjectSheets", page)
        self.assertNotIn('type="password"', page)

    def test_csp_headers_unchanged(self):
        # The UI needs only inline styles; the policies themselves
        # must not widen for the redesign.
        import inspect
        src = inspect.getsource(app.H._web_headers)
        self.assertIn("default-src 'none'; style-src 'unsafe-inline'",
                      src)
        self.assertIn("form-action 'self' https://ailinux.me "
                      "https://login.ailinux.me", src)
        src = inspect.getsource(app.H._oauth_headers)
        self.assertIn("form_action_origin", src)
        self.assertNotIn("https:;", src)
        self.assertNotIn("unsafe-eval", src)


if __name__ == "__main__":
    unittest.main()
