"""Slice 17: GitHub import of public repos as owner projects.

Markus 2026-12-18 12:25 CET: import all public repos of derleiti as
projects with GitHub data. Owner web UI only, no token, public repos
via api.github.com with pagination and honest rate-limit errors.
Idempotent via stored GitHub repo id/URL; manually created projects
are adopted (GitHub data added) without overwriting name/goal.
No AI grants are created by the import.
"""
import http.client, sys, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import urlencode

sys.path.insert(0, "..")
import app
from app import Board, BASE_URL, sign_wordpress_assertion

SECRET="slice17-test-secret"


def repo(rid, name, **over):
    d = {"id": rid, "name": name, "full_name": f"derleiti/{name}",
         "html_url": f"https://github.com/derleiti/{name}",
         "description": f"About {name}", "language": "Python",
         "default_branch": "main", "visibility": "public",
         "private": False, "open_issues_count": 3,
         "stargazers_count": 5, "forks_count": 1,
         "pushed_at": "2026-12-18T10:00:00Z",
         "archived": False, "fork": False}
    d.update(over); return d


class FakeGitHub:
    def __init__(self, pages):
        self.pages = pages; self.calls = []
    def __call__(self, username, page):
        self.calls.append((username, page))
        return self.pages[page - 1] if page <= len(self.pages) else []


class Slice17Import(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_secret=SECRET)
        self.manual = self.b.create_project(
            "triforce-dev-mcp", "triforce dev mcp", "manual goal", "markus")
        self.fake = FakeGitHub([
            [repo(11, "triforce-dev-mcp"), repo(12, "ai-adventure")],
            [repo(13, "ailinux-helper", language="Kotlin", fork=True)],
        ])
        self.b.github_fetcher = self.fake

    def projects(self):
        return {p["slug"]: p for p in self.b.owner_projects("markus")}

    def test_import_pagination_adopt_and_create(self):
        result = self.b.github_import("markus", "derleiti")
        self.assertEqual([("derleiti", 1), ("derleiti", 2), ("derleiti", 3)],
                         self.fake.calls)
        self.assertEqual(3, result["total"])
        self.assertEqual(2, result["created"])
        self.assertEqual(1, result["adopted"])
        ps = self.projects()
        self.assertEqual({"triforce-dev-mcp", "ai-adventure",
                          "ailinux-helper"}, set(ps))
        # manual project adopted, name/goal untouched
        self.assertEqual("triforce dev mcp", ps["triforce-dev-mcp"]["name"])
        self.assertEqual("manual goal", ps["triforce-dev-mcp"]["goal"])
        self.assertEqual(11, ps["triforce-dev-mcp"]["github_repo_id"])
        # new project from repo data
        adv = ps["ai-adventure"]
        self.assertEqual("ai-adventure", adv["name"])
        self.assertIn("About ai-adventure", adv["goal"])
        self.assertIn("https://github.com/derleiti/ai-adventure", adv["goal"])
        # status entry with GitHub data, honest issues label
        rows = self.b.db.execute(
            "SELECT * FROM entries WHERE project_id=? AND sheet='status'",
            (adv["id"],)).fetchall()
        self.assertEqual(1, len(rows))
        body = rows[0]["body"]
        for needle in ("https://github.com/derleiti/ai-adventure",
                       "Language: Python", "Default branch: main",
                       "Visibility: public",
                       "Open issues (incl. pull requests): 3",
                       "Stars: 5", "Forks: 1",
                       "Last push: 2026-12-18T10:00:00Z",
                       "Archived: no", "Fork: no", "Imported at:"):
            self.assertIn(needle, body)
        # no AI grants created, owner only
        grants = self.b.db.execute(
            "SELECT agent,role FROM grants WHERE project_id=?",
            (adv["id"],)).fetchall()
        self.assertEqual([("markus", "owner")],
                         [(g[0], g[1]) for g in grants])
        # audit written
        actions = [r[0] for r in self.b.db.execute(
            "SELECT action FROM audit WHERE action LIKE 'github_import%'")]
        self.assertTrue(actions)

    def test_reimport_updates_without_duplicates(self):
        self.b.github_import("markus", "derleiti")
        self.fake.pages = [[
            repo(11, "triforce-dev-mcp", description="new desc"),
            repo(12, "ai-adventure", stargazers_count=99,
                 description="changed"),
            repo(13, "ailinux-helper", language="Kotlin", fork=True)]]
        result = self.b.github_import("markus", "derleiti")
        self.assertEqual(0, result["created"])
        self.assertEqual(3, len(self.projects()))
        ps = self.projects()
        self.assertEqual("manual goal", ps["triforce-dev-mcp"]["goal"])
        self.assertIn("changed", ps["ai-adventure"]["goal"])
        rows = self.b.db.execute(
            "SELECT * FROM entries WHERE project_id=? AND sheet='status'",
            (ps["ai-adventure"]["id"],)).fetchall()
        self.assertEqual(1, len(rows))  # updated, not flooded
        self.assertIn("Stars: 99", rows[0]["body"])

    def test_rate_limit_and_invalid_username_honest(self):
        def limited(username, page):
            raise app.GithubImportError(
                "GitHub rate limit reached (unauthenticated). "
                "Try again after 2026-12-18 13:00 UTC.")
        self.b.github_fetcher = limited
        with self.assertRaises(app.GithubImportError):
            self.b.github_import("markus", "derleiti")
        self.assertEqual(1, len(self.projects()))  # nothing half-imported
        self.b.github_fetcher = self.fake
        for bad in ("../etc", "a/b", "-bad", "bad-", "", "x" * 40,
                    "https://evil.example"):
            with self.assertRaises(ValueError, msg=bad):
                self.b.github_import("markus", bad)
        self.assertEqual([], self.fake.calls)


class Slice17Http(unittest.TestCase):
    def setUp(self):
        self.board = Board(wordpress_proof_secret=SECRET)
        self.board.github_fetcher = FakeGitHub([[repo(21, "ai-adventure")]])
        self.old = app.BOARD; app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.form = {"Content-Type": "application/x-www-form-urlencoded"}

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse(); data = r.read(); conn.close()
        return r.status, dict(r.getheaders()), data

    def login_cookie(self):
        start = self.board.web_login_start()
        now = int(time.time())
        payload = {"iss": "https://ailinux.me", "site": "https://ailinux.me",
                   "aud": BASE_URL, "purpose": "projectsheets_web_login",
                   "request_id": start["challenge"], "decision": "approve",
                   "sub": "markus", "sub_id": 1, "is_admin": True,
                   "roles": ["administrator"], "iat": now, "exp": now + 300,
                   "nonce": "nonce-slice17-" + str(time.time_ns())}
        result = self.board.web_login_complete(
            start["challenge"], start["csrf_token"],
            {"assertion": sign_wordpress_assertion(payload, SECRET)})
        return result["session_token"]

    def test_import_requires_login_and_csrf(self):
        body = urlencode({"github_username": "derleiti",
                          "csrf_token": "x"})
        status, _, _ = self.req("POST", "/web/import/github", body, self.form)
        self.assertEqual(401, status)
        token = self.login_cookie()
        hdrs = dict(self.form); hdrs["Cookie"] = f"ps_session={token}"
        status, _, _ = self.req("POST", "/web/import/github", body, hdrs)
        self.assertEqual(403, status)  # wrong CSRF
        self.assertEqual([], self.board.owner_projects("markus"))
        # form present in English web UI with default username
        status, _, data = self.req("GET", "/", headers=hdrs)
        self.assertEqual(200, status)
        self.assertIn(b"Import from GitHub", data)
        self.assertIn(b'value="derleiti"', data)
        # correct CSRF imports
        body = urlencode({"github_username": "derleiti",
                          "csrf_token": self.board.web_csrf_token(token)})
        status, hdrs_out, _ = self.req("POST", "/web/import/github",
                                       body, hdrs)
        self.assertEqual(303, status)
        self.assertIn("msg=Imported", hdrs_out["Location"])
        self.assertEqual(1, len(self.board.owner_projects("markus")))


if __name__ == "__main__":
    unittest.main()
