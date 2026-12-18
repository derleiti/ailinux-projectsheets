"""Slice 13: web edit/delete everything + multi-user AILinux onboarding.

Order is binding: AILinux login first, then own-project selection.
Unauthenticated consent/web surfaces show no project names.
"""
import base64, hashlib, http.client, sys, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, "..")
import app
from app import (Board, BASE_URL, RESOURCE_URL, OAUTH_SCOPE, consent_ui,
                 web_ui, sign_wordpress_assertion)

SECRET = "slice13-test-secret"


def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def assertion(request_id, decision="login", sub="alice", sub_id=7,
              is_admin=False, purpose="projectsheets_consent", **over):
    now = int(time.time())
    payload = {"iss": "https://ailinux.me", "site": "https://ailinux.me",
               "aud": BASE_URL, "purpose": purpose,
               "request_id": request_id, "decision": decision,
               "sub": sub, "sub_id": sub_id, "is_admin": is_admin,
               "roles": ["subscriber"], "iat": now, "exp": now + 300,
               "nonce": "nonce-" + str(time.time_ns())}
    payload.update(over)
    return sign_wordpress_assertion(payload, SECRET)


class Slice13Board(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_secret=SECRET)
        self.mine = self.b.create_project("alpha", "Alpha", "g", "alice",
                                          owner_wp_id=7)
        self.foreign = self.b.create_project("beta", "BetaSecret", "g",
                                             "markus", owner_wp_id=1)
        self.b.grant("alice::agent-x", self.mine, "agent")
        self.b.ack("alice::agent-x", self.mine)

    def oauth_req(self, agent="agent-x"):
        client = self.b.oauth_register_client("Muse", ["https://c.example/cb"])
        req = self.b.oauth_create_request(
            client["client_id"], "https://c.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "st", agent)
        return client, req

    # --- consent order / no leak ---
    def test_consent_pre_login_shows_no_projects(self):
        _, req = self.oauth_req()
        page = consent_ui(self.b, req["request_id"]).decode()
        self.assertNotIn("Alpha", page)
        self.assertNotIn("BetaSecret", page)
        self.assertNotIn("projectsheets_projects", page)
        self.assertIn("Sign in with your AILinux account first", page)
        d = self.b.oauth_consent_details(req["request_id"])
        self.assertEqual([], d["available_projects"])
        self.assertEqual([], d["projects"])

    def test_login_first_then_own_projects_only(self):
        client, req = self.oauth_req()
        csrf = self.b.consent_csrf_token(req["request_id"])
        login = self.b.consent_login_complete(
            req["request_id"], csrf,
            {"assertion": assertion(req["request_id"])})
        info = self.b.consent_session_info(req["request_id"],
                                           login["consent_token"])
        self.assertEqual({"user": "alice", "wp_user_id": 7}, info)
        page = consent_ui(self.b, req["request_id"], consent_info=info,
                          consent_token=login["consent_token"]).decode()
        self.assertIn("Alpha", page)            # own project selectable
        self.assertNotIn("BetaSecret", page)    # foreign never shown
        scsrf = self.b.consent_session_csrf(login["consent_token"])
        # foreign selection rejected, session stays usable
        with self.assertRaises(PermissionError):
            self.b.consent_decide_session(
                req["request_id"], login["consent_token"], scsrf,
                approved=True, project_ids=[self.foreign])
        # bad session csrf rejected
        with self.assertRaises(PermissionError):
            self.b.consent_decide_session(
                req["request_id"], login["consent_token"], "wrong",
                approved=True, project_ids=[self.mine])
        approved = self.b.consent_decide_session(
            req["request_id"], login["consent_token"], scsrf,
            approved=True, project_ids=[self.mine])
        self.assertEqual("alice::agent-x", approved["agent"])
        tokens = self.b.oauth_exchange_code(
            approved["code"], client["client_id"], "https://c.example/cb",
            "v" * 50, RESOURCE_URL)
        self.assertEqual("alice::agent-x",
                         self.b.agent_for(tokens["access_token"]))
        grant = self.b.db.execute(
            "SELECT owner_wp_id FROM grants WHERE agent=? AND project_id=?",
            ("alice::agent-x", self.mine)).fetchone()
        self.assertEqual(7, grant[0])  # grant bound to same WP user id
        self.assertIsNone(self.b.role("alice::agent-x", self.foreign))
        # consent session is one-time
        self.assertIsNone(self.b.consent_session_info(
            req["request_id"], login["consent_token"]))

    def test_same_agent_two_owners_never_merges_grants(self):
        for sub, sub_id, pid in (("alice", 7, self.mine),
                                 ("markus", 1, self.foreign)):
            client, req = self.oauth_req()
            csrf = self.b.consent_csrf_token(req["request_id"])
            login = self.b.consent_login_complete(
                req["request_id"], csrf,
                {"assertion": assertion(req["request_id"], sub=sub,
                                        sub_id=sub_id)})
            approved = self.b.consent_decide_session(
                req["request_id"], login["consent_token"],
                self.b.consent_session_csrf(login["consent_token"]),
                approved=True, project_ids=[pid])
            tokens = self.b.oauth_exchange_code(
                approved["code"], client["client_id"], "https://c.example/cb",
                "v" * 50, RESOURCE_URL)
            agent = self.b.agent_for(tokens["access_token"])
            self.assertEqual(f"{sub}::agent-x", agent)
            self.assertEqual([pid],
                             [p["id"] for p in self.b.overview(agent)["projects"]])

    def test_non_admin_web_login_own_projects_only(self):
        start = self.b.web_login_start()
        result = self.b.web_login_complete(
            start["challenge"], start["csrf_token"],
            {"assertion": assertion(start["challenge"], decision="approve",
                                    purpose="projectsheets_web_login")})
        self.assertEqual(7, result["wp_user_id"])
        self.assertFalse(result["is_admin"])
        info = self.b.web_session_info(result["session_token"])
        self.assertEqual(7, info["wp_user_id"])
        page = web_ui(self.b, user="alice", csrf="x", wp_id=7).decode()
        self.assertIn("Alpha", page)
        self.assertNotIn("BetaSecret", page)
        anon = web_ui(self.b).decode()
        self.assertNotIn("Alpha", anon)
        self.assertNotIn("BetaSecret", anon)

    # --- web edit/delete ---
    def test_web_edit_delete_everything_owner_only(self):
        b, pid = self.b, self.mine
        proj = b.web_update_project("alice", pid, "Alpha Neu", "Ziel2", wp_id=7)
        self.assertEqual("Alpha Neu", proj["name"])
        eid = b.web_create_entry("alice", pid, "todo", "E1", "Text",
                                 gate="deploy", wp_id=7)
        e = b.web_update_entry("alice", eid,
                               {"title": "E1b", "sheet": "status",
                                "priority": "hoch", "gate": "deploy",
                                "body": "Text2"}, 1,
                               evidence="Beleg", wp_id=7)
        self.assertEqual(("status", "Beleg"), (e["sheet"], e["evidence"]))
        # foreign user edits/deletes nothing
        for fn in (lambda: b.web_update_project("markus", pid, "X", wp_id=1),
                   lambda: b.web_delete_entry("markus", eid, True, wp_id=1),
                   lambda: b.web_delete_project("markus", pid, "Alpha Neu",
                                                wp_id=1)):
            with self.assertRaises(PermissionError):
                fn()
        # delete needs confirmation
        with self.assertRaises(PermissionError):
            b.web_delete_entry("alice", eid, False, wp_id=7)
        mid = b.web_chat_post("alice", pid, "Hallo", [eid], wp_id=7)
        edited = b.web_chat_update("alice", mid, "Hallo v2", wp_id=7)
        self.assertTrue(edited["edited_at"])
        fid = b.followup_store("alice::agent-x", pid, "team", "Prompt",
                               "grund", title="T")
        fu = b.web_followup_update(
            "alice", fid, {"title": "T2", "prompt": "Prompt2",
                           "reason": "grund2", "target": "team",
                           "status": "freigegeben"}, wp_id=7)
        self.assertEqual(("T2", "freigegeben"), (fu["title"], fu["status"]))
        # auto-reprompt switch + pause via web
        st = b.web_auto_reprompt_set("alice", pid, True, 60, wp_id=7)
        self.assertTrue(st["enabled"])
        st = b.web_auto_reprompt_pause("alice", pid, "alice::agent-x",
                                       True, wp_id=7)
        self.assertIn("alice::agent-x", st["paused_agents"])
        b.web_auto_reprompt_set("alice", pid, False, wp_id=7)
        # deletes with audit trail
        b.web_chat_delete("alice", mid, True, wp_id=7)
        b.web_followup_delete("alice", fid, True, wp_id=7)
        b.web_delete_entry("alice", eid, True, wp_id=7)
        actions = [a["action"] for a in b.audit_list("alice", pid)]
        for action in ("project_update", "chat_update", "chat_delete",
                       "followup_update", "followup_delete", "entry_delete"):
            self.assertIn(action, actions)

    def test_grant_revoke_sticks_through_refresh(self):
        client, req = self.oauth_req()
        csrf = self.b.consent_csrf_token(req["request_id"])
        login = self.b.consent_login_complete(
            req["request_id"], csrf, {"assertion": assertion(req["request_id"])})
        approved = self.b.consent_decide_session(
            req["request_id"], login["consent_token"],
            self.b.consent_session_csrf(login["consent_token"]),
            approved=True, project_ids=[self.mine])
        tokens = self.b.oauth_exchange_code(
            approved["code"], client["client_id"], "https://c.example/cb",
            "v" * 50, RESOURCE_URL)
        self.b.web_revoke_grant("alice", self.mine, "alice::agent-x",
                                True, wp_id=7)
        self.assertIsNone(self.b.role("alice::agent-x", self.mine))
        with self.assertRaises(PermissionError):
            self.b.oauth_refresh_token(tokens["refresh_token"],
                                       client["client_id"], RESOURCE_URL)
        with self.assertRaises(PermissionError):  # owner grant protected
            self.b.web_revoke_grant("alice", self.mine, "alice", True, wp_id=7)

    def test_project_delete_cascade_and_typed_name(self):
        b = self.b
        pid = b.web_create_project("alice", "Weg Damit", "g", wp_id=7)
        eid = b.web_create_entry("alice", pid, "todo", "E", wp_id=7)
        b.web_chat_post("alice", pid, "chat", [eid], wp_id=7)
        with self.assertRaises(PermissionError):
            b.web_delete_project("alice", pid, "falsch", wp_id=7)
        b.web_delete_project("alice", pid, "Weg Damit", wp_id=7)
        self.assertIsNone(b.db.execute(
            "SELECT 1 FROM projects WHERE id=?", (pid,)).fetchone())
        for table in ("entries", "chat_messages", "grants", "sheets"):
            self.assertEqual(0, b.db.execute(
                f"SELECT COUNT(*) FROM {table} WHERE project_id=?",
                (pid,)).fetchone()[0], table)
        # audit history survives (append-only)
        self.assertTrue(b.db.execute(
            "SELECT 1 FROM audit WHERE action='project_delete' "
            "AND project_id=?", (pid,)).fetchone())


class Slice13Http(unittest.TestCase):
    def setUp(self):
        self.board = Board(wordpress_proof_secret=SECRET)
        self.mine = self.board.create_project("alpha", "Alpha", "g", "alice",
                                              owner_wp_id=7)
        self.foreign = self.board.create_project("beta", "BetaSecret", "g",
                                                 "markus", owner_wp_id=1)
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
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse(); data = r.read(); conn.close()
        return r.status, dict(r.getheaders()), data

    def test_http_consent_login_first_and_web_401_403(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        client = self.board.oauth_register_client("Muse",
                                                  ["https://c.example/cb"])
        req = self.board.oauth_create_request(
            client["client_id"], "https://c.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "st", "agent-x")
        rid = req["request_id"]
        # unauthenticated consent: no project names
        status, _, data = self.req("GET", f"/oauth/consent?request_id={rid}")
        self.assertEqual(200, status)
        self.assertNotIn(b"Alpha", data)
        self.assertNotIn(b"BetaSecret", data)
        # login callback sets consent cookie, then own projects only
        csrf = self.board.consent_csrf_token(rid)
        status, headers, _ = self.req(
            "POST", "/oauth/consent/login-callback", urlencode(
                {"request_id": rid, "csrf_token": csrf,
                 "assertion": assertion(rid)}), form)
        self.assertEqual(303, status)
        cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        status, _, data = self.req(
            "GET", f"/oauth/consent?request_id={rid}",
            headers={"Cookie": cookie})
        self.assertIn(b"Alpha", data)
        self.assertNotIn(b"BetaSecret", data)
        # web write without session -> 401; foreign owner -> 403
        status, _, _ = self.req("POST", "/web/entries/delete", urlencode(
            {"entry_id": 1, "confirm": "1"}), form)
        self.assertEqual(401, status)
        start = self.board.web_login_start()
        login = self.board.web_login_complete(
            start["challenge"], start["csrf_token"],
            {"assertion": assertion(start["challenge"], decision="approve",
                                    purpose="projectsheets_web_login")})
        token = login["session_token"]
        auth = dict(form, Cookie=f"ps_session={token}")
        wcsrf = self.board.web_csrf_token(token)
        eid = self.board.web_create_entry("markus", self.foreign, "todo",
                                          "Fremd", wp_id=1)
        status, _, _ = self.req("POST", "/web/entries/delete", urlencode(
            {"csrf_token": wcsrf, "entry_id": eid, "confirm": "1"}), auth)
        self.assertEqual(403, status)
        # bad CSRF -> 403
        status, _, _ = self.req("POST", "/web/projects/delete", urlencode(
            {"csrf_token": "wrong", "project_id": self.mine,
             "confirm_name": "Alpha"}), auth)
        self.assertEqual(403, status)
        # own delete works over HTTP
        own_eid = self.board.web_create_entry("alice", self.mine, "todo",
                                              "Eigen", wp_id=7)
        status, _, _ = self.req("POST", "/web/entries/delete", urlencode(
            {"csrf_token": wcsrf, "entry_id": own_eid, "confirm": "1"}), auth)
        self.assertEqual(303, status)


if __name__ == "__main__":
    unittest.main()
