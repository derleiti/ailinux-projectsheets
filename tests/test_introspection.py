import base64, http.client, json, sys, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import urlencode
sys.path.insert(0, "..")
import app
from app import Board, RESOURCE_URL, OAUTH_SCOPE, ISSUER_URL, IntrospectionError


def make_board(enabled=True, rate=600):
    board = Board(introspection_enabled=enabled,
                  introspection_rate_per_minute=rate)
    pid = board.create_project("alpha", "Alpha", "g", "markus")
    other = board.create_project("beta", "Beta", "g", "markus")
    board.grant("agent-x", pid)
    board.grant("agent-x", other)  # granted, but not in token consent
    user_client = board.oauth_register_client(
        "Muse", ["https://c.example/cb"])
    with board.lock:
        tokens = board._oauth_issue_tokens_locked(
            "agent-x", user_client["client_id"], OAUTH_SCOPE,
            RESOURCE_URL, [pid], "agent")
        board.db.commit()
    caller = board.oauth_register_client(
        "Intelligence", ["https://intel.example/cb"],
        token_endpoint_auth_method="client_secret_basic")
    board.introspection_clients = {caller["client_id"]}
    return board, pid, other, tokens, caller


class IntrospectionBoard(unittest.TestCase):
    def test_active_claims_and_grant_intersection(self):
        b, pid, other, tokens, caller = make_board()
        r = b.oauth_introspect(tokens["access_token"],
                               caller["client_id"], caller["client_secret"])
        self.assertTrue(r["active"])
        self.assertEqual(ISSUER_URL, r["iss"])
        self.assertEqual("agent-x", r["sub"])
        self.assertEqual([RESOURCE_URL], r["aud"])
        self.assertEqual(OAUTH_SCOPE, r["scope"])
        self.assertEqual([pid], r["granted_projects"])  # not `other`
        self.assertGreater(r["exp"], int(time.time()))
        # Live grant revocation shrinks the claim immediately.
        with b.lock:
            b.db.execute("DELETE FROM grants WHERE agent='agent-x' "
                         "AND project_id=?", (pid,))
            b.db.commit()
        r = b.oauth_introspect(tokens["access_token"],
                               caller["client_id"], caller["client_secret"])
        self.assertEqual([], r["granted_projects"])

    def test_inactive_uniform(self):
        b, pid, other, tokens, caller = make_board()
        cid, sec = caller["client_id"], caller["client_secret"]
        cases = ["unknown-token", tokens["refresh_token"], ""]
        for tok in cases:
            self.assertEqual({"active": False},
                             b.oauth_introspect(tok, cid, sec))
        # Expired
        with b.lock:
            b.db.execute("UPDATE oauth_tokens SET expires_at=?",
                         (time.time() - 1,))
            b.db.commit()
        self.assertEqual({"active": False},
                         b.oauth_introspect(tokens["access_token"], cid, sec))
        # Revoked (fresh token)
        b2, _, _, tokens2, caller2 = make_board()
        b2.oauth_revoke_token(tokens2["access_token"])
        self.assertEqual({"active": False}, b2.oauth_introspect(
            tokens2["access_token"], caller2["client_id"],
            caller2["client_secret"]))
        # Foreign resource for this caller: inactive, not an error.
        b2.introspection_resources = {"https://other.example/mcp"}
        b3, _, _, tokens3, caller3 = make_board()
        b3.introspection_resources = {"https://other.example/mcp"}
        self.assertEqual({"active": False}, b3.oauth_introspect(
            tokens3["access_token"], caller3["client_id"],
            caller3["client_secret"]))

    def test_caller_auth_allowlist_rate_and_audit_hygiene(self):
        b, pid, other, tokens, caller = make_board(rate=2)
        cid, sec = caller["client_id"], caller["client_secret"]
        for bad_id, bad_sec in ((cid, "wrong"), ("nope", sec), (cid, "")):
            with self.assertRaises(IntrospectionError) as cm:
                b.oauth_introspect(tokens["access_token"], bad_id, bad_sec)
            self.assertEqual(401, cm.exception.status)
        public = b.oauth_register_client("Pub", ["https://p.example/cb"])
        b.introspection_clients.add(public["client_id"])
        with self.assertRaises(IntrospectionError) as cm:
            b.oauth_introspect(tokens["access_token"],
                               public["client_id"], "")
        self.assertEqual(401, cm.exception.status)
        b.introspection_clients.discard(cid)
        with self.assertRaises(IntrospectionError) as cm:
            b.oauth_introspect(tokens["access_token"], cid, sec)
        self.assertEqual(403, cm.exception.status)
        b.introspection_clients.add(cid)
        b.oauth_introspect(tokens["access_token"], cid, sec)
        b.oauth_introspect(tokens["access_token"], cid, sec)
        with self.assertRaises(IntrospectionError) as cm:
            b.oauth_introspect(tokens["access_token"], cid, sec)
        self.assertEqual(429, cm.exception.status)
        self.assertTrue(cm.exception.retry_after)
        audit = " ".join(r[0] or "" for r in b.db.execute(
            "SELECT detail FROM audit WHERE action='oauth_introspect'"))
        self.assertNotIn(tokens["access_token"], audit)
        self.assertNotIn(sec, audit)


class IntrospectionHttp(unittest.TestCase):
    def setUp(self):
        self.board, self.pid, _, self.tokens, self.caller = make_board()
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

    def basic(self):
        raw = f"{self.caller['client_id']}:{self.caller['client_secret']}"
        return {"Authorization": "Basic " +
                base64.b64encode(raw.encode()).decode(),
                "Content-Type": "application/x-www-form-urlencoded"}

    def test_http_flow_and_headers(self):
        status, headers, data = self.req(
            "POST", "/oauth/introspect",
            urlencode({"token": self.tokens["access_token"],
                       "token_type_hint": "access_token"}), self.basic())
        self.assertEqual(200, status)
        self.assertEqual("no-store", headers.get("Cache-Control"))
        self.assertEqual("nosniff", headers.get("X-Content-Type-Options"))
        body = json.loads(data)
        self.assertTrue(body["active"])
        self.assertEqual([self.pid], body["granted_projects"])
        # Discovery advertises only while enabled.
        status, _, data = self.req(
            "GET", "/.well-known/oauth-authorization-server")
        meta = json.loads(data)
        self.assertTrue(meta["introspection_endpoint"].endswith(
            "/oauth/introspect"))
        self.assertEqual(["client_secret_basic"],
                         meta["introspection_endpoint_auth_methods_supported"])
        # GET / query token / duplicate / wrong content type rejected.
        self.assertEqual(405, self.req("GET", "/oauth/introspect")[0])
        self.assertEqual(400, self.req(
            "POST", "/oauth/introspect?token=x",
            urlencode({"token": "y"}), self.basic())[0])
        self.assertEqual(400, self.req(
            "POST", "/oauth/introspect", "token=a&token=b",
            self.basic())[0])
        self.assertEqual(400, self.req(
            "POST", "/oauth/introspect",
            json.dumps({"token": self.tokens["access_token"]}),
            {"Content-Type": "application/json"})[0])
        # No caller auth -> 401 + challenge, no token echo.
        status, headers, data = self.req(
            "POST", "/oauth/introspect",
            urlencode({"token": self.tokens["access_token"]}),
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(401, status)
        self.assertIn("projectsheets-introspection",
                      headers.get("WWW-Authenticate", ""))
        self.assertNotIn(self.tokens["access_token"].encode(), data)

    def test_flag_off_404_and_no_advertisement(self):
        self.board.introspection_enabled = False
        status, _, _ = self.req(
            "POST", "/oauth/introspect",
            urlencode({"token": self.tokens["access_token"]}), self.basic())
        self.assertEqual(404, status)
        self.assertEqual(404, self.req("GET", "/oauth/introspect")[0])
        status, _, data = self.req(
            "GET", "/.well-known/oauth-authorization-server")
        self.assertNotIn("introspection_endpoint", json.loads(data))


if __name__ == "__main__":
    unittest.main()
