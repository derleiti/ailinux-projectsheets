import base64, hashlib, sys, unittest
sys.path.insert(0, "..")
import app
from app import (Board, RESOURCE_URL, OAUTH_SCOPE, consent_ui, mcp_handle,
                 normalize_scope, scope_allows_write,
                 authorization_server_metadata, protected_resource_metadata)

def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()

class Scopes(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.pid = self.b.create_project("alpha", "Alpha", "g", "markus")
        self.client = self.b.oauth_register_client(
            "Muse", ["https://c.example/cb"], scope="projectsheets:read")
        self.b.grant("agent-x", self.pid)

    def request(self, scope):
        return self.b.oauth_create_request(
            self.client["client_id"], "https://c.example/cb", scope,
            RESOURCE_URL, pkce("v" * 50), "S256", "st")

    def test_normalize(self):
        self.assertEqual("projectsheets:read",
                         normalize_scope("projectsheets:read"))
        self.assertEqual("projectsheets:read projectsheets:write",
                         normalize_scope("projectsheets:write"))
        self.assertEqual(
            "projectsheets:read projectsheets:write projectsheets:admin",
            normalize_scope("projectsheets:admin"))
        self.assertEqual(OAUTH_SCOPE, normalize_scope("mcp"))
        self.assertEqual(OAUTH_SCOPE, normalize_scope(""))
        self.assertEqual(OAUTH_SCOPE, normalize_scope("openid admin"))
        # legacy never mapped to new; unknown dropped beside new
        self.assertNotIn("projectsheets:read", normalize_scope("mcp").split())
        self.assertEqual("projectsheets:read",
                         normalize_scope("openid projectsheets:read"))

    def test_metadata_and_dcr(self):
        for meta in (authorization_server_metadata(False),
                     protected_resource_metadata()):
            for sc in ("projectsheets", "mcp", "projectsheets:read",
                       "projectsheets:write", "projectsheets:admin"):
                self.assertIn(sc, meta["scopes_supported"])
        self.assertEqual("projectsheets:read", self.client["scope"])

    def test_consent_copy_admin_warning(self):
        page = consent_ui(self.b, self.request("projectsheets:read")
                          ["request_id"]).decode()
        self.assertIn("Read only", page)
        self.assertIn("Fresh consent", page)
        self.assertNotIn("Warning: ADMIN", page)
        page = consent_ui(self.b, self.request("projectsheets:admin")
                          ["request_id"]).decode()
        self.assertIn("Warning: ADMIN scope requested", page)

    def test_read_token_enforcement_and_introspection_scope(self):
        with self.b.lock:
            tok = self.b._oauth_issue_tokens_locked(
                "agent-x", self.client["client_id"], "projectsheets:read",
                RESOURCE_URL, [self.pid], "agent")
            self.b.db.commit()
        self.assertEqual("projectsheets:read",
                         self.b.token_scope(tok["access_token"]))
        caller = self.b.oauth_register_client(
            "Intel", ["https://i.example/cb"],
            token_endpoint_auth_method="client_secret_basic")
        self.b.introspection_enabled = True
        self.b.introspection_clients = {caller["client_id"]}
        r = self.b.oauth_introspect(tok["access_token"],
                                    caller["client_id"],
                                    caller["client_secret"])
        self.assertTrue(r["active"])
        self.assertEqual("projectsheets:read", r["scope"])
        # tools/list filtered, write call denied, read call allowed
        _, resp = mcp_handle(self.b, "agent-x",
                             {"jsonrpc": "2.0", "id": 1,
                              "method": "tools/list"},
                             scope="projectsheets:read")
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertIn("board_whoami", names)
        self.assertNotIn("board_create_entry", names)
        _, resp = mcp_handle(self.b, "agent-x",
                             {"jsonrpc": "2.0", "id": 2,
                              "method": "tools/call",
                              "params": {"name": "board_create_entry",
                                         "arguments": {}}},
                             scope="projectsheets:read")
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual("insufficient_scope",
                         resp["result"]["structuredContent"]["error"])
        _, resp = mcp_handle(self.b, "agent-x",
                             {"jsonrpc": "2.0", "id": 3,
                              "method": "tools/call",
                              "params": {"name": "board_whoami",
                                         "arguments": {}}},
                             scope="projectsheets:read")
        self.assertFalse(resp["result"]["isError"])

    def test_legacy_and_write_unchanged(self):
        self.assertTrue(scope_allows_write(None))
        self.assertTrue(scope_allows_write("projectsheets"))
        self.assertTrue(scope_allows_write(
            "projectsheets:read projectsheets:write"))
        self.assertFalse(scope_allows_write("projectsheets:read"))
        _, resp = mcp_handle(self.b, "agent-x",
                             {"jsonrpc": "2.0", "id": 1,
                              "method": "tools/list"}, scope="projectsheets")
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertIn("board_create_entry", names)

if __name__ == "__main__":
    unittest.main()
