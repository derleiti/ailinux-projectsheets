"""Owner-only, read-only effective OAuth grant inventory (entry #340)."""
import base64
import hashlib
import unittest

from app import Board, OAUTH_SCOPE, RESOURCE_URL, web_ui


class OAuthConnectionInventory(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.mine = self.b.create_project("alpha", "Alpha", "", "alice", 7)
        self.new = self.b.create_project("new", "<New>", "", "alice", 7)
        self.foreign = self.b.create_project(
            "foreign", "ForeignPrivate", "", "bob", 8)

    def tearDown(self):
        self.b.db.close()

    def connect(self, user="alice", wp_id=7, pid=None, client=None,
                agent="shared"):
        pid = self.mine if pid is None else pid
        redirect = "https://client.example/cb"
        client = client or self.b.oauth_register_client(
            "<Client>", [redirect])
        verifier = "v" * 50
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        req = self.b.oauth_create_request(
            client["client_id"], redirect, OAUTH_SCOPE, RESOURCE_URL,
            challenge, "S256", "", agent)
        consent = self.b.oauth_approve(
            req["request_id"], user, project_ids=[pid],
            human_wp_id=wp_id)
        tok = self.b.oauth_exchange_code(
            consent["code"], client["client_id"], redirect, verifier,
            RESOURCE_URL)
        return client, tok

    def inventory(self):
        return self.b.web_oauth_connection_inventory("alice", 7)

    def test_partial_grants_and_new_projects(self):
        _, tok = self.connect()
        c = self.inventory()[0]
        self.assertEqual([(self.mine, "agent"), (self.new, None)],
                         [(p["id"], p["role"]) for p in c["projects"]])
        self.assertNotIn("access_token", c)
        self.assertNotIn(tok["refresh_token"], str(c))
        before = self.b.version
        page = web_ui(self.b, "alice", "csrf", wp_id=7, tab="connect").decode()
        self.assertIn("1/2 projects granted", page)
        self.assertIn("&lt;Client&gt;", page)
        self.assertIn("&lt;New&gt; — Not granted", page)
        self.assertNotIn("ForeignPrivate", page)
        self.assertEqual(before, self.b.version)

    def test_shared_agent_across_registrations_and_families(self):
        client, _ = self.connect()
        self.connect(client=client)
        self.connect(pid=self.new)
        rows = self.inventory()
        self.assertEqual(2, len(rows))
        self.assertEqual([1, 2], sorted(r["active_families"] for r in rows))
        self.assertTrue(all(r["shared_identity"] for r in rows))
        self.assertTrue(all(p["role"] == "agent" for r in rows
                            for p in r["projects"]))

    def test_foreign_and_anonymous_excluded(self):
        self.connect()
        self.connect("bob", 8, self.foreign, agent="alice::shared")
        self.assertEqual(1, len(self.inventory()))
        self.assertEqual([], self.b.web_oauth_connection_inventory(None))
        mismatch = self.b.web_oauth_connection_inventory("alice", 999)
        self.assertEqual([], mismatch)
        bob = self.b.web_oauth_connection_inventory("bob", 8)
        self.assertEqual(1, len(bob))
        self.assertEqual([self.foreign], [p["id"] for p in bob[0]["projects"]])
        anon = web_ui(self.b, tab="connect").decode()
        self.assertNotIn("OAuth connections and project access", anon)

    def test_revocation_and_refresh_show_live_grants(self):
        client, tok = self.connect()
        self.b.grant(tok["agent"], self.new)
        self.b.web_revoke_grant("alice", self.mine, tok["agent"], True, 7)
        self.assertEqual([None, "agent"],
                         [p["role"] for p in self.inventory()[0]["projects"]])
        # Old refresh has only the revoked original project; it cannot
        # silently re-grant the old project or expand its own selection.
        with self.assertRaises(PermissionError):
            self.b.oauth_refresh_token(tok["refresh_token"], client["client_id"])
        self.assertIsNone(self.b.role(tok["agent"], self.mine))

    def test_expired_connection_not_listed(self):
        self.connect()
        self.assertEqual([], self.b.web_oauth_connection_inventory(
            "alice", 7, now=10**12))

    def test_successful_refresh_keeps_inventory_current(self):
        client, tok = self.connect()
        self.b.oauth_refresh_token(tok["refresh_token"], client["client_id"])
        rows = self.inventory()
        self.assertEqual(1, len(rows))
        self.assertEqual(1, rows[0]["active_families"])
        self.assertIsNone(self.b.role(tok["agent"], self.new))

    def test_ambiguous_historical_owner_binding_is_hidden(self):
        client, _ = self.connect()
        reused_login = self.b.create_project("reused", "OtherOwner", "",
                                              "alice", 999)
        self.connect("alice", 999, reused_login, client=client)
        self.assertEqual([], self.inventory())
        self.assertEqual([], self.b.web_oauth_connection_inventory(
            "alice", 999))

    def test_new_project_after_original_consent(self):
        self.connect()
        late = self.b.create_project("late", "Late", "", "alice", 7)
        self.assertEqual((late, None), (
            self.inventory()[0]["projects"][-1]["id"],
            self.inventory()[0]["projects"][-1]["role"]))

    def test_revoked_connection_not_listed(self):
        client, tok = self.connect()
        self.b.oauth_revoke_token(tok["refresh_token"], client["client_id"])
        self.assertEqual([], self.inventory())


if __name__ == "__main__":
    unittest.main()
