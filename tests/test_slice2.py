import base64, hashlib, sys, time, unittest
sys.path.insert(0, "..")
from app import (Board, RESOURCE_URL, ISSUER_URL, OAUTH_SCOPE,
                 authorization_server_metadata, protected_resource_metadata, web_ui)

def pkce(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

class Slice2(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.pid = self.b.create_project("alpha", "Alpha", "Ziel", "markus")
        self.other = self.b.create_project("beta", "Beta", "Ziel", "markus")
        for agent, role in [("nova", "agent"), ("grok", "agent"), ("brumo", "lead")]:
            self.b.grant(agent, self.pid, role)
            self.b.ack(agent, self.pid)
        self.eid = self.b.create_entry("nova", self.pid, "todo", "Big slice", "risky", "hoch")

    def test_first_responder_still_works_without_negotiation(self):
        small = self.b.create_entry("nova", self.pid, "todo", "Small review")
        self.assertTrue(self.b.claim("grok", small))
        with self.assertRaises(PermissionError):
            self.b.claim("nova", small)

    def test_lead_negotiation_bids_and_award(self):
        now = time.time()
        nid = self.b.open_negotiation("brumo", self.eid, window_seconds=600,
                                      decision_rule="lead", now=now)
        self.assertTrue(nid)
        with self.assertRaises(PermissionError):  # no first-responder during negotiation
            self.b.claim("nova", self.eid)
        self.b.bid("nova", self.eid, "kenne den Code", "2h", 0.8, now=now + 1)
        self.b.bid("grok", self.eid, "schnell", "1h", 0.6, now=now + 2)
        self.b.bid("grok", self.eid, "schnell, Tests inklusive", "90m", 0.7, now=now + 3)
        bids = self.b.list_bids("brumo", self.eid)
        self.assertEqual(["nova", "grok"], [b["agent"] for b in bids])  # confidence order
        self.assertEqual("90m", bids[1]["estimate"])  # bid update, no duplicate
        with self.assertRaises(PermissionError):  # agent cannot award under lead rule
            self.b.close_negotiation("nova", self.eid, winner="nova", now=now + 4)
        with self.assertRaises(ValueError):  # winner must have bid
            self.b.close_negotiation("brumo", self.eid, winner="brumo", now=now + 4)
        result = self.b.close_negotiation("brumo", self.eid, winner="grok",
                                          reason="schneller", now=now + 5)
        self.assertEqual("grok", result["winner"])
        entry = self.b.get_entry("nova", self.eid)
        self.assertEqual("in_arbeit", entry["status"])
        self.assertEqual("grok", entry["claim"][0]["agent"])
        self.assertEqual("entschieden", entry["negotiation"]["status"])
        actions = [a["action"] for a in self.b.audit_list("markus", self.pid)]
        for expected in ("negotiation_open", "bid_create", "bid_update", "negotiation_award"):
            self.assertIn(expected, actions)

    def test_confidence_rule_auto_awards_after_window(self):
        now = time.time()
        self.b.open_negotiation("brumo", self.eid, window_seconds=60,
                                decision_rule="confidence", now=now)
        self.b.bid("nova", self.eid, "a", "2h", 0.9, now=now + 1)
        self.b.bid("grok", self.eid, "b", "1h", 0.9, now=now + 2)  # tie: earlier bid wins
        with self.assertRaises(PermissionError):  # window still open
            self.b.close_negotiation("nova", self.eid, now=now + 3)
        changed = self.b.expire_negotiations(now + 61)
        self.assertEqual("nova", changed[0]["winner"])
        self.assertEqual("nova", self.b.get_entry("grok", self.eid)["claim"][0]["agent"])

    def test_lead_window_close_waits_for_decision_and_no_bids_expire(self):
        now = time.time()
        self.b.open_negotiation("brumo", self.eid, window_seconds=60,
                                decision_rule="lead", now=now)
        self.b.bid("nova", self.eid, "a", "2h", 0.5, now=now + 1)
        changed = self.b.expire_negotiations(now + 61)
        self.assertEqual("entscheidung_offen", changed[0]["status"])
        with self.assertRaises(PermissionError):  # bidding closed
            self.b.bid("grok", self.eid, "late", "1h", 0.9, now=now + 62)
        result = self.b.close_negotiation("markus", self.eid, winner="nova", now=now + 63)
        self.assertEqual("nova", result["winner"])

        empty = self.b.create_entry("nova", self.pid, "todo", "Nobody wants this")
        self.b.open_negotiation("brumo", empty, window_seconds=60,
                                decision_rule="confidence", now=now)
        changed = self.b.expire_negotiations(now + 61)
        self.assertEqual("abgelaufen", changed[0]["status"])
        self.assertTrue(self.b.claim("grok", empty))  # first-responder again

    def test_bid_validation_and_isolation(self):
        self.b.open_negotiation("brumo", self.eid, window_seconds=600)
        with self.assertRaises(ValueError):
            self.b.bid("nova", self.eid, "x", "1h", 1.5)
        with self.assertRaises(ValueError):
            self.b.bid("nova", self.eid, "", "1h", 0.5)
        self.b.grant("outsider", self.other); self.b.ack("outsider", self.other)
        with self.assertRaises(PermissionError):
            self.b.bid("outsider", self.eid, "x", "1h", 0.5)
        with self.assertRaises(PermissionError):
            self.b.list_bids("outsider", self.eid)

    def test_oauth_metadata(self):
        prm = protected_resource_metadata()
        self.assertEqual(RESOURCE_URL, prm["resource"])
        self.assertEqual([ISSUER_URL], prm["authorization_servers"])
        asm = authorization_server_metadata()
        self.assertEqual(ISSUER_URL, asm["issuer"])
        self.assertEqual(["S256"], asm["code_challenge_methods_supported"])
        # Slice 18: confidential clients (Mistral/Grok) may use a secret.
        self.assertEqual(["none", "client_secret_post",
                          "client_secret_basic"],
                         asm["token_endpoint_auth_methods_supported"])
        self.assertTrue(asm["authorization_endpoint"].startswith(ISSUER_URL + "/"))

    def test_oauth_dcr_pkce_consent_exchange_revoke(self):
        with self.assertRaises(ValueError):  # plain http non-loopback redirect
            self.b.oauth_register_client("Bad", ["http://evil.example/cb"])
        client = self.b.oauth_register_client("Nova (ChatGPT)", ["https://client.example/cb"])
        verifier = "probe-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
        req = self.b.oauth_create_request(
            client["client_id"], "https://client.example/cb", OAUTH_SCOPE, RESOURCE_URL,
            pkce(verifier), "S256", "state-1", "nova-oauth", [self.pid], "agent")
        self.assertEqual("pending_human_consent", req["status"])
        self.assertIn("resource=", req["authorize_url"])
        with self.assertRaises(PermissionError):  # exact redirect match
            self.b.oauth_create_request(
                client["client_id"], "https://client.example/other", OAUTH_SCOPE, RESOURCE_URL,
                pkce(verifier), "S256", "s", "nova-oauth", [self.pid])
        with self.assertRaises(ValueError):  # PKCE S256 mandatory
            self.b.oauth_create_request(
                client["client_id"], "https://client.example/cb", OAUTH_SCOPE, RESOURCE_URL,
                pkce(verifier), "plain", "s", "nova-oauth", [self.pid])
        approved = self.b.oauth_approve(req["request_id"], "markus", approved=True)
        with self.assertRaises(PermissionError):  # wrong verifier
            self.b.oauth_exchange_code(approved["code"], client["client_id"],
                                       "https://client.example/cb", "wrong", RESOURCE_URL)
        token = self.b.oauth_exchange_code(approved["code"], client["client_id"],
                                           "https://client.example/cb", verifier, RESOURCE_URL)
        self.assertEqual("markus::nova-oauth", self.b.agent_for(token["access_token"]))
        self.assertEqual("agent", self.b.role("markus::nova-oauth", self.pid))
        self.assertIsNone(self.b.role("markus::nova-oauth", self.other))  # no silent expansion
        with self.assertRaises(PermissionError):  # code is one-time
            self.b.oauth_exchange_code(approved["code"], client["client_id"],
                                       "https://client.example/cb", verifier, RESOURCE_URL)
        self.assertTrue(self.b.oauth_revoke_token(token["access_token"])["revoked"])
        self.assertIsNone(self.b.agent_for(token["access_token"]))

    def test_oauth_denied_consent_issues_no_code(self):
        client = self.b.oauth_register_client("Grok", ["http://127.0.0.1:8765/cb"])
        req = self.b.oauth_create_request(
            client["client_id"], "http://127.0.0.1:8765/cb", OAUTH_SCOPE, RESOURCE_URL,
            pkce("v" * 50), "S256", "s", "grok-oauth", [self.pid])
        denied = self.b.oauth_approve(req["request_id"], "markus", approved=False)
        self.assertEqual("access_denied", denied["error"])
        self.assertNotIn("code", denied)
        self.assertIsNone(self.b.role("grok-oauth", self.pid))

    def test_web_ui_shows_negotiation_and_bids(self):
        self.b.open_negotiation("brumo", self.eid, window_seconds=600)
        self.b.bid("nova", self.eid, "a", "2h", 0.8)
        page = web_ui(self.b, user='markus').decode()
        self.assertIn("negotiation:offen/lead", page)
        self.assertIn("nova(0.80)", page)

if __name__ == "__main__":
    unittest.main()
