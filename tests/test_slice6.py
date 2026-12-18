import base64, hashlib, os, sys, tempfile, time, unittest
sys.path.insert(0, "..")
from app import (Board, TOOLS, RESOURCE_URL, OAUTH_SCOPE, consent_ui,
                 mock_wordpress_admin_proof_verifier,
                 authorization_server_metadata)

def pkce(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

class Slice6OAuthSchedulerSystem(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_verifier=
                       mock_wordpress_admin_proof_verifier("markus"))
        self.pid = self.b.create_project("alpha", "Alpha", "Ziel", "markus")
        self.other = self.b.create_project("beta", "Beta", "Ziel", "markus")
        for agent, role in [("nova", "agent"), ("grok", "agent"),
                            ("brumo", "lead")]:
            self.b.grant(agent, self.pid, role); self.b.ack(agent, self.pid)
        self.eid = self.b.create_entry("nova", self.pid, "todo", "Fix CI",
                                       gate="merge")

    def oauth_tokens(self, agent="nova-oauth"):
        client = self.b.oauth_register_client(
            "Nova (ChatGPT)", ["https://client.example/cb"])
        verifier = "probe-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
        req = self.b.oauth_create_request(
            client["client_id"], "https://client.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce(verifier), "S256", "state-1", agent,
            [self.pid], "agent")
        approved = self.b.oauth_approve_with_proof(
            req["request_id"], {"wordpress_user": "markus", "mock": True})
        tokens = self.b.oauth_exchange_code(
            approved["code"], client["client_id"],
            "https://client.example/cb", verifier, RESOURCE_URL)
        return client, req, tokens

    def approved_followup(self, prompt, target="grok"):
        fid = self.b.followup_store("nova", self.pid, target, prompt, "grund")
        self.b.followup_approve("brumo", fid)
        return fid

    # --- Refresh tokens: hashed, rotating, reuse detection ---
    def test_refresh_rotates_and_hashes_only(self):
        client, req, tokens = self.oauth_tokens()
        self.assertIn("refresh_token", tokens)
        self.assertEqual(3600, tokens["expires_in"])
        self.assertEqual("markus::nova-oauth", self.b.agent_for(tokens["access_token"]))
        stored = [r[0] for r in self.b.db.execute(
            "SELECT token_hash FROM oauth_refresh_tokens")]
        self.assertNotIn(tokens["refresh_token"], stored)
        self.assertIn(hashlib.sha256(
            tokens["refresh_token"].encode()).hexdigest(), stored)
        rotated = self.b.oauth_refresh_token(
            tokens["refresh_token"], client["client_id"], RESOURCE_URL)
        self.assertNotEqual(tokens["refresh_token"], rotated["refresh_token"])
        self.assertNotEqual(tokens["access_token"], rotated["access_token"])
        self.assertEqual("markus::nova-oauth", self.b.agent_for(rotated["access_token"]))
        # grants unchanged, no silent expansion
        self.assertEqual("agent", self.b.role("markus::nova-oauth", self.pid))
        self.assertIsNone(self.b.role("markus::nova-oauth", self.other))
        actions = [a["action"] for a in self.b.audit_list("markus", self.pid)]
        self.assertIn("oauth_token_refreshed",
                      [r[0] for r in self.b.db.execute(
                          "SELECT action FROM audit")])

    def test_refresh_reuse_revokes_family(self):
        client, req, tokens = self.oauth_tokens()
        rotated = self.b.oauth_refresh_token(
            tokens["refresh_token"], client["client_id"], RESOURCE_URL)
        with self.assertRaises(PermissionError):  # old token replayed
            self.b.oauth_refresh_token(
                tokens["refresh_token"], client["client_id"], RESOURCE_URL)
        # whole family dead: newest access + refresh too
        self.assertIsNone(self.b.agent_for(rotated["access_token"]))
        with self.assertRaises(PermissionError):
            self.b.oauth_refresh_token(
                rotated["refresh_token"], client["client_id"], RESOURCE_URL)
        actions = [r[0] for r in self.b.db.execute("SELECT action FROM audit")]
        self.assertIn("oauth_refresh_reuse_detected", actions)

    def test_refresh_validation_and_revoke_family(self):
        client, req, tokens = self.oauth_tokens()
        with self.assertRaises(PermissionError):  # wrong client
            self.b.oauth_refresh_token(tokens["refresh_token"], "ps_wrong")
        with self.assertRaises(PermissionError):  # wrong resource
            self.b.oauth_refresh_token(tokens["refresh_token"],
                                       client["client_id"],
                                       "https://evil.example/v1/mcp")
        with self.assertRaises(PermissionError):  # garbage
            self.b.oauth_refresh_token("psrt_nope", client["client_id"])
        result = self.b.oauth_revoke_token(tokens["refresh_token"])
        self.assertEqual({"revoked": True, "kind": "refresh_token_family"},
                         result)
        self.assertIsNone(self.b.agent_for(tokens["access_token"]))
        self.assertEqual({"revoked": False},
                         self.b.oauth_revoke_token("psrt_nope"))
        self.assertIn("refresh_token",
                      authorization_server_metadata()["grant_types_supported"])

    def test_access_token_expiry(self):
        client, req, tokens = self.oauth_tokens()
        self.b.db.execute("UPDATE oauth_tokens SET expires_at=?",
                          (time.time() - 1,))
        self.b.db.commit()
        self.assertIsNone(self.b.agent_for(tokens["access_token"]))
        # refresh still mints a fresh access token
        rotated = self.b.oauth_refresh_token(
            tokens["refresh_token"], client["client_id"], RESOURCE_URL)
        self.assertEqual("markus::nova-oauth", self.b.agent_for(rotated["access_token"]))

    # --- Consent UI stub + WordPress proof interface ---
    def test_consent_ui_and_proof_gate(self):
        client = self.b.oauth_register_client(
            "<b>Nova</b>", ["https://client.example/cb"])
        verifier = "v" * 50
        req = self.b.oauth_create_request(
            client["client_id"], "https://client.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce(verifier), "S256", "s", "nova-oauth",
            [self.pid], "agent")
        self.assertIn("/oauth/consent?request_id=", req["consent_url"])
        page = consent_ui(self.b, req["request_id"]).decode()
        self.assertIn("Consent", page)
        self.assertIn("nova-oauth", page)
        self.assertIn("&lt;b&gt;Nova&lt;/b&gt;", page)
        self.assertNotIn('type="password"', page)
        self.assertIn("Über login.ailinux.me anmelden", page)  # decision after WP login
        self.assertIn("csrf_token", page)
        # wrong proof rejected, no code
        with self.assertRaises(PermissionError):
            self.b.oauth_approve_with_proof(
                req["request_id"], {"wordpress_user": "eve", "mock": True})
        with self.assertRaises(PermissionError):
            self.b.oauth_approve_with_proof(
                req["request_id"], {"wordpress_user": "markus"})
        denied = self.b.oauth_approve_with_proof(
            req["request_id"], {"wordpress_user": "markus", "mock": True},
            approved=False)
        self.assertEqual("access_denied", denied["error"])
        self.assertNotIn("code", denied)

    def test_no_verifier_no_approval(self):
        b = Board()  # live default: no verifier injected
        pid = b.create_project("p", "P", "g", "markus")
        client = b.oauth_register_client("X", ["https://x.example/cb"])
        req = b.oauth_create_request(
            client["client_id"], "https://x.example/cb", OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "s", "agent-x", [pid])
        page = consent_ui(b, req["request_id"]).decode()
        self.assertIn("disabled", page)
        self.assertIn("noch nicht konfiguriert", page)
        with self.assertRaises(PermissionError):
            b.oauth_approve_with_proof(
                req["request_id"], {"wordpress_user": "markus", "mock": True})

    # --- Scheduler ---
    def test_scheduler_delivers_after_cooldown(self):
        self.b.auto_reprompt_set("markus", self.pid, True, 300)
        first = self.approved_followup("Erster")
        self.assertTrue(self.b.followup_get("grok", first)["auto_delivered"])
        second = self.approved_followup("Zweiter")
        self.assertFalse(self.b.followup_get("grok", second)["auto_delivered"])
        tick = self.b.scheduler_tick(now=time.time())
        self.assertEqual([], tick["delivered"])
        self.assertEqual("cooldown", tick["skipped"][0]["reason"])
        self.assertGreater(tick["next_retry_after"], 0)
        tick = self.b.scheduler_tick(now=time.time() + 301)
        self.assertEqual([second],
                         [d["followup_id"] for d in tick["delivered"]])
        self.assertTrue(self.b.followup_get("grok", second)["auto_delivered"])
        status = self.b.scheduler_status()
        self.assertEqual(2, status["ticks"])
        self.assertIsNotNone(status["last_tick_at"])
        self.assertIn("board_scheduler_status", TOOLS)
        self.assertEqual(36, len(TOOLS))

    def test_scheduler_delivers_after_budget_window_and_kill_switch(self):
        self.b.budget_set("markus", self.pid, "grok", "auto_reprompt", 30,
                          per_minute=1)
        self.b.auto_reprompt_set("markus", self.pid, True, 0)
        first = self.approved_followup("Budget eins")
        self.assertTrue(self.b.followup_get("grok", first)["auto_delivered"])
        second = self.approved_followup("Budget zwei")
        self.assertFalse(self.b.followup_get("grok", second)["auto_delivered"])
        tick = self.b.scheduler_tick(now=time.time() + 61)
        self.assertEqual([second],
                         [d["followup_id"] for d in tick["delivered"]])
        # kill-switch: scheduler delivers nothing while disabled
        self.b.auto_reprompt_set("markus", self.pid, False)
        third = self.approved_followup("Nach Kill")
        tick = self.b.scheduler_tick(now=time.time() + 3600)
        self.assertEqual([], tick["delivered"])
        self.assertFalse(self.b.followup_get("grok", third)["auto_delivered"])

    def test_scheduler_thread_start_stop(self):
        status = self.b.start_scheduler(0.05)
        self.assertTrue(status["running"])
        deadline = time.time() + 3
        while time.time() < deadline and self.b.scheduler_status()["ticks"] < 1:
            time.sleep(0.02)
        self.assertGreaterEqual(self.b.scheduler_status()["ticks"], 1)
        self.b.stop_scheduler()
        self.assertFalse(self.b.scheduler_status()["running"])

    # --- System messages claim/status/gate ---
    def test_system_messages_claim_status_gate(self):
        kinds = [m["kind"] for m in self.b.chat_list("nova", self.pid)]
        self.assertEqual(["gate"], kinds)  # gate entry created in setUp
        cid = self.b.claim("grok", self.eid)
        self.b.release_claim("grok", cid, "pause")
        plain = self.b.create_entry("nova", self.pid, "todo", "Ohne Gate")
        self.b.set_status("nova", plain, "in_arbeit")
        entry = self.b.get_entry("nova", plain)
        self.b.update_entry("nova", plain, {"gate": "release"},
                            entry["version"])
        with self.assertRaises(PermissionError):  # gate still owner-only
            self.b.set_status("grok", self.eid, "verworfen", "auto sagt so")
        self.b.set_status("markus", self.eid, "verworfen", "owner entscheidet")
        msgs = self.b.chat_list("nova", self.pid)
        self.assertEqual(["gate", "claim", "claim", "status", "gate", "gate"],
                         [m["kind"] for m in msgs])
        self.assertTrue(all(m["author"] == "system" for m in msgs))
        self.assertIn("Claim: grok", msgs[1]["body"])
        self.assertIn("freigegeben", msgs[2]["body"])
        self.assertIn("offen -> in_arbeit", msgs[3]["body"])
        self.assertIn("gate=merge", msgs[0]["body"])
        # system messages charge no chat budget
        self.assertEqual(0, self.b.budget_status("nova", self.pid)
                         ["classes"]["chat"]["used_today"])

    def test_claim_expiry_and_award_system_messages(self):
        cid = self.b.claim("grok", self.eid, ttl=1)
        expired = self.b.expire_claims(now=time.time() + 2)
        self.assertEqual([cid], expired)
        self.b.open_negotiation("brumo", self.eid, window_seconds=600)
        self.b.bid("nova", self.eid, "kenne es", "1h", 0.9)
        self.b.close_negotiation("brumo", self.eid, winner="nova")
        bodies = [m["body"] for m in self.b.chat_list("nova", self.pid)]
        self.assertTrue(any("Claim abgelaufen" in b for b in bodies))
        self.assertTrue(any("Claim vergeben" in b and "nova" in b
                            for b in bodies))

    def test_persistence_refresh_and_scheduler_state(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "board.db")
            b1 = Board(path, wordpress_proof_verifier=
                       mock_wordpress_admin_proof_verifier("markus"))
            pid = b1.create_project("p", "P", "g", "markus")
            client = b1.oauth_register_client("X", ["https://x.example/cb"])
            verifier = "v" * 50
            req = b1.oauth_create_request(
                client["client_id"], "https://x.example/cb", OAUTH_SCOPE,
                RESOURCE_URL, pkce(verifier), "S256", "s", "agent-x", [pid])
            approved = b1.oauth_approve_with_proof(
                req["request_id"], {"wordpress_user": "markus", "mock": True})
            tokens = b1.oauth_exchange_code(
                approved["code"], client["client_id"], "https://x.example/cb",
                verifier, RESOURCE_URL)
            b1.scheduler_tick()
            b1.db.close()
            b2 = Board(path)
            self.assertEqual("markus::agent-x", b2.agent_for(tokens["access_token"]))
            rotated = b2.oauth_refresh_token(
                tokens["refresh_token"], client["client_id"], RESOURCE_URL)
            self.assertEqual("markus::agent-x", b2.agent_for(rotated["access_token"]))
            self.assertEqual(1, b2.scheduler_status()["ticks"])
            b2.db.close()

if __name__ == "__main__":
    unittest.main()
