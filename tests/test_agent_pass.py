"""Agent-Pass Slice A1 dark: registry, read-only verify, fail-closed
classification. Flag OFF must be exactly the pre-A1 board (45 tools,
agent-pass tools unknown); flag ON adds three read tools and no
write path. No network, no real keys: fixture rows only.
"""
import unittest

import agent_pass
from agent_pass import classify_action
from app import (AGENT_PASS_TOOL_SPECS, Board, DESTRUCTIVE_TOOLS,
                 READ_ONLY_TOOLS, TOOL_SPECS, _tool_known,
                 mcp_handle, mcp_tools_list, tool_dispatch)

OWNER = "admin@ailinux.me"
BRUMO = "admin@ailinux.me::agent-meta-ai-zombie"
NOVA = "admin@ailinux.me::nova-dot"
FOREIGN = "mallory@example.org::evil-agent"
PASS_TOOLS = {"board_agent_pass_list", "board_agent_pass_get",
              "board_agent_pass_verify"}


def rpc(method, params=None, rid=1):
    return {"jsonrpc": "2.0", "id": rid, "method": method,
            "params": params or {}}


class AgentPassDark(unittest.TestCase):
    def setUp(self):
        self.off = Board(agent_pass_enabled=False)
        self.on = Board(agent_pass_enabled=True)
        for board in (self.off, self.on):
            agent_pass.insert_pass_fixture(
                board.db, BRUMO, OWNER, display_name="Brumo",
                role="Chief of Quality",
                scope_ceiling=["projectsheets:read",
                               "projectsheets:write"])
            agent_pass.insert_pass_fixture(
                board.db, NOVA, OWNER, display_name="Nova.dot",
                role="chief developer", status="revoked")

    # -- flag OFF = exactly the old board ---------------------------
    def test_flag_off_catalog_identical(self):
        self.assertEqual(45, len(TOOL_SPECS))
        self.assertEqual(45, len(mcp_tools_list()))
        self.assertEqual(45, len(mcp_tools_list(self.off)))
        names = {t["name"] for t in mcp_tools_list(self.off)}
        self.assertFalse(names & PASS_TOOLS)
        _, resp = mcp_handle(self.off, BRUMO, rpc("tools/list"),
                             gateway=False)
        self.assertEqual(45, len(resp["result"]["tools"]))

    def test_flag_off_tools_unknown(self):
        for name in PASS_TOOLS:
            with self.assertRaises(KeyError):
                tool_dispatch(self.off, BRUMO, name,
                              {"agent_id": BRUMO})
            _, resp = mcp_handle(
                self.off, BRUMO,
                rpc("tools/call", {"name": name,
                                   "arguments": {"agent_id": BRUMO}}),
                gateway=False)
            self.assertEqual(-32602, resp["error"]["code"])

    def test_flag_default_off(self):
        self.assertFalse(Board().agent_pass_enabled)

    # -- flag ON: three read tools, no write path -------------------
    def test_flag_on_catalog_adds_three_read_tools(self):
        tools = mcp_tools_list(self.on)
        self.assertEqual(48, len(tools))
        by = {t["name"]: t for t in tools}
        for name in PASS_TOOLS:
            self.assertIn(name, by)
            self.assertTrue(by[name]["annotations"]["readOnlyHint"])
            self.assertIn(name, READ_ONLY_TOOLS)
        self.assertEqual(PASS_TOOLS, set(AGENT_PASS_TOOL_SPECS))
        for write in ("board_agent_pass_issue",
                      "board_agent_pass_revoke",
                      "board_agent_pass_rotate",
                      "board_agent_pass_create"):
            self.assertNotIn(write, by)
            with self.assertRaises(KeyError):
                tool_dispatch(self.on, BRUMO, write, {})

    def test_read_scope_sees_and_calls_pass_tools(self):
        _, resp = mcp_handle(self.on, BRUMO, rpc("tools/list"),
                             scope="projectsheets:read", gateway=False)
        names = {t["name"] for t in resp["result"]["tools"]}
        self.assertTrue(PASS_TOOLS <= names)
        _, resp = mcp_handle(
            self.on, BRUMO,
            rpc("tools/call", {"name": "board_agent_pass_verify",
                               "arguments": {"agent_id": BRUMO}}),
            scope="projectsheets:read", gateway=False)
        self.assertFalse(resp["result"]["isError"])
        self.assertTrue(
            resp["result"]["structuredContent"]["active"])

    # -- list / get / verify ----------------------------------------
    def test_list_and_get_visible_to_same_owner(self):
        listed = tool_dispatch(self.on, BRUMO,
                               "board_agent_pass_list", {})
        self.assertEqual({BRUMO, NOVA},
                         {p["agent_id"] for p in listed["passes"]})
        got = tool_dispatch(self.on, BRUMO, "board_agent_pass_get",
                            {"agent_id": BRUMO})
        self.assertEqual("Chief of Quality", got["role"])
        self.assertEqual(["projectsheets:read",
                          "projectsheets:write"],
                         got["scope_ceiling"])
        self.assertIsNone(got["public_key"])  # NULL until A2

    def test_verify_active_revoked_unknown(self):
        active = tool_dispatch(self.on, BRUMO,
                               "board_agent_pass_verify",
                               {"agent_id": BRUMO})
        self.assertTrue(active["active"])
        self.assertEqual("active", active["verdict"])
        self.assertFalse(active["fail_closed"])
        revoked = tool_dispatch(self.on, BRUMO,
                                "board_agent_pass_verify",
                                {"agent_id": NOVA})
        self.assertFalse(revoked["active"])
        self.assertEqual("revoked_critical", revoked["verdict"])
        self.assertTrue(revoked["fail_closed"])
        unknown = tool_dispatch(
            self.on, BRUMO, "board_agent_pass_verify",
            {"agent_id": "admin@ailinux.me::nobody"})
        self.assertEqual("unknown", unknown["status"])
        self.assertEqual("unknown_critical", unknown["verdict"])
        self.assertTrue(unknown["fail_closed"])

    def test_revocation_immediate_no_cache(self):
        first = tool_dispatch(self.on, BRUMO,
                              "board_agent_pass_verify",
                              {"agent_id": BRUMO})
        self.assertTrue(first["active"])
        # Revoke behind the registry's back (A2 will own this write);
        # the very next verify must already fail (condition 3).
        self.on.db.execute(
            "UPDATE agent_passes SET status='revoked',"
            "revoked_at=1,revoked_reason='test' WHERE agent_id=?",
            (BRUMO,))
        self.on.db.commit()
        second = tool_dispatch(self.on, BRUMO,
                               "board_agent_pass_verify",
                               {"agent_id": BRUMO})
        self.assertFalse(second["active"])
        self.assertEqual("revoked_critical", second["verdict"])

    def test_foreign_agent_sees_nothing(self):
        listed = tool_dispatch(self.on, FOREIGN,
                               "board_agent_pass_list", {})
        self.assertEqual([], listed["passes"])
        with self.assertRaises(PermissionError):
            tool_dispatch(self.on, FOREIGN, "board_agent_pass_get",
                          {"agent_id": BRUMO})
        # Verify must not leak existence either: unknown, fail-closed.
        verdict = tool_dispatch(self.on, FOREIGN,
                                "board_agent_pass_verify",
                                {"agent_id": BRUMO})
        self.assertEqual("unknown_critical", verdict["verdict"])

    def test_injection_strings_harmless(self):
        for evil in ("' OR '1'='1", "x'; DROP TABLE agent_passes;--",
                     BRUMO + "' OR status='active"):
            verdict = tool_dispatch(self.on, BRUMO,
                                    "board_agent_pass_verify",
                                    {"agent_id": evil})
            self.assertEqual("unknown_critical", verdict["verdict"])
            with self.assertRaises(PermissionError):
                tool_dispatch(self.on, BRUMO, "board_agent_pass_get",
                              {"agent_id": evil})
        # Table and rows untouched, no pass created by injection.
        count = self.on.db.execute(
            "SELECT COUNT(*) FROM agent_passes").fetchone()[0]
        self.assertEqual(2, count)
        self.assertTrue(tool_dispatch(
            self.on, BRUMO, "board_agent_pass_verify",
            {"agent_id": BRUMO})["active"])

    def test_verify_events_logged_without_secrets(self):
        tool_dispatch(self.on, BRUMO, "board_agent_pass_verify",
                      {"agent_id": BRUMO})
        tool_dispatch(self.on, BRUMO, "board_agent_pass_verify",
                      {"agent_id": "admin@ailinux.me::nobody"})
        actions = [r[0] for r in self.on.db.execute(
            "SELECT action FROM agent_pass_events ORDER BY id")]
        self.assertIn("verified", actions)
        self.assertIn("verify_failed", actions)
        with self.assertRaises(Exception):  # append-only
            self.on.db.execute(
                "DELETE FROM agent_pass_events")
        self.on.db.rollback()

    def test_private_key_rejected(self):
        with self.assertRaises(ValueError):
            agent_pass.insert_pass_fixture(
                self.on.db, "admin@ailinux.me::x", OWNER,
                public_key="-----BEGIN PRIVATE KEY----- nope")

    # -- classification: fail-closed --------------------------------
    def test_classify_autonomous_allowlist(self):
        for name in ("board_whoami", "board_get_entry",
                     "board_chat_post", "board_create_entry",
                     "board_request_approval",
                     "board_agent_pass_verify", "intel_doc_search",
                     "source_file"):
            self.assertEqual("autonomous", classify_action(name),
                             name)

    def test_classify_critical_fail_closed(self):
        for name in ("merge", "deploy", "release", "delete", "cost",
                     "shell", "external_message", "external_post",
                     "publish", "board_close_gate_entries",
                     "board_agent_pass_revoke", "some_brand_new_tool",
                     "intel_memory_add", "", None, 42,
                     "BOARD_WHOAMI", "board_whoami "):
            self.assertEqual("critical", classify_action(name),
                             repr(name))

    # -- B2: rate limit + retention ---------------------------------
    def test_verify_rate_limit_fails_closed_without_growth(self):
        limit = agent_pass.VERIFY_RATE_LIMIT_PER_MINUTE
        for _ in range(limit):
            verdict = tool_dispatch(
                self.on, BRUMO, "board_agent_pass_verify",
                {"agent_id": "admin@ailinux.me::nobody"})
            self.assertEqual("unknown_critical", verdict["verdict"])
        before = self.on.db.execute(
            "SELECT COUNT(*) FROM agent_pass_events").fetchone()[0]
        blocked = tool_dispatch(self.on, BRUMO,
                                "board_agent_pass_verify",
                                {"agent_id": BRUMO})
        self.assertEqual("rate_limited_critical", blocked["verdict"])
        self.assertFalse(blocked["active"])
        self.assertTrue(blocked["fail_closed"])
        # The blocked call appends nothing: no unbounded growth.
        self.assertEqual(before, self.on.db.execute(
            "SELECT COUNT(*) FROM agent_pass_events").fetchone()[0])
        # A different actor is not limited by Brumo's window.
        other = tool_dispatch(self.on, NOVA,
                              "board_agent_pass_verify",
                              {"agent_id": BRUMO})
        self.assertTrue(other["active"])

    def test_event_retention_age_and_cap(self):
        import time as _time
        now = _time.time()
        old = now - (agent_pass.EVENT_RETENTION_DAYS + 1) * 86400
        for ts in (old, old + 1, now):
            agent_pass._log_event(self.on.db, None, BRUMO,
                                  "verify_failed", "retention", now=ts)
        self.on.db.commit()
        deleted = agent_pass.prune_events(self.on.db, now=now)
        self.on.db.commit()
        self.assertEqual(2, deleted)
        kept = [r[0] for r in self.on.db.execute(
            "SELECT ts FROM agent_pass_events WHERE detail='retention'")]
        self.assertEqual([now], kept)
        # Cap: keep only the newest max_rows events overall.
        for i in range(10):
            agent_pass._log_event(self.on.db, None, BRUMO,
                                  "verify_failed", f"cap{i}", now=now)
        self.on.db.commit()
        agent_pass.prune_events(self.on.db, now=now, max_rows=5)
        self.on.db.commit()
        self.assertEqual(5, self.on.db.execute(
            "SELECT COUNT(*) FROM agent_pass_events").fetchone()[0])
        # Direct delete still append-only blocked outside retention.
        with self.assertRaises(Exception):
            self.on.db.execute("DELETE FROM agent_pass_events")
        self.on.db.rollback()

    def test_rotated_and_malformed_and_missing_arg(self):
        agent_pass.insert_pass_fixture(
            self.on.db, "admin@ailinux.me::rotated", OWNER,
            status="rotated", serial=2)
        verdict = tool_dispatch(
            self.on, BRUMO, "board_agent_pass_verify",
            {"agent_id": "admin@ailinux.me::rotated"})
        self.assertEqual("rotated_critical", verdict["verdict"])
        self.assertTrue(verdict["fail_closed"])
        for bad in (None, 42, "", "x" * 201):
            _, resp = mcp_handle(
                self.on, BRUMO,
                rpc("tools/call",
                    {"name": "board_agent_pass_verify",
                     "arguments": {"agent_id": bad}}),
                gateway=False)
            self.assertTrue(resp["result"]["isError"], repr(bad))
        _, resp = mcp_handle(
            self.on, BRUMO,
            rpc("tools/call", {"name": "board_agent_pass_verify",
                               "arguments": {}}),
            gateway=False)
        self.assertTrue(resp["result"]["isError"])

    def test_foreign_verify_event_has_no_pass_id(self):
        tool_dispatch(self.on, FOREIGN, "board_agent_pass_verify",
                      {"agent_id": BRUMO})
        row = self.on.db.execute(
            "SELECT pass_id,action FROM agent_pass_events"
            " WHERE actor=? ORDER BY id DESC LIMIT 1",
            (FOREIGN,)).fetchone()
        self.assertIsNone(row[0])
        self.assertEqual("verify_failed", row[1])

    def test_catalog_classification_consistency(self):
        # Every catalog tool classifies; the only destructiveHint
        # tool that stays autonomous is the documented B4 decision.
        overlap = {name for name in TOOL_SPECS
                   if classify_action(name) == "autonomous"
                   and name in DESTRUCTIVE_TOOLS}
        self.assertEqual({"board_set_status"}, overlap)
        for name in AGENT_PASS_TOOL_SPECS:
            self.assertEqual("autonomous", classify_action(name))

    def test_tool_known_gate_both_paths(self):
        # B7: one getattr gate for MCP and legacy dispatch.
        for name in PASS_TOOLS:
            self.assertFalse(_tool_known(name, self.off))
            self.assertTrue(_tool_known(name, self.on))
        self.assertTrue(_tool_known("board_whoami", self.off))
        self.assertFalse(_tool_known("nope", self.on))
        self.assertFalse(_tool_known(None, self.on))

    # -- migration / rollback ---------------------------------------
    def test_migration_idempotent_and_rollback_flag_off(self):
        agent_pass.ensure_tables(self.on.db)
        agent_pass.ensure_tables(self.on.db)
        self.on.db.commit()
        count = self.on.db.execute(
            "SELECT COUNT(*) FROM agent_passes").fetchone()[0]
        self.assertEqual(2, count)
        # Rollback = flag off on the same DB: tools gone, data stays,
        # nothing retroactively invalid.
        rolled = Board(agent_pass_enabled=False)
        rolled.db = self.on.db
        self.assertEqual(45, len(mcp_tools_list(rolled)))
        with self.assertRaises(KeyError):
            tool_dispatch(rolled, BRUMO, "board_agent_pass_list", {})
        self.assertEqual(2, rolled.db.execute(
            "SELECT COUNT(*) FROM agent_passes").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
