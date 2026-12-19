"""Approvals Slice 1: binding, expiring, owner-only decisions.

Agents request and report results via MCP; only the human owner
decides in the web UI. No MCP tool can decide, an agent can never
approve its own request, approval binds the exact scope incl. head
SHA, and approved is not done without an evidence report.
"""
import sys, time, unittest
sys.path.insert(0, "..")
from app import (Board, TOOL_SPECS, mcp_tools_list, tool_dispatch,
                 web_ui)

HEAD = "a" * 40
OTHER_HEAD = "b" * 40


class Approvals(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.pid = self.b.create_project("alpha", "Alpha", "Ziel",
                                         "markus")
        for agent, role in (("nova", "agent"), ("grok", "agent"),
                            ("lead", "lead")):
            self.b.grant(agent, self.pid, role)
            self.b.ack(agent, self.pid)
        self.b.ack("markus", self.pid)

    def request(self, agent="nova", **kw):
        args = dict(action_type="merge", summary="Merge PR #19",
                    why="Queue status live", consequence_no="stays draft",
                    scope="derleiti/ailinux-projectsheets PR #19",
                    head_sha=HEAD,
                    evidence_links=["https://example.invalid/ci/1"])
        args.update(kw)
        return self.b.request_approval(agent, self.pid, **args)

    def test_request_visible_in_tab_overview_and_brief(self):
        a = self.request()
        self.assertEqual("pending", a["status"])
        self.assertEqual(HEAD, a["head_sha"])
        self.assertEqual(["https://example.invalid/ci/1"],
                         a["evidence_links"])
        html = web_ui(self.b, user="markus", csrf="x",
                      tab="approvals").decode()
        self.assertIn("Merge PR #19", html)
        self.assertIn("Approve", html)
        self.assertIn("Approvals", html)
        overview = web_ui(self.b, user="markus", csrf="x",
                          tab="overview").decode()
        self.assertIn("Needs your decision", overview)
        self.assertIn("Merge PR #19", overview)
        brief = self.b.brief("grok", self.pid)
        self.assertEqual(1, brief["approval_counts"]["pending"])
        self.assertEqual(a["id"], brief["pending_approvals"][0]["id"])
        self.assertEqual(1, len(self.b.overview("nova")
                                ["pending_approvals"]))

    def test_no_mcp_decide_and_no_self_approval(self):
        a = self.request()
        self.assertNotIn("board_decide_approval", TOOL_SPECS)
        self.assertNotIn("board_approve_approval", TOOL_SPECS)
        with self.assertRaises(KeyError):
            tool_dispatch(self.b, "nova", "board_decide_approval",
                          {"approval_id": a["id"]})
        # Requesting agent / non-owner cannot decide via web path.
        with self.assertRaises(PermissionError):
            self.b.web_decide_approval("nova", a["id"], "approve")
        with self.assertRaises(PermissionError):
            self.b.web_decide_approval("lead", a["id"], "approve")
        # Even the owner identity that requested cannot self-decide.
        own = self.request(agent="markus", summary="Own request")
        with self.assertRaises(PermissionError):
            self.b.web_decide_approval("markus", own["id"], "approve")
        self.assertEqual("pending",
                         self.b.get_approval("nova", a["id"])["status"])

    def test_anonymous_and_non_owner_see_nothing(self):
        self.request()
        html = web_ui(self.b, user=None, tab="approvals").decode()
        self.assertNotIn("Merge PR #19", html)
        self.assertNotIn("Alpha", html)
        with self.assertRaises(PermissionError):
            self.b.list_approvals("stranger", self.pid)

    def test_approve_with_comment_then_report_completed(self):
        a = self.request()
        decided = self.b.web_decide_approval(
            "markus", a["id"], "approve", comment="go")
        self.assertEqual("approved", decided["status"])
        seen = self.b.get_approval("nova", a["id"])
        self.assertEqual(("approved", "go", "markus"),
                         (seen["status"], seen["decision_comment"],
                          seen["decided_by"]))
        done = self.b.report_approval_result(
            "nova", a["id"], "merged, CI green", head_sha=HEAD)
        self.assertEqual("completed", done["status"])
        self.assertEqual("merged, CI green",
                         done["completion_evidence"])

    def test_reject_and_changes_requested(self):
        a = self.request()
        self.assertEqual("rejected", self.b.web_decide_approval(
            "markus", a["id"], "reject", comment="no")["status"])
        b = self.request(summary="Deploy master",
                         action_type="deploy")
        self.assertEqual("changes_requested",
                         self.b.web_decide_approval(
                             "markus", b["id"], "changes",
                             comment="smaller")["status"])
        with self.assertRaises(ValueError):
            self.b.report_approval_result("nova", b["id"], "done",
                                          head_sha=HEAD)

    def test_head_sha_mismatch_flagged_not_completed(self):
        a = self.request()
        self.b.web_decide_approval("markus", a["id"], "approve")
        with self.assertRaises(ValueError):
            self.b.report_approval_result(
                "nova", a["id"], "merged", head_sha=OTHER_HEAD)
        seen = self.b.get_approval("nova", a["id"])
        self.assertEqual("approved", seen["status"])
        self.assertIn("head_sha_mismatch", seen["flagged"])
        # Correct head still completes and clears the flag.
        done = self.b.report_approval_result(
            "nova", a["id"], "merged correct head", head_sha=HEAD)
        self.assertEqual(("completed", ""), (done["status"],
                                             done["flagged"]))

    def test_expired_cannot_be_decided_or_completed(self):
        soon = time.time() + 30
        a = self.request(expires_at=soon)
        with self.assertRaises(ValueError):
            self.b.web_decide_approval("markus", a["id"], "approve",
                                       now=soon + 60)
        self.assertEqual("expired",
                         self.b.get_approval("nova", a["id"])["status"])
        b = self.request(summary="Deploy", action_type="deploy",
                         expires_at=soon)
        self.b.web_decide_approval("markus", b["id"], "approve")
        with self.assertRaises(ValueError):
            self.b.report_approval_result(
                "nova", b["id"], "deployed", head_sha=HEAD,
                now=soon + 60)
        self.assertEqual("expired",
                         self.b.get_approval("nova", b["id"])["status"])
        # Scheduler expires pending approvals too.
        c = self.request(summary="Release", action_type="release",
                         expires_at=soon)
        result = self.b.scheduler_tick(now=soon + 60)
        self.assertIn(c["id"], result["expired_approvals"])

    def test_result_requires_evidence_and_requester(self):
        a = self.request()
        self.b.web_decide_approval("markus", a["id"], "approve")
        with self.assertRaises(ValueError):
            self.b.report_approval_result("nova", a["id"], "  ",
                                          head_sha=HEAD)
        with self.assertRaises(PermissionError):
            self.b.report_approval_result("grok", a["id"], "done",
                                          head_sha=HEAD)
        failed = self.b.report_approval_result(
            "nova", a["id"], "CI red, rolled back", result="failed",
            head_sha=HEAD)
        self.assertEqual("failed", failed["status"])

    def test_validation_exact_scope_and_head(self):
        with self.assertRaises(ValueError):
            self.request(head_sha="")
        with self.assertRaises(ValueError):
            self.request(scope="")
        with self.assertRaises(ValueError):
            self.request(action_type="yolo")
        with self.assertRaises(ValueError):
            self.request(expires_at=time.time() - 1)
        ok = self.request(action_type="cost", head_sha="",
                          summary="Spend 5 EUR", scope="max 5 EUR")
        self.assertEqual("pending", ok["status"])

    def test_audit_trail_and_tools(self):
        a = self.request()
        self.b.web_decide_approval("markus", a["id"], "approve")
        self.b.report_approval_result("nova", a["id"], "merged",
                                      head_sha=HEAD)
        actions = [r["action"] for r in
                   self.b.audit_list("nova", self.pid)]
        for expected in ("approval_request", "approval_decision",
                         "approval_result"):
            self.assertIn(expected, actions)
        self.assertEqual(47, len(TOOL_SPECS))
        by = {t["name"]: t["annotations"] for t in mcp_tools_list()}
        self.assertTrue(by["board_list_approvals"]["readOnlyHint"])
        self.assertTrue(by["board_get_approval"]["readOnlyHint"])
        self.assertFalse(by["board_request_approval"]["readOnlyHint"])
        self.assertFalse(
            by["board_report_approval_result"]["readOnlyHint"])
        # MCP dispatch round-trip.
        made = tool_dispatch(self.b, "grok", "board_request_approval", {
            "project_id": self.pid, "action_type": "other",
            "summary": "Ping", "why": "test", "scope": "one ping"})
        self.assertEqual("pending", made["status"])
        listed = tool_dispatch(self.b, "grok", "board_list_approvals",
                               {"project_id": self.pid,
                                "status": "pending"})
        self.assertEqual([made["id"]], [r["id"] for r in listed])


if __name__ == "__main__":
    unittest.main()
