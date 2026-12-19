"""Approval gate_close: an approved approval lets the requesting
agent close exactly the named gate entries, once, all-or-nothing.

Generic board_set_status stays owner-only for gates; no other
approval type closes gates; a plain result report cannot complete
a gate_close approval without closing the named gates.
"""
import sys, time, unittest
sys.path.insert(0, "..")
from app import Board, TOOL_SPECS, tool_dispatch, web_ui


class ApprovalGateClose(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.pid = self.b.create_project("alpha", "Alpha", "Ziel",
                                         "markus")
        for agent, role in (("nova", "agent"), ("grok", "agent"),
                            ("lead", "lead")):
            self.b.grant(agent, self.pid, role)
            self.b.ack(agent, self.pid)
        self.b.ack("markus", self.pid)
        self.g1 = self.b.create_entry("nova", self.pid, "todo",
                                      "Old gate one", gate="merge_deploy")
        self.g2 = self.b.create_entry("nova", self.pid, "todo",
                                      "Old gate two", gate="merge_deploy")
        self.g3 = self.b.create_entry("nova", self.pid, "todo",
                                      "Unnamed gate", gate="merge_deploy")
        self.plain = self.b.create_entry("nova", self.pid, "todo",
                                         "Plain todo")

    def request(self, agent="nova", ids=None, **kw):
        args = dict(action_type="gate_close",
                    summary="Close old gates",
                    why="Superseded by merged PRs",
                    scope="gate entries " + str(ids),
                    gate_entry_ids=[self.g1, self.g2] if ids is None
                    else ids)
        args.update(kw)
        return self.b.request_approval(agent, self.pid, **args)

    def status(self, eid):
        return self.b.get_entry("nova", eid)["status"]

    def test_approved_requester_closes_exactly_named_gates_once(self):
        a = self.request()
        self.assertEqual([self.g1, self.g2], a["gate_entry_ids"])
        self.assertEqual("pending", a["status"])
        # Pending approval closes nothing.
        with self.assertRaises(ValueError):
            self.b.close_gate_entries_with_approval(
                "nova", a["id"], "evidence")
        self.assertEqual("offen", self.status(self.g1))
        self.b.web_decide_approval("markus", a["id"], "approve")
        # Only the requesting agent executes, not another agent/lead.
        for other in ("grok", "lead"):
            with self.assertRaises(PermissionError):
                self.b.close_gate_entries_with_approval(
                    other, a["id"], "evidence")
        self.assertEqual("offen", self.status(self.g1))
        out = tool_dispatch(self.b, "nova", "board_close_gate_entries",
                            {"approval_id": a["id"],
                             "evidence": "PRs merged and deployed"})
        self.assertEqual([self.g1, self.g2], out["closed_entry_ids"])
        self.assertEqual("completed", out["approval"]["status"])
        self.assertEqual("erledigt", self.status(self.g1))
        self.assertEqual("erledigt", self.status(self.g2))
        # Unnamed gate untouched; evidence traces the approval.
        self.assertEqual("offen", self.status(self.g3))
        entry = self.b.get_entry("nova", self.g1)
        self.assertIn(f"approval #{a['id']}", entry["evidence"])
        actions = [r["action"] for r in
                   self.b.audit_list("nova", self.pid)]
        self.assertIn("approval_gate_close", actions)
        self.assertIn("approval_decision", actions)
        # Single use: replay closes nothing and fails.
        with self.assertRaises(ValueError):
            self.b.close_gate_entries_with_approval(
                "nova", a["id"], "again")

    def test_generic_set_status_stays_owner_only(self):
        self.b.add_evidence("nova", self.g1, "done long ago")
        with self.assertRaises(PermissionError):
            self.b.set_status("nova", self.g1, "erledigt")
        # Even with an approved gate_close approval naming it, the
        # generic path stays closed; only the approval tool works.
        a = self.request(ids=[self.g1])
        self.b.web_decide_approval("markus", a["id"], "approve")
        with self.assertRaises(PermissionError):
            self.b.set_status("nova", self.g1, "erledigt")
        self.b.close_gate_entries_with_approval("nova", a["id"], "ev")
        self.assertEqual("erledigt", self.status(self.g1))

    def test_request_validation(self):
        with self.assertRaises(ValueError):  # no IDs
            self.request(ids=[])
        with self.assertRaises(ValueError):  # duplicate
            self.request(ids=[self.g1, self.g1])
        with self.assertRaises(ValueError):  # not a gate
            self.request(ids=[self.plain])
        with self.assertRaises(ValueError):  # unknown entry
            self.request(ids=[99999])
        with self.assertRaises(ValueError):  # bool is not an ID
            self.request(ids=[True])
        with self.assertRaises(ValueError):  # head_sha not allowed
            self.request(head_sha="a" * 40)
        with self.assertRaises(ValueError):  # IDs on other action type
            self.b.request_approval(
                "nova", self.pid, action_type="other", summary="x",
                why="y", scope="z", gate_entry_ids=[self.g1])
        # Foreign project gate.
        pid2 = self.b.create_project("beta", "Beta", "Ziel", "markus")
        self.b.grant("nova", pid2, "agent"); self.b.ack("nova", pid2)
        foreign = self.b.create_entry("nova", pid2, "todo", "Foreign",
                                      gate="merge_deploy")
        with self.assertRaises(PermissionError):
            self.request(ids=[foreign])
        # Already-closed gate cannot be requested.
        self.b.add_evidence("markus", self.g3, "owner evidence")
        self.b.set_status("markus", self.g3, "erledigt")
        with self.assertRaises(ValueError):
            self.request(ids=[self.g3])

    def test_rejected_expired_and_plain_report_cannot_close(self):
        a = self.request()
        self.b.web_decide_approval("markus", a["id"], "reject")
        with self.assertRaises(ValueError):
            self.b.close_gate_entries_with_approval(
                "nova", a["id"], "evidence")
        b = self.request(expires_at=time.time() + 60)
        self.b.web_decide_approval("markus", b["id"], "approve")
        # Plain result report must not complete gate_close.
        with self.assertRaises(ValueError):
            self.b.report_approval_result("nova", b["id"], "evidence")
        self.assertEqual("approved",
                         self.b.get_approval("nova", b["id"])["status"])
        self.assertEqual("offen", self.status(self.g1))
        with self.assertRaises(ValueError):  # expired execution
            self.b.close_gate_entries_with_approval(
                "nova", b["id"], "evidence", now=time.time() + 3600)
        self.assertEqual("expired",
                         self.b.get_approval("nova", b["id"])["status"])
        self.assertEqual("offen", self.status(self.g1))

    def test_all_or_nothing_when_a_named_gate_changed(self):
        a = self.request()
        self.b.web_decide_approval("markus", a["id"], "approve")
        # Owner closes one named gate meanwhile: execution aborts,
        # the other named gate stays open, approval flagged.
        self.b.add_evidence("markus", self.g1, "owner evidence")
        self.b.set_status("markus", self.g1, "erledigt")
        with self.assertRaises(ValueError):
            self.b.close_gate_entries_with_approval(
                "nova", a["id"], "evidence")
        self.assertEqual("offen", self.status(self.g2))
        after = self.b.get_approval("nova", a["id"])
        self.assertEqual("approved", after["status"])
        self.assertIn("gate_close_aborted", after["flagged"])

    def test_other_approval_types_never_close_gates(self):
        a = self.b.request_approval(
            "nova", self.pid, action_type="other", summary="Smoke",
            why="test", scope="nothing")
        self.b.web_decide_approval("markus", a["id"], "approve")
        with self.assertRaises(ValueError):
            self.b.close_gate_entries_with_approval(
                "nova", a["id"], "evidence")
        self.assertEqual("offen", self.status(self.g1))

    def test_web_card_shows_exact_gate_ids_and_tool_registered(self):
        a = self.request()
        html = web_ui(self.b, user="markus", csrf="x",
                      tab="approvals").decode()
        self.assertIn("Gate entries to close", html)
        self.assertIn(f"#{self.g1} Old gate one", html)
        self.assertIn(f"#{self.g2} Old gate two", html)
        self.assertNotIn(f"#{self.g3} Unnamed gate", html)
        self.assertIn("board_close_gate_entries", TOOL_SPECS)
        self.assertEqual(47, len(TOOL_SPECS))


if __name__ == "__main__":
    unittest.main()
