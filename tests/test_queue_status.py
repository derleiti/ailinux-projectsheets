import sys, time, unittest
sys.path.insert(0, "..")
from app import Board, QUEUE_TTL, TOOL_SPECS, _entry_badges

class QueueStatus(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.pid = self.b.create_project("alpha", "Alpha", "Ziel", "markus")
        for agent, role in (("nova", "agent"), ("grok", "agent"),
                            ("lead", "lead")):
            self.b.grant(agent, self.pid, role)
            self.b.ack(agent, self.pid)
        self.b.ack("markus", self.pid)
        self.eid = self.b.create_entry("nova", self.pid, "todo", "Aufgabe")

    def test_assign_queue_visible_and_foreign_claim_rejected(self):
        e = self.b.assign_entry("markus", self.eid, "nova")
        self.assertEqual("in_queue", e["status"])
        self.assertEqual("nova", e["assigned_agent"])
        self.assertEqual("owner", e["assigned_source"])
        rows = self.b.list_entries("grok", self.pid, "todo", "in_queue")
        self.assertEqual([self.eid], [r["id"] for r in rows])
        self.assertEqual("nova", rows[0]["assigned_agent"])
        with self.assertRaises(PermissionError):
            self.b.claim("grok", self.eid)
        cid = self.b.claim("nova", self.eid)
        self.assertEqual("in_arbeit",
                         self.b.get_entry("grok", self.eid)["status"])
        # Release of an assigned entry goes back to the queue.
        self.b.release_claim("nova", cid, "pause")
        e = self.b.get_entry("grok", self.eid)
        self.assertEqual("in_queue", e["status"])
        self.assertEqual("nova", e["assigned_agent"])

    def test_owner_lead_override_and_unassign(self):
        self.b.assign_entry("lead", self.eid, "nova")
        cid = self.b.claim("lead", self.eid)  # override
        self.b.release_claim("lead", cid)
        e = self.b.get_entry("grok", self.eid)
        self.assertEqual(("in_queue", "nova"),
                         (e["status"], e["assigned_agent"]))
        e = self.b.assign_entry("markus", self.eid, "")
        self.assertEqual(("offen", ""), (e["status"], e["assigned_agent"]))

    def test_assign_permissions_and_grant(self):
        with self.assertRaises(PermissionError):
            self.b.assign_entry("nova", self.eid, "nova")
        with self.assertRaises(ValueError):
            self.b.assign_entry("markus", self.eid, "stranger")
        with self.assertRaises(ValueError):
            self.b.set_status("markus", self.eid, "in_queue")

    def test_queue_timeout_back_to_offen_via_scheduler(self):
        past = time.time() - QUEUE_TTL - 60
        self.b.assign_entry("markus", self.eid, "nova", now=past)
        result = self.b.scheduler_tick()
        self.assertIn(self.eid, result["expired_queue"])
        e = self.b.get_entry("grok", self.eid)
        self.assertEqual(("offen", ""), (e["status"], e["assigned_agent"]))

    def test_followup_approve_queues_referenced_entry(self):
        fid = self.b.followup_store("grok", self.pid, "nova",
                                    "Bitte Aufgabe machen", "Grund",
                                    entry_ref=self.eid)
        # Draft alone does not queue.
        self.assertEqual("offen",
                         self.b.get_entry("grok", self.eid)["status"])
        self.b.followup_approve("markus", fid)
        e = self.b.get_entry("grok", self.eid)
        self.assertEqual(("in_queue", "nova"),
                         (e["status"], e["assigned_agent"]))
        self.assertEqual(f"followup:{fid}", e["assigned_source"])

    def test_auto_delivery_entry_is_queued(self):
        self.b.auto_reprompt_set("markus", self.pid, True,
                                 cooldown_seconds=0)
        fid = self.b.followup_store("grok", self.pid, "nova",
                                    "Bitte liefern", "Grund")
        result = self.b.followup_approve("markus", fid)
        entry_id = result["auto_delivery_attempt"]["entry_id"]
        e = self.b.get_entry("grok", entry_id)
        self.assertEqual(("in_queue", "nova"),
                         (e["status"], e["assigned_agent"]))

    def test_negotiation_award_release_back_to_queue(self):
        self.b.open_negotiation("nova", self.eid, window_seconds=600)
        self.b.bid("nova", self.eid, "kann ich", "1h", 0.9)
        result = self.b.close_negotiation("markus", self.eid,
                                          winner="nova")
        e = self.b.get_entry("grok", self.eid)
        self.assertEqual(("in_arbeit", "nova"),
                         (e["status"], e["assigned_agent"]))
        self.b.release_claim("nova", result["claim_id"])
        self.assertEqual("in_queue",
                         self.b.get_entry("grok", self.eid)["status"])

    def test_tool_and_badge(self):
        self.assertIn("board_assign_entry", TOOL_SPECS)
        self.assertEqual(44, len(TOOL_SPECS))
        self.b.assign_entry("markus", self.eid, "nova")
        row = self.b.list_entries("grok", self.pid, "todo")[0]
        self.assertIn("In queue", _entry_badges(row))
        self.assertIn("nova", _entry_badges(row))

if __name__ == "__main__":
    unittest.main()
