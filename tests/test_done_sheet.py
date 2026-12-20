import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import Board, STANDARD_SHEETS, UI_TABS

class DoneSheet(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.pid = self.b.create_project("alpha", "Alpha", "Goal", "markus")
        self.b.grant("nova", self.pid)
        self.b.ack("nova", self.pid)

    def _entry(self, sheet="todo", title="x"):
        eid = self.b.create_entry("nova", self.pid, sheet, title, "body")
        self.b.add_evidence("nova", eid, "proof")
        return eid

    def test_done_in_standard_sheets(self):
        self.assertIn("done", STANDARD_SHEETS)

    def test_done_sheet_created_for_new_project(self):
        self.assertIn("done", self.b.brief("nova", self.pid)["sheets"])

    def test_set_status_erledigt_moves_to_done(self):
        eid = self._entry()
        e = self.b.set_status("nova", eid, "erledigt")
        self.assertEqual(e["sheet"], "done")
        self.assertEqual(e["status"], "erledigt")

    def test_set_status_offen_stays_in_sheet(self):
        eid = self._entry(sheet="design")
        e = self.b.set_status("nova", eid, "offen")
        self.assertEqual(e["sheet"], "design")

    def test_verworfen_moves_to_done(self):
        eid = self._entry(sheet="design")
        e = self.b.set_status("nova", eid, "verworfen", reason="no")
        self.assertEqual(e["sheet"], "done")
        self.assertEqual(e["status"], "verworfen")

    def test_reopen_restores_original_sheet(self):
        eid = self._entry(sheet="design")
        self.b.set_status("nova", eid, "erledigt")
        e = self.b.set_status("nova", eid, "offen")
        self.assertEqual(e["sheet"], "design")
        self.assertEqual(e["status"], "offen")

    def test_reopen_after_verworfen_restores_sheet(self):
        eid = self._entry(sheet="status")
        self.b.set_status("nova", eid, "verworfen", reason="no")
        e = self.b.set_status("nova", eid, "offen")
        self.assertEqual(e["sheet"], "status")

    def test_reopen_legacy_done_without_prev_goes_todo(self):
        eid = self._entry(sheet="design")
        self.b.db.execute(
            "UPDATE entries SET status='erledigt',sheet='done',"
            "prev_sheet='' WHERE id=?", (eid,))
        self.b.db.commit()
        e = self.b.set_status("nova", eid, "offen")
        self.assertEqual(e["sheet"], "todo")

    def test_list_entries_done_sheet(self):
        eid = self._entry()
        self.b.set_status("nova", eid, "erledigt")
        rows = self.b.list_entries("nova", self.pid, sheet="done")
        self.assertEqual([r["id"] for r in rows], [eid])

    def test_migration_moves_closed_entries(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "board.db")
            b = Board(path)
            pid = b.create_project("beta", "Beta", "Goal", "markus")
            b.grant("nova", pid); b.ack("nova", pid)
            done_id = b.create_entry("nova", pid, "todo", "done", "")
            drop_id = b.create_entry("nova", pid, "todo", "drop", "")
            open_id = b.create_entry("nova", pid, "todo", "open", "")
            # Simulate a pre-339 database: closed, not yet in done,
            # and no done sheet row.
            b.db.execute("UPDATE entries SET status='erledigt' WHERE id=?",
                         (done_id,))
            b.db.execute("UPDATE entries SET status='verworfen' WHERE id=?",
                         (drop_id,))
            b.db.execute("DELETE FROM sheets WHERE name='done'")
            b.db.execute("DELETE FROM meta WHERE k='done_sheet_migration_v1'")
            b.db.execute("UPDATE entries SET prev_sheet=''")
            b.db.commit(); b.db.close()
            b2 = Board(path)
            sheets = {r[0] for r in b2.db.execute(
                "SELECT name FROM sheets WHERE project_id=?", (pid,))}
            self.assertIn("done", sheets)
            got = {r[0]: r[1] for r in b2.db.execute(
                "SELECT id,sheet FROM entries")}
            self.assertEqual(got[done_id], "done")
            self.assertEqual(got[drop_id], "done")
            self.assertEqual(got[open_id], "todo")
            # Manual move out of done must survive a restart
            # (one-time migration marker, no revert).
            b2.db.execute("UPDATE entries SET sheet='todo' WHERE id=?",
                          (done_id,))
            b2.db.commit(); b2.db.close()
            b3 = Board(path)
            got3 = {r[0]: r[1] for r in b3.db.execute(
                "SELECT id,sheet FROM entries")}
            self.assertEqual(got3[done_id], "todo")
            self.assertEqual(got3[drop_id], "done")
            b3.db.close()

    def test_done_tab_in_ui(self):
        self.assertIn(("done", "Done"), UI_TABS)

if __name__ == "__main__":
    unittest.main()
