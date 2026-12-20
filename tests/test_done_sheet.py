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

    def test_verworfen_stays_in_sheet(self):
        eid = self._entry(sheet="design")
        e = self.b.set_status("nova", eid, "verworfen", reason="no")
        self.assertEqual(e["sheet"], "design")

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
            b2.db.close()

    def test_done_tab_in_ui(self):
        self.assertIn(("done", "Done"), UI_TABS)

if __name__ == "__main__":
    unittest.main()
