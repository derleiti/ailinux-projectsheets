import sys, unittest
sys.path.insert(0, "..")
from app import Board
class ClaimStatus(unittest.TestCase):
    def setUp(self):
        self.b=Board(); self.pid=self.b.create_project("alpha","Alpha","Ziel","markus")
        self.b.grant("nova",self.pid); self.b.grant("grok",self.pid)
        self.b.ack("nova",self.pid); self.b.ack("grok",self.pid)
        self.eid=self.b.create_entry("nova",self.pid,"todo","Aufgabe")
    def test_claim_is_in_arbeit_and_list_shows_agent(self):
        cid=self.b.claim("nova",self.eid)
        e=self.b.get_entry("grok",self.eid)
        self.assertEqual("in_arbeit",e["status"]); self.assertEqual("nova",e["claim"][0]["agent"])
        rows=self.b.list_entries("grok",self.pid,"todo")
        self.assertEqual("in_arbeit",rows[0]["status"]); self.assertEqual("nova",rows[0]["claim_agent"]); self.assertEqual(cid,rows[0]["claim_id"])
        with self.assertRaises(PermissionError): self.b.claim("grok",self.eid)
        self.b.release_claim("nova",cid,"pause")
        rows=self.b.list_entries("grok",self.pid,"todo")
        self.assertEqual("offen",rows[0]["status"]); self.assertIsNone(rows[0]["claim_agent"])
if __name__=="__main__": unittest.main()
