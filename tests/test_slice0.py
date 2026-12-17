import sys, unittest
sys.path.insert(0, "..")
from app import Board, STANDARD_SHEETS

class Slice0(unittest.TestCase):
    def setUp(self):
        self.b=Board()
        self.a=self.b.create_project("alpha","Alpha","Ziel A","markus")
        self.bp=self.b.create_project("beta","Beta","Ziel B","markus")
        self.tok=self.b.grant("nova",self.a)
    def test_standard_sheets(self):
        brief=self.b.brief("nova",self.a)
        self.assertEqual(sorted(STANDARD_SHEETS), brief["sheets"])
    def test_isolation_a_cannot_read_b(self):
        with self.assertRaises(PermissionError): self.b.brief("nova",self.bp)
    def test_write_requires_ack(self):
        with self.assertRaises(PermissionError): self.b.write_entry("nova",self.a,"todo","x","y")
        self.b.ack("nova",self.a)
        self.assertTrue(self.b.write_entry("nova",self.a,"todo","x","y"))
    def test_token_resolves_agent(self):
        self.assertEqual("nova", self.b.agent_for(self.tok))
        self.assertIsNone(self.b.agent_for("bogus"))
if __name__=="__main__": unittest.main()
