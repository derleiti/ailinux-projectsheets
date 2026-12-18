import os, sqlite3, sys, tempfile, time, unittest
sys.path.insert(0, "..")
from app import Board, web_ui

class Slice1(unittest.TestCase):
    def setUp(self):
        self.b=Board()
        self.pid=self.b.create_project("alpha","Alpha","Ziel","markus")
        self.b.grant("nova",self.pid); self.b.grant("grok",self.pid)
        self.b.ack("nova",self.pid); self.b.ack("grok",self.pid)
        self.eid=self.b.create_entry("nova",self.pid,"todo","Fix CI","body","hoch")
    def test_crud_and_version_conflict(self):
        e=self.b.get_entry("nova",self.eid)
        self.assertEqual("hoch",e["priority"])
        with self.assertRaises(ValueError):
            self.b.update_entry("nova",self.eid,{"title":"x"},version=99)
        e2=self.b.update_entry("nova",self.eid,{"title":"Fix CI 2"},version=e["version"])
        self.assertEqual("Fix CI 2",e2["title"])
        self.assertEqual(1,len(self.b.list_entries("grok",self.pid,"todo")))
    def test_erledigt_requires_evidence_and_gate_owner_only(self):
        with self.assertRaises(ValueError): self.b.set_status("nova",self.eid,"erledigt")
        self.b.add_evidence("nova",self.eid,"tests 10/10")
        self.assertEqual("erledigt",self.b.set_status("nova",self.eid,"erledigt")["status"])
        g=self.b.create_entry("nova",self.pid,"todo","Merge","",gate="merge")
        self.b.add_evidence("nova",g,"pr link")
        with self.assertRaises(PermissionError): self.b.set_status("nova",g,"erledigt")
        self.assertEqual("erledigt",self.b.set_status("markus",g,"erledigt")["status"])
    def test_atomic_single_claim_and_heartbeat_expiry(self):
        cid=self.b.claim("nova",self.eid,ttl=60)
        with self.assertRaises(PermissionError): self.b.claim("grok",self.eid)
        self.b.heartbeat("nova",cid,"working",ttl=60)
        self.assertEqual([],self.b.expire_claims(time.time()))
        expired=self.b.expire_claims(time.time()+3600)
        self.assertEqual([cid],expired)
        self.assertEqual("offen",self.b.get_entry("grok",self.eid)["status"])
        self.assertTrue(self.b.claim("grok",self.eid))
    def test_audit_append_only(self):
        actions=[a["action"] for a in self.b.audit_list("nova",self.pid)]
        self.assertIn("entry_create",actions)
        with self.assertRaises(sqlite3.IntegrityError):
            self.b.db.execute("DELETE FROM audit"); self.b.db.commit()
        self.b.db.rollback()
        with self.assertRaises(sqlite3.IntegrityError):
            self.b.db.execute("UPDATE audit SET actor='x'"); self.b.db.commit()
        self.b.db.rollback()
    def test_persistent_db_and_secret_reject(self):
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"board.db")
            b1=Board(path); pid=b1.create_project("p","P","g","markus"); b1.db.close()
            b2=Board(path)
            self.assertEqual("p",b2.brief("markus",pid)["project"]); b2.db.close()
        with self.assertRaises(ValueError):
            self.b.create_entry("nova",self.pid,"todo","leak","ghp_"+"A"*24)
    def test_web_ui_renders(self):
        page=web_ui(self.b,user='markus').decode()
        self.assertIn("ProjectSheets",page); self.assertIn("Fix CI",page)
if __name__=="__main__": unittest.main()
