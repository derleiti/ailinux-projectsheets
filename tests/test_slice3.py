import os, sqlite3, sys, tempfile, unittest
sys.path.insert(0, "..")
from app import Board, TOOLS, web_ui

class Slice3Chat(unittest.TestCase):
    def setUp(self):
        self.b=Board()
        self.pid=self.b.create_project("alpha","Alpha","Ziel","markus")
        self.other=self.b.create_project("beta","Beta","Ziel","markus")
        self.b.grant("nova",self.pid); self.b.grant("grok",self.pid)
        self.b.grant("nova",self.other)
        self.b.ack("nova",self.pid); self.b.ack("grok",self.pid)
        self.b.ack("nova",self.other)
        self.eid=self.b.create_entry("nova",self.pid,"todo","Fix CI","body","hoch")
        self.foreign=self.b.create_entry("nova",self.other,"todo","Fremd")
    def test_post_list_chronological_with_refs(self):
        m1=self.b.chat_post("nova",self.pid,"CI ist rot, schaue mir das an",[self.eid])
        m2=self.b.chat_post("grok",self.pid,"Ursache gefunden")
        msgs=self.b.chat_list("markus",self.pid)
        self.assertEqual([m1,m2],[m["id"] for m in msgs])
        self.assertEqual([self.eid],msgs[0]["entry_refs"])
        self.assertEqual([],msgs[1]["entry_refs"])
        self.assertEqual("nova",msgs[0]["author"])
        entry=self.b.get_entry("grok",self.eid)
        self.assertEqual([m1],[m["id"] for m in entry["chat_refs"]])
        brief=self.b.brief("nova",self.pid)
        self.assertEqual(2,brief["chat_count"]); self.assertEqual(m2,brief["latest_chat_id"])
        actions=[a["action"] for a in self.b.audit_list("nova",self.pid)]
        self.assertEqual(2,actions.count("chat_post"))
    def test_refs_validated_same_project_only(self):
        with self.assertRaises(PermissionError):
            self.b.chat_post("nova",self.pid,"fremder Verweis",[self.foreign])
        with self.assertRaises(ValueError):
            self.b.chat_post("nova",self.pid,"gibt es nicht",[99999])
        with self.assertRaises(ValueError):
            self.b.chat_post("nova",self.pid,"keine Id",["x"])
        # duplicate refs collapse, order kept
        m=self.b.chat_post("nova",self.pid,"doppelt",[self.eid,self.eid])
        self.assertEqual([self.eid],self.b.chat_list("nova",self.pid)[0]["entry_refs"])
        self.assertTrue(m)
    def test_isolation_and_ack_gate(self):
        self.b.chat_post("nova",self.pid,"nur Alpha")
        with self.assertRaises(PermissionError): self.b.chat_list("grok",self.other)
        with self.assertRaises(PermissionError): self.b.chat_search("grok",self.other,"Alpha")
        with self.assertRaises(PermissionError): self.b.chat_post("grok",self.other,"rein")
        self.b.grant("chatgpt",self.pid)  # grant without brief ack
        with self.assertRaises(PermissionError):
            self.b.chat_post("chatgpt",self.pid,"ohne Ack")
        self.assertEqual(1,len(self.b.chat_list("chatgpt",self.pid)))  # read allowed
    def test_secret_and_length_rejected(self):
        with self.assertRaises(ValueError):
            self.b.chat_post("nova",self.pid,"key ghp_"+"A"*24)
        with self.assertRaises(ValueError):
            self.b.chat_post("nova",self.pid,"password=hunter2")
        with self.assertRaises(ValueError):
            self.b.chat_post("nova",self.pid,"   ")
        with self.assertRaises(ValueError):
            self.b.chat_post("nova",self.pid,"x"*4001)
        self.assertEqual([],self.b.chat_list("nova",self.pid))
    def test_search_body_author_and_escaping(self):
        self.b.chat_post("nova",self.pid,"Master-CI ist rot")
        self.b.chat_post("grok",self.pid,"Fix liegt im Branch 100% fertig")
        self.b.chat_post("nova",self.pid,"Anderes Thema")
        self.assertEqual(1,len(self.b.chat_search("grok",self.pid,"master-ci")))
        self.assertEqual(2,len(self.b.chat_search("grok",self.pid,"nova")))
        # % is a literal, not a wildcard
        hits=self.b.chat_search("grok",self.pid,"100%")
        self.assertEqual(1,len(hits)); self.assertEqual("grok",hits[0]["author"])
        self.assertEqual([],self.b.chat_search("grok",self.pid,"%fertig%"))
        with self.assertRaises(ValueError): self.b.chat_search("grok",self.pid," ")
    def test_pagination_since_before_limit(self):
        ids=[self.b.chat_post("nova",self.pid,f"msg {i}") for i in range(5)]
        self.assertEqual(ids[-2:],[m["id"] for m in self.b.chat_list("nova",self.pid,limit=2)])
        self.assertEqual(ids[2:],[m["id"] for m in self.b.chat_list("nova",self.pid,since_id=ids[1])])
        self.assertEqual(ids[:2],[m["id"] for m in self.b.chat_list("nova",self.pid,before_id=ids[2])])
        with self.assertRaises(ValueError): self.b.chat_list("nova",self.pid,limit=0)
    def test_persistent_and_append_only(self):
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"board.db")
            b1=Board(path); pid=b1.create_project("p","P","g","markus")
            b1.chat_post("markus",pid,"bleibt gespeichert"); b1.db.close()
            b2=Board(path)
            msgs=b2.chat_list("markus",pid)
            self.assertEqual("bleibt gespeichert",msgs[0]["body"])
            # Slice 13: chat is owner-editable/deletable via web;
            # the audit log remains append-only (test_slice1).
            mid=msgs[0]["id"]
            edited=b2.web_chat_update("markus",mid,"korrigiert")
            self.assertEqual("korrigiert",edited["body"])
            self.assertTrue(edited["edited_at"])
            b2.web_chat_delete("markus",mid,confirm=True)
            self.assertEqual([],b2.chat_list("markus",pid))
            b2.db.close()
    def test_tools_registered_and_web_ui(self):
        for name in ("board_chat_post","board_chat_list","board_chat_read","board_chat_search"):
            self.assertIn(name,TOOLS)
        self.b.chat_post("nova",self.pid,"<script>alert(1)</script> Status",[self.eid])
        page=web_ui(self.b,user='markus').decode()
        self.assertIn("Gruppenchat",page)
        self.assertIn("&lt;script&gt;",page)
        self.assertNotIn("<script>alert",page)
        self.assertIn(f"refs:#{self.eid}",page)
if __name__=="__main__": unittest.main()
