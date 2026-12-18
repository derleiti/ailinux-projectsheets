import os, sys, tempfile, time, unittest
sys.path.insert(0, "..")
from app import Board, TOOLS, BudgetExceeded, web_ui

class Slice4FollowupsBudgets(unittest.TestCase):
    def setUp(self):
        self.b=Board()
        self.pid=self.b.create_project("alpha","Alpha","Ziel","markus")
        self.other=self.b.create_project("beta","Beta","Ziel","markus")
        self.b.grant("nova",self.pid); self.b.grant("grok",self.pid)
        self.b.grant("brumo",self.pid,role="lead")
        self.b.grant("nova",self.other)
        for a in ("nova","grok","brumo"): self.b.ack(a,self.pid)
        self.b.ack("nova",self.other)
        self.eid=self.b.create_entry("nova",self.pid,"todo","Fix CI")
        self.foreign=self.b.create_entry("nova",self.other,"todo","Fremd")
    def store(self,agent="nova",target="grok",prompt="Prüfe PR 214",reason="CI rot",**kw):
        return self.b.followup_store(agent,self.pid,target,prompt,reason,**kw)
    def test_store_approve_complete_flow(self):
        fid=self.store(entry_ref=self.eid)
        f=self.b.followup_get("grok",fid)
        self.assertEqual("entwurf",f["status"]); self.assertEqual(0,f["chain_depth"])
        # not yet approved: cannot complete
        with self.assertRaises(ValueError):
            self.b.followup_complete("grok",fid,"done")
        # agent cannot approve, lead can
        with self.assertRaises(PermissionError): self.b.followup_approve("grok",fid)
        f=self.b.followup_approve("brumo",fid)
        self.assertEqual("freigegeben",f["status"]); self.assertEqual("brumo",f["decided_by"])
        # brief shows it for target, no auto-delivery happened
        brief=self.b.brief("grok",self.pid)
        self.assertEqual([fid],[x["id"] for x in brief["followups_for_me"]])
        self.assertEqual(1,brief["followup_counts"]["freigegeben"])
        # only target or owner/lead completes, evidence required
        with self.assertRaises(PermissionError):
            self.b.followup_complete("nova",fid,"ich wars")
        with self.assertRaises(ValueError):
            self.b.followup_complete("grok",fid,"  ")
        f=self.b.followup_complete("grok",fid,"PR geprueft, Kommentar #1")
        self.assertEqual("erledigt",f["status"])
        actions=[a["action"] for a in self.b.audit_list("nova",self.pid)]
        for a in ("followup_store","followup_approve","followup_complete"):
            self.assertIn(a,actions)
    def test_author_cannot_self_approve_lead_but_owner_can(self):
        fid=self.store(agent="brumo",target="nova",prompt="Review bitte")
        with self.assertRaises(PermissionError): self.b.followup_approve("brumo",fid)
        self.assertEqual("freigegeben",self.b.followup_approve("markus",fid)["status"])
        fid2=self.store(agent="markus",target="nova",prompt="Owner-Auftrag")
        self.assertEqual("freigegeben",self.b.followup_approve("markus",fid2)["status"])
    def test_dedup_active_and_window(self):
        fid=self.store()
        with self.assertRaises(ValueError): self.store(prompt="  prüfe   PR 214 ")
        self.b.followup_discard("nova",fid,"veraltet")
        fid2=self.store()  # discarded frees dedup
        self.assertNotEqual(fid,fid2)
        # different target is not a duplicate
        self.store(target="nova")
    def test_chain_depth_max_3(self):
        parent=None; ids=[]
        for i in range(4):
            parent=self.store(prompt=f"Kette {i}",parent_id=parent)
            ids.append(parent)
            self.assertEqual(i,self.b.followup_get("nova",parent)["chain_depth"])
        with self.assertRaises(PermissionError):
            self.store(prompt="Kette 4",parent_id=parent)
    def test_validation_isolation_secret_expiry(self):
        with self.assertRaises(ValueError): self.store(target="unbekannt")
        with self.assertRaises(ValueError): self.store(reason="")
        with self.assertRaises(ValueError): self.store(prompt="key ghp_"+"A"*24)
        with self.assertRaises(ValueError): self.store(prompt="x"*4001)
        with self.assertRaises(PermissionError): self.store(entry_ref=self.foreign)
        fid=self.store(prompt="Team-Aufgabe",target="team")
        self.b.followup_approve("markus",fid)
        self.assertEqual("erledigt",
            self.b.followup_complete("nova",fid,"Team erledigt")["status"])
        old=self.store(prompt="Abgelaufen",expires_at=time.time()-10)
        self.assertTrue(self.b.followup_get("nova",old)["expired"])
        with self.assertRaises(ValueError): self.b.followup_approve("markus",old)
        with self.assertRaises(PermissionError):
            self.b.followup_list("grok",self.other)
        self.b.grant("chatgpt",self.pid)  # no ack
        with self.assertRaises(PermissionError):
            self.b.followup_store("chatgpt",self.pid,"nova","ohne Ack","grund")
    def test_discard_rules(self):
        fid=self.store()
        with self.assertRaises(PermissionError):
            self.b.followup_discard("grok",fid,"nicht meins")
        with self.assertRaises(ValueError): self.b.followup_discard("nova",fid,"")
        self.assertEqual("verworfen",
            self.b.followup_discard("brumo",fid,"Lead verwirft")["status"])
        with self.assertRaises(ValueError):
            self.b.followup_discard("nova",fid,"nochmal")
    def test_budget_daily_limit_and_status(self):
        self.b.budget_set("markus",self.pid,"nova","chat",2,per_minute=10)
        self.b.chat_post("nova",self.pid,"eins")
        self.b.chat_post("nova",self.pid,"zwei")
        with self.assertRaises(BudgetExceeded) as cm:
            self.b.chat_post("nova",self.pid,"drei")
        self.assertGreater(cm.exception.retry_after,0)
        st=self.b.budget_status("nova",self.pid)
        self.assertEqual(2,st["classes"]["chat"]["used_today"])
        self.assertEqual(0,st["classes"]["chat"]["remaining_today"])
        # other agent unaffected, owner exempt
        self.b.chat_post("grok",self.pid,"grok darf")
        for i in range(3): self.b.chat_post("markus",self.pid,f"owner {i}")
        self.assertTrue(self.b.budget_status("markus",self.pid)["owner_exempt"])
        # failed op did not consume budget
        self.assertEqual(2,self.b.budget_status("nova",self.pid)["classes"]["chat"]["used_today"])
    def test_budget_rate_limit_and_write_class(self):
        self.b.budget_set("markus",self.pid,"nova","followup",50,per_minute=1)
        self.store(prompt="Erster")
        with self.assertRaises(BudgetExceeded):
            self.store(prompt="Zweiter sofort")
        self.b.budget_set("markus",self.pid,"grok","write",1,per_minute=10)
        self.b.create_entry("grok",self.pid,"todo","Eins")
        with self.assertRaises(BudgetExceeded):
            self.b.create_entry("grok",self.pid,"todo","Zwei")
        # limit 0 blocks entirely
        self.b.budget_set("markus",self.pid,"grok","chat",0)
        with self.assertRaises(BudgetExceeded):
            self.b.chat_post("grok",self.pid,"blockiert")
    def test_budget_set_permissions_and_validation(self):
        with self.assertRaises(PermissionError):
            self.b.budget_set("brumo",self.pid,"nova","chat",5)
        with self.assertRaises(ValueError):
            self.b.budget_set("markus",self.pid,"nova","unbekannt",5)
        with self.assertRaises(ValueError):
            self.b.budget_set("markus",self.pid,"nova","chat",-1)
        with self.assertRaises(ValueError):
            self.b.budget_set("markus",self.pid,"fremder","chat",5)
        with self.assertRaises(PermissionError):
            self.b.budget_status("nova",self.pid,"grok")
        st=self.b.budget_status("brumo",self.pid,"nova")  # lead may view
        self.assertEqual("nova",st["agent"])
        self.b.budget_set("markus",self.pid,"nova","chat",5)
        actions=[a["action"] for a in self.b.audit_list("nova",self.pid)]
        self.assertIn("budget_set",actions)
    def test_persistence_and_web_ui_and_tools(self):
        for name in ("board_followup_store","board_followup_list","board_followup_get",
                     "board_followup_approve","board_followup_complete",
                     "board_followup_discard","board_budget_status","board_budget_set"):
            self.assertIn(name,TOOLS)
        self.assertEqual(36,len(TOOLS))
        fid=self.store(prompt="<script>alert(1)</script> weiter",title="Titel <b>")
        page=web_ui(self.b,user='markus').decode()
        self.assertIn("Follow-up prompt store",page)
        self.assertIn("budgets today",page)
        self.assertIn("&lt;b&gt;",page)
        self.assertNotIn("<script>alert",page)
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"board.db")
            b1=Board(path); pid=b1.create_project("p","P","g","markus")
            b1.grant("nova",pid); b1.ack("nova",pid)
            f1=b1.followup_store("nova",pid,"team","Bleibt","grund")
            b1.budget_set("markus",pid,"nova","chat",7)
            b1.db.close()
            b2=Board(path)
            self.assertEqual("entwurf",b2.followup_get("nova",f1)["status"])
            self.assertEqual(7,b2.budget_status("nova",pid)["classes"]["chat"]["daily_limit"])
            self.assertEqual(1,b2.budget_status("nova",pid)["classes"]["followup"]["used_today"])
            b2.db.close()
if __name__=="__main__": unittest.main()
