import os, sys, tempfile, time, unittest
sys.path.insert(0, "..")
from app import Board, TOOLS, web_ui

class Slice5AutoReprompt(unittest.TestCase):
    def setUp(self):
        self.b=Board()
        self.pid=self.b.create_project("alpha","Alpha","Ziel","markus")
        self.other=self.b.create_project("beta","Beta","Ziel","markus")
        self.b.grant("nova",self.pid); self.b.grant("grok",self.pid)
        self.b.grant("brumo",self.pid,role="lead")
        self.b.grant("nova",self.other)
        for a in ("nova","grok","brumo"): self.b.ack(a,self.pid)
        self.b.ack("nova",self.other)
        self.eid=self.b.create_entry("nova",self.pid,"todo","Fix CI",gate="merge")
    def store(self,agent="nova",target="grok",prompt="Prüfe PR 214",**kw):
        return self.b.followup_store(agent,self.pid,target,prompt,"CI rot",**kw)
    def approved(self,**kw):
        fid=self.store(**kw); self.b.followup_approve("brumo",fid); return fid
    def enable(self,cooldown=0):
        return self.b.auto_reprompt_set("markus",self.pid,True,cooldown)
    def test_default_off_approval_delivers_nothing(self):
        st=self.b.auto_reprompt_status("nova",self.pid)
        self.assertFalse(st["enabled"]); self.assertEqual(300,st["cooldown_seconds"])
        fid=self.store()
        result=self.b.followup_approve("brumo",fid)
        self.assertEqual("freigegeben",result["status"])
        self.assertFalse(result["auto_delivery_attempt"]["delivered"])
        self.assertEqual("auto_reprompt_disabled",
                         result["auto_delivery_attempt"]["reason"])
        self.assertFalse(self.b.followup_get("grok",fid)["auto_delivered"])
        self.assertEqual(["gate"],[m["kind"] for m in self.b.chat_list("nova",self.pid)])
        # run while disabled is a no-op report, not an error
        run=self.b.auto_reprompt_run("brumo",self.pid)
        self.assertFalse(run["enabled"]); self.assertEqual([],run["delivered"])
    def test_only_owner_enables_and_kill_switch(self):
        with self.assertRaises(PermissionError):
            self.b.auto_reprompt_set("brumo",self.pid,True,0)
        with self.assertRaises(ValueError):
            self.b.auto_reprompt_set("markus",self.pid,True,-1)
        with self.assertRaises(ValueError):
            self.b.auto_reprompt_set("markus",self.pid,"ja",0)
        self.enable()
        self.assertTrue(self.b.auto_reprompt_status("nova",self.pid)["enabled"])
        fid=self.approved(prompt="Nach Kill-Switch")
        # delivered on approval while enabled; now kill and prove stop
        self.assertTrue(self.b.followup_get("grok",fid)["auto_delivered"])
        self.b.auto_reprompt_set("markus",self.pid,False)
        fid2=self.approved(prompt="Wird nicht zugestellt")
        self.assertFalse(self.b.followup_get("grok",fid2)["auto_delivered"])
        actions=[a["action"] for a in self.b.audit_list("nova",self.pid)]
        self.assertIn("auto_reprompt_enabled",actions)
        self.assertIn("auto_reprompt_kill_switch",actions)
    def test_delivery_entry_chat_budget_audit_no_gate(self):
        self.enable()
        fid=self.approved(entry_ref=self.eid)
        f=self.b.followup_get("grok",fid)
        self.assertTrue(f["auto_delivered"])
        delivery=f["auto_delivery"]
        entry=self.b.get_entry("grok",delivery["entry_id"])
        self.assertEqual("todo",entry["sheet"]); self.assertEqual("",entry["gate"])
        self.assertEqual("system",entry["author"])
        self.assertIn("kein Gate",entry["body"])
        self.assertIn("Prüfe PR 214",entry["body"])
        chat=self.b.chat_list("grok",self.pid)
        self.assertEqual(["gate","auto_reprompt"],[m["kind"] for m in chat])
        self.assertEqual("system",chat[-1]["author"])
        self.assertIn(delivery["entry_id"],chat[-1]["entry_refs"])
        self.assertIn(self.eid,chat[-1]["entry_refs"])
        # budget charged to author and target
        for who in ("nova","grok"):
            st=self.b.budget_status(who,self.pid)
            self.assertEqual(1,st["classes"]["auto_reprompt"]["used_today"])
        actions=[a["action"] for a in self.b.audit_list("nova",self.pid)]
        self.assertIn("auto_reprompt_delivered",actions)
        # gate entry itself untouched: still open, only owner can close
        self.assertEqual("offen",self.b.get_entry("nova",self.eid)["status"])
        with self.assertRaises(PermissionError):
            self.b.set_status("grok",self.eid,"verworfen","auto sagt so")
    def test_only_approved_and_no_double_delivery(self):
        self.enable()
        draft=self.store(prompt="Nur Entwurf")
        run=self.b.auto_reprompt_run("brumo",self.pid)
        self.assertEqual([],run["delivered"])
        self.assertFalse(self.b.followup_get("nova",draft)["auto_delivered"])
        fid=self.approved(prompt="Einmalig")
        self.assertTrue(self.b.followup_get("grok",fid)["auto_delivered"])
        run=self.b.auto_reprompt_run("brumo",self.pid)
        self.assertEqual([],run["delivered"]); self.assertEqual([],run["skipped"])
        again=self.b._auto_deliver_one(fid)
        self.assertEqual("already_delivered",again["reason"])
        self.assertEqual(2,len(self.b.chat_list("nova",self.pid)))
    def test_cooldown_per_target_and_run_later(self):
        self.b.auto_reprompt_set("markus",self.pid,True,300)
        first=self.approved(prompt="Erster")
        self.assertTrue(self.b.followup_get("grok",first)["auto_delivered"])
        second=self.approved(prompt="Zweiter sofort")
        self.assertFalse(self.b.followup_get("grok",second)["auto_delivered"])
        run=self.b.auto_reprompt_run("brumo",self.pid)
        self.assertEqual("cooldown",run["skipped"][0]["reason"])
        self.assertGreater(run["skipped"][0]["retry_after"],0)
        # other target not cooled down
        third=self.approved(target="nova",prompt="An Nova")
        self.assertTrue(self.b.followup_get("nova",third)["auto_delivered"])
        # after cooldown window the pending one delivers via run
        later=time.time()+301
        run=self.b.auto_reprompt_run("brumo",self.pid,now=later)
        self.assertEqual([second],[d["followup_id"] for d in run["delivered"]])
    def test_budget_blocks_and_pending_stays(self):
        self.b.budget_set("markus",self.pid,"grok","auto_reprompt",1,per_minute=10)
        self.enable()
        first=self.approved(prompt="Budget eins")
        self.assertTrue(self.b.followup_get("grok",first)["auto_delivered"])
        second=self.approved(prompt="Budget zwei")
        f=self.b.followup_get("grok",second)
        self.assertFalse(f["auto_delivered"]); self.assertEqual("freigegeben",f["status"])
        run=self.b.auto_reprompt_run("brumo",self.pid)
        self.assertTrue(run["skipped"][0]["reason"].startswith("budget:"))
        # author budget also enforced
        self.b.budget_set("markus",self.pid,"nova","auto_reprompt",0)
        third=self.store(target="brumo",prompt="Autor blockiert")
        self.b.followup_approve("markus",third)
        self.assertFalse(self.b.followup_get("brumo",third)["auto_delivered"])
    def test_pause_agent_and_resume(self):
        self.enable()
        with self.assertRaises(PermissionError):
            self.b.auto_reprompt_pause_agent("brumo",self.pid,"grok",True)
        self.b.auto_reprompt_pause_agent("markus",self.pid,"grok",True)
        fid=self.approved(prompt="Pausiert")
        self.assertFalse(self.b.followup_get("grok",fid)["auto_delivered"])
        run=self.b.auto_reprompt_run("brumo",self.pid)
        self.assertEqual("target_paused",run["skipped"][0]["reason"])
        self.b.auto_reprompt_pause_agent("markus",self.pid,"grok",False)
        run=self.b.auto_reprompt_run("brumo",self.pid)
        self.assertEqual([fid],[d["followup_id"] for d in run["delivered"]])
    def test_enable_delivers_backlog_team_and_depth(self):
        fid=self.approved(prompt="Backlog")
        team=self.store(target="team",prompt="Team bitte")
        self.b.followup_approve("brumo",team)
        result=self.enable()
        delivered={d["followup_id"] for d in result["run"]["delivered"]}
        self.assertEqual({fid,team},delivered)
        # team delivery charges author only
        self.assertEqual(2,self.b.budget_status("nova",self.pid)
                         ["classes"]["auto_reprompt"]["used_today"])
        # chain depth 3 delivers, depth 4 cannot even be stored
        self.b.budget_set("markus",self.pid,"nova","auto_reprompt",30,per_minute=50)
        self.b.budget_set("markus",self.pid,"grok","auto_reprompt",30,per_minute=50)
        parent=None
        for i in range(4):
            parent=self.store(prompt=f"Kette {i}",parent_id=parent)
            self.b.followup_approve("brumo",parent)
        self.assertEqual(3,self.b.followup_get("grok",parent)["chain_depth"])
        self.assertTrue(self.b.followup_get("grok",parent)["auto_delivered"])
    def test_expired_and_isolation_and_run_permissions(self):
        self.enable()
        fid=self.store(prompt="Laeuft ab",expires_at=time.time()+60)
        self.b.followup_approve("brumo",fid)
        self.assertTrue(self.b.followup_get("grok",fid)["auto_delivered"])
        fid2=self.store(prompt="Schon abgelaufen",expires_at=time.time()-5)
        with self.assertRaises(ValueError): self.b.followup_approve("brumo",fid2)
        with self.assertRaises(PermissionError):
            self.b.auto_reprompt_run("nova",self.pid)
        with self.assertRaises(PermissionError):
            self.b.auto_reprompt_status("grok",self.other)
        with self.assertRaises(PermissionError):
            self.b.auto_reprompt_status("brumo",self.other)
    def test_persistence_web_ui_tools_brief(self):
        for name in ("board_auto_reprompt_status","board_auto_reprompt_set",
                     "board_auto_reprompt_pause_agent","board_auto_reprompt_run"):
            self.assertIn(name,TOOLS)
        self.assertEqual(39,len(TOOLS))
        self.enable()
        fid=self.approved(prompt="<script>alert(1)</script> weiter")
        page=web_ui(self.b,user='markus').decode()
        self.assertIn("Auto-reprompt: on",page)
        self.assertIn("zugestellt als Eintrag",page)
        self.assertNotIn("<script>alert",page)
        brief=self.b.brief("grok",self.pid)
        self.assertTrue(brief["auto_reprompt"]["enabled"])
        self.assertEqual(1,brief["auto_reprompt"]["delivered_total"])
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"board.db")
            b1=Board(path); pid=b1.create_project("p","P","g","markus")
            b1.grant("nova",pid); b1.grant("grok",pid)
            b1.ack("nova",pid); b1.ack("grok",pid)
            b1.auto_reprompt_set("markus",pid,True,0)
            f1=b1.followup_store("nova",pid,"grok","Bleibt","grund")
            b1.followup_approve("markus",f1)
            self.assertTrue(b1.followup_get("grok",f1)["auto_delivered"])
            b1.db.close()
            b2=Board(path)
            self.assertTrue(b2.auto_reprompt_status("nova",pid)["enabled"])
            self.assertTrue(b2.followup_get("grok",f1)["auto_delivered"])
            run=b2.auto_reprompt_run("markus",pid)
            self.assertEqual([],run["delivered"])
            b2.db.close()
if __name__=="__main__": unittest.main()
