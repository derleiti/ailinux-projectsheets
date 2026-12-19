import http.client
import threading
import unittest
from unittest.mock import patch
from http.server import HTTPServer
import app


class CompactTests(unittest.TestCase):
    def setUp(self):
        self.b = app.Board(":memory:")
        self.addCleanup(self.b.db.close)
        self.p = self.b.create_project("test","Test","","owner")
        self.other = self.b.create_project("other","Other","","other-owner")
        self.b.grant("worker", self.p)
        self.b.ack("worker", self.p)

    def entry(self, sheet="todo", title="Example", body="Read this next.", **kw):
        return self.b.create_entry("owner", self.p, sheet, title, body, **kw)

    def rpc(self, method, params=None, scope=app.OAUTH_SCOPE_READ):
        return app.mcp_handle(self.b, "worker", {
            "jsonrpc":"2.0","id":1,"method":method,"params":params or {}
        }, scope)[1]

    def test_sections_and_immutable_source(self):
        long = "One key point. " + "extra words " * 50
        task = self.entry(body=long)
        gate = self.entry(gate="merge_deploy")
        status = self.entry("status")
        goal = self.entry("ziele")
        history = self.entry("todo")
        self.b.add_evidence("owner",history,"Some evidence.")
        self.b.set_status("owner",history,"erledigt")
        result = self.b.compact_context("worker",self.p)["sections"]
        for key, eid in zip(app.COMPACT_SECTIONS, [gate, task, status, goal, history]):
            self.assertEqual([e["id"] for e in result[key]["entries"]],[eid])
        self.assertTrue(result["decisions"]["entries"][0]["approval_required"])
        self.assertLessEqual(len(result["next"]["entries"][0]["preview"]),140)
        self.assertNotIn("body",result["next"]["entries"][0])
        self.assertEqual(self.b.get_entry("worker",task)["body"], long)

    def test_pagination_and_bounds(self):
        ids = [self.entry() for _ in range(5)]
        a = self.b.compact_context("worker",self.p,"next",2)["sections"]["next"]
        b = self.b.compact_context("worker",self.p,"next",2,a["next_before_id"])["sections"]["next"]
        self.assertEqual([x["id"] for x in a["entries"]+b["entries"]],ids[:0:-1])
        for kwargs in ({"limit":0},{"limit":13},{"limit":True},{"section":[]},{"before_id":1},
                       {"section":"next","before_id":2**80}):
            with self.assertRaises(ValueError):
                self.b.compact_context("worker",self.p,**kwargs)

    def test_rpc_scope_and_grants(self):
        tools = {t["name"]:t for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertTrue(tools["board_compact_context"]["annotations"]["readOnlyHint"])
        self.assertNotIn("board_set_compact_summary", tools)
        for pid, ok in ((self.p,True),(self.other,False)):
            data = self.rpc("tools/call", {
                "name":"board_compact_context","arguments":{"project_id":pid}
            })["result"]
            self.assertEqual(not data.get("isError",False),ok)
        data = self.rpc("tools/call", {
            "name":"board_set_compact_summary","arguments":{"entry_id":1,"version":1,"summary":"test"}
        })["result"]
        self.assertEqual(data["structuredContent"]["error"],"insufficient_scope")

    def test_summary_requires_claim_and_revision(self):
        eid = self.entry(body="Original context.")
        with self.assertRaises(PermissionError):
            self.b.set_compact_summary("worker",eid,1,"Clear summary.")
        self.b.claim("worker",eid)
        ver = self.b.get_entry("worker",eid)["version"]
        result = self.rpc("tools/call", {
            "name":"board_set_compact_summary",
            "arguments":{"entry_id":eid,"version":ver,"summary":"Clear summary."}
        }, app.OAUTH_SCOPE_WRITE)["result"]
        self.assertTrue(result["structuredContent"]["changed"])
        view = self.b.compact_context("worker",self.p)["sections"]["next"]["entries"][0]
        self.assertEqual(view["preview"],"Clear summary.")
        self.assertEqual(view["preview_type"],"agent_summary")
        self.assertEqual(self.b.get_entry("worker",eid)["body"],"Original context.")
        with self.assertRaises(ValueError):
            self.b.set_compact_summary("worker",eid,ver,"Stale write.")
        self.b.update_entry("worker",eid,{"body":"New original."},ver+1)
        view = self.b.compact_context("worker",self.p)["sections"]["next"]["entries"][0]
        self.assertEqual(view["preview"],"New original.")

    def test_summary_gate_and_rollback(self):
        gate = self.entry(gate="release")
        with self.assertRaises(PermissionError):
            self.b.set_compact_summary("owner",gate,1,"Not approved.")
        eid=self.entry()
        self.assertTrue(self.b.set_compact_summary("owner",eid,1,"Clear.")["changed"])
        self.assertFalse(self.b.set_compact_summary("owner",eid,2,"Clear.")["changed"])
        self.assertTrue(self.b.set_compact_summary("owner",eid,2,"")["changed"])
        self.assertEqual(self.b.get_entry("owner",eid)["compact_summary"],"")

    def test_web_detail_keeps_evidence_and_checks_owner(self):
        eid = self.entry(title="<script>title</script>",body="Words " * 150)
        self.b.add_evidence("owner",eid,"<script>evidence</script>")
        csrf = "test"
        index = app.web_ui(self.b,user="owner",csrf=csrf,project_id=self.p).decode()
        self.assertIn("At a glance", index)
        self.assertIn(app._entry_url(eid), index)
        self.assertNotIn("<script>title</script>", index)
        detail = app._entry_detail_ui(self.b,"owner",eid,csrf).decode()
        self.assertIn("&lt;script&gt;evidence&lt;/script&gt;",detail)
        self.assertIn("<details open>",detail)
        with self.assertRaises(KeyError):
            app._entry_detail_ui(self.b,"other-owner",eid,csrf)

    def test_http_entry_route_never_falls_back_to_other_project(self):
        eid = self.entry(body="Proof original.")
        handler = type("Quiet",(app.H,),{"log_message":lambda *args:None})
        with HTTPServer(("127.0.0.1",0),handler) as server, patch.object(app,"BOARD",self.b):
            t=threading.Thread(target=server.serve_forever,daemon=True)
            t.start()
            try:
                def get(user=None):
                    conn=http.client.HTTPConnection(*server.server_address,timeout=3)
                    headers={}
                    if user:
                        headers["Cookie"]=app.WEB_SESSION_COOKIE+"=test-"+user
                    try:
                        conn.request("GET",app._entry_url(eid),headers=headers)
                        r=conn.getresponse()
                        return r.status,r.read().decode()
                    finally:
                        conn.close()
                def sessions(token):
                    return {"user":token[5:],"wp_user_id":None} if token and token.startswith("test-") else None
                with patch.object(self.b,"web_session_info",side_effect=sessions):
                    self.assertEqual(get()[0],303)
                    self.assertEqual(get("other-owner")[0],404)
                    status, result=get("owner")
                    self.assertEqual(status,200)
                    self.assertIn("Proof original.",result)
            finally:
                server.shutdown()
                t.join()

if __name__ == "__main__":
    unittest.main()
