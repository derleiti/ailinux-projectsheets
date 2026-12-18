"""Slice 19: tool annotations so ChatGPT-class clients expose read tools.

ChatGPT treats tools without readOnlyHint as write actions and hides
them on read-only connector plans; live 2026-12-18 Nova saw zero
callable ProjectSheets tools although OAuth/token/grants succeeded.
"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app

class ToolAnnotations(unittest.TestCase):
    def test_every_tool_has_annotations(self):
        tools = app.mcp_tools_list()
        self.assertEqual(len(tools), 39)
        for t in tools:
            a = t["annotations"]
            for k in ("readOnlyHint","destructiveHint",
                      "idempotentHint","openWorldHint"):
                self.assertIsInstance(a[k], bool, (t["name"],k))
            self.assertTrue(t["title"])

    def test_read_tools_marked_read_only(self):
        by = {t["name"]: t["annotations"] for t in app.mcp_tools_list()}
        for name in ("board_whoami","board_overview","board_project_brief",
                     "board_list_entries","board_get_entry","board_audit",
                     "board_chat_search","board_followup_list",
                     "board_budget_status","board_scheduler_status"):
            self.assertTrue(by[name]["readOnlyHint"], name)
            self.assertFalse(by[name]["destructiveHint"], name)
        # At least the read surface must survive a read-only client.
        read = [n for n,a in by.items() if a["readOnlyHint"]]
        self.assertGreaterEqual(len(read), 19)

    def test_write_tools_not_read_only(self):
        by = {t["name"]: t["annotations"] for t in app.mcp_tools_list()}
        for name in ("board_create_entry","board_update_entry",
                     "board_set_status","board_claim","board_chat_post",
                     "board_followup_store","board_budget_set",
                     "board_auto_reprompt_run","board_ack_brief"):
            self.assertFalse(by[name]["readOnlyHint"], name)

    def test_chatgpt_chain_tools_list_shape(self):
        # initialize -> tools/list as a ChatGPT-class client sees it.
        status, body = app.mcp_handle(None, "agent", {
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-06-18"}})
        self.assertEqual(status, 200)
        self.assertIn("capabilities", body["result"])
        status, body = app.mcp_handle(None, "agent", {
            "jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
        self.assertEqual(status, 200)
        tools = body["result"]["tools"]
        self.assertEqual(len(tools), 39)
        for t in tools:
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertIn("annotations", t)

if __name__ == "__main__":
    unittest.main()
