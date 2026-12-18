"""Slice 21: root-URL MCP alias.

Live 2026-12-18: ChatGPT completed OAuth (token + 16 grants) but its
MCP client POSTed initialize to "/" because the connector was
configured with the bare origin https://projectsheets.ailinux.me
instead of .../v1/mcp. Root answered 404, so Nova saw zero tools
even after the annotations fix. Grok probed the root the same way.
Discovery lives at the root, so the root now answers MCP JSON-RPC
with the same Bearer auth and grants; the web UI stays on GET /.
"""
import http.client, json, os, sys, threading, unittest
from http.server import HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app
from app import Board


class RootMcpAlias(unittest.TestCase):
    def setUp(self):
        self.board = Board()
        self.pid = self.board.create_project("demo", "demo", "", "markus")
        self.token = self.board.grant("nova", self.pid)
        self.old = app.BOARD
        app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r.status, dict(r.getheaders()), data

    def rpc(self, path, method, params=None, token=None, rid=1):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        body = json.dumps({"jsonrpc": "2.0", "id": rid,
                           "method": method, "params": params or {}})
        status, hdrs, data = self.req("POST", path, body, headers)
        return status, hdrs, json.loads(data) if data else None

    def test_chatgpt_root_chain(self):
        # initialize -> notification -> tools/list -> whoami on "/"
        status, _, init = self.rpc("/", "initialize",
                                   {"protocolVersion": "2025-06-18"},
                                   self.token)
        self.assertEqual(200, status)
        self.assertEqual("2025-06-18",
                         init["result"]["protocolVersion"])
        status, _, _ = self.req(
            "POST", "/",
            json.dumps({"jsonrpc": "2.0",
                        "method": "notifications/initialized"}),
            {"Content-Type": "application/json",
             "Authorization": "Bearer " + self.token})
        self.assertEqual(202, status)
        status, _, listed = self.rpc("/", "tools/list", {},
                                     self.token, rid=2)
        self.assertEqual(200, status)
        self.assertEqual(44, len(listed["result"]["tools"]))
        status, _, who = self.rpc(
            "/", "tools/call",
            {"name": "board_whoami", "arguments": {}},
            self.token, rid=3)
        self.assertEqual(200, status)
        projects = who["result"]["structuredContent"]["projects"]
        self.assertEqual([self.pid], [p["id"] for p in projects])

    def test_root_without_token_challenges(self):
        status, hdrs, _ = self.rpc("/", "initialize", {})
        self.assertEqual(401, status)
        self.assertIn("oauth-protected-resource",
                      hdrs["WWW-Authenticate"])
        status, hdrs, _ = self.req("GET", "/",
                                   headers={"Accept":
                                            "text/event-stream"})
        self.assertEqual(401, status)
        self.assertIn("WWW-Authenticate", hdrs)

    def test_web_ui_and_non_rpc_root_unchanged(self):
        status, _, data = self.req("GET", "/")
        self.assertEqual(200, status)
        self.assertIn(b"ProjectSheets", data)
        status, _, _ = self.req(
            "POST", "/", json.dumps({"hello": "world"}),
            {"Content-Type": "application/json"})
        self.assertEqual(404, status)
        status, _, _ = self.req("DELETE", "/")
        self.assertEqual(405, status)


if __name__ == "__main__":
    unittest.main()
