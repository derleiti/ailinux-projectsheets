"""Gateway Slice A dark: aggregation, routing, degradation, scopes.

Fake upstream transport only; no network, no real tokens. The token
value used here is a dummy and must appear only in the transport call
to the loopback upstream, never in any response.
"""
import os
import unittest
from unittest import mock

import app
from app import Board, IntelligenceGateway, mcp_handle, mcp_tools_list

INTEL_TOOLS = [
    {"name": "intel_doc_search", "description": "search",
     "inputSchema": {"type": "object", "properties": {}},
     "annotations": {"readOnlyHint": True}},
    {"name": "intel_doc_register", "description": "register",
     "inputSchema": {"type": "object", "properties": {}},
     "annotations": {"readOnlyHint": False}},
    # must be dropped: non-intel name and board collision / bad schema
    {"name": "board_whoami", "inputSchema": {"type": "object"}},
    {"name": "evil_tool", "inputSchema": {"type": "object"}},
    {"name": "intel_broken"},
]


class FakeTransport:
    def __init__(self, mode="ok"):
        self.mode = mode
        self.calls = []

    def __call__(self, url, payload, token, timeout):
        self.calls.append((url, payload, token, timeout))
        if self.mode == "down":
            raise ConnectionRefusedError("refused")
        if self.mode == "auth":
            return 403, {"error": {"code": "insufficient_scope"}}
        if payload["method"] == "tools/list":
            return 200, {"jsonrpc": "2.0", "id": payload["id"],
                         "result": {"tools": INTEL_TOOLS}}
        return 200, {"jsonrpc": "2.0", "id": payload["id"],
                     "result": {"content": [{"type": "text",
                                             "text": "intel-ok"}],
                                "structuredContent": {"ok": True},
                                "isError": False}}


def rpc(method, params=None, rid=1):
    return {"jsonrpc": "2.0", "id": rid, "method": method,
            "params": params or {}}


class GatewayDark(unittest.TestCase):
    def setUp(self):
        self.b = Board()
        self.transport = FakeTransport()
        self.gw = IntelligenceGateway(enabled=True,
                                      transport=self.transport)

    def handle(self, payload, scope="projectsheets:read "
                                    "projectsheets:write", gw="default"):
        return mcp_handle(self.b, "agent-x", payload, scope=scope,
                          token="dummy-token",
                          gateway=self.gw if gw == "default" else gw)

    def test_flag_off_is_old_board(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PROJECTSHEETS_INTELLIGENCE_GATEWAY_ENABLED",
                           None)
            app._GATEWAY = None
            _, resp = self.handle(rpc("tools/list"), gw=None)
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(len(mcp_tools_list()), len(names))
        self.assertFalse(any(n.startswith("intel_") for n in names))
        _, resp = self.handle(rpc("tools/call", {
            "name": "intel_doc_search", "arguments": {}}), gw=False)
        self.assertEqual(-32602, resp["error"]["code"])

    def test_aggregation_one_catalog(self):
        _, resp = self.handle(rpc("tools/list"))
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertIn("board_whoami", names)
        self.assertIn("intel_doc_search", names)
        self.assertIn("intel_doc_register", names)
        self.assertNotIn("evil_tool", names)
        self.assertNotIn("intel_broken", names)
        self.assertEqual(1, names.count("board_whoami"))
        # cached per scope: second list does not hit upstream again
        self.handle(rpc("tools/list"))
        lists = [c for c in self.transport.calls
                 if c[1]["method"] == "tools/list"]
        self.assertEqual(1, len(lists))
        # token only went to the loopback upstream
        self.assertTrue(all(c[0].startswith("http://127.0.0.1:")
                            for c in self.transport.calls))
        self.assertNotIn("dummy-token", str(resp))

    def test_routing_intel_and_board(self):
        _, resp = self.handle(rpc("tools/call", {
            "name": "intel_doc_search",
            "arguments": {"project_id": 17}}, rid=7))
        self.assertEqual(7, resp["id"])
        self.assertFalse(resp["result"]["isError"])
        self.assertEqual("intel_doc_search",
                         self.transport.calls[-1][1]["params"]["name"])
        # board call stays local, no upstream traffic
        before = len(self.transport.calls)
        _, resp = self.handle(rpc("tools/call", {
            "name": "board_whoami", "arguments": {}}))
        self.assertFalse(resp["result"]["isError"])
        self.assertEqual(before, len(self.transport.calls))

    def test_read_only_scope_filters_and_blocks_write(self):
        _, resp = self.handle(rpc("tools/list"),
                              scope="projectsheets:read")
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertIn("intel_doc_search", names)
        self.assertNotIn("intel_doc_register", names)
        self.assertNotIn("board_create_entry", names)
        _, resp = self.handle(rpc("tools/call", {
            "name": "intel_doc_register", "arguments": {}}),
            scope="projectsheets:read")
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual("insufficient_scope",
                         resp["result"]["structuredContent"]["error"])
        calls = [c for c in self.transport.calls
                 if c[1]["method"] == "tools/call"]
        self.assertEqual([], calls)

    def test_intelligence_down_degrades(self):
        gw = IntelligenceGateway(enabled=True,
                                 transport=FakeTransport("down"))
        _, resp = self.handle(rpc("tools/list"), gw=gw)
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(len(mcp_tools_list()), len(names))
        _, resp = self.handle(rpc("tools/call", {
            "name": "intel_doc_search", "arguments": {}}), gw=gw)
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual("intelligence_unavailable",
                         resp["result"]["structuredContent"]["error"])
        # board still works while intelligence is down
        _, resp = self.handle(rpc("tools/call", {
            "name": "board_whoami", "arguments": {}}), gw=gw)
        self.assertFalse(resp["result"]["isError"])

    def test_legacy_scope_auth_error_maps_cleanly(self):
        gw = IntelligenceGateway(enabled=True,
                                 transport=FakeTransport("auth"))
        _, resp = self.handle(rpc("tools/list"), scope="projectsheets",
                              gw=gw)
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertFalse(any(n.startswith("intel_") for n in names))
        _, resp = self.handle(rpc("tools/call", {
            "name": "intel_doc_search", "arguments": {}}),
            scope="projectsheets", gw=gw)
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual("insufficient_scope",
                         resp["result"]["structuredContent"]["error"])
        self.assertNotIn("dummy-token", str(resp))

    def test_non_loopback_upstream_stays_dark(self):
        for url in ("https://example.com/v1/mcp",
                    "http://192.168.1.5:18767/v1/mcp",
                    "http://127.0.0.1:18767/other",
                    "http://user:pass@127.0.0.1:18767/v1/mcp"):
            gw = IntelligenceGateway(enabled=True, url=url,
                                     transport=self.transport)
            self.assertFalse(gw.enabled, url)


if __name__ == "__main__":
    unittest.main()
