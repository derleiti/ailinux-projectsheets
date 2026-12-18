import base64, hashlib, http.client, json, sys, threading, time, unittest
from http.server import HTTPServer
from urllib.parse import urlencode, urlparse, parse_qs
sys.path.insert(0, "..")
import app
from app import (Board, RESOURCE_URL, OAUTH_SCOPE, BASE_URL, TOOLS,
                 TOOL_SPECS, mcp_handle, mcp_tools_list, consent_ui,
                 sign_wordpress_assertion,
                 mock_wordpress_admin_proof_verifier)

SECRET = "test-secret-not-a-real-credential-0123456789"

def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()

class Slice8Board(unittest.TestCase):
    def setUp(self):
        self.b = Board(wordpress_proof_secret=SECRET)
        self.client = self.b.oauth_register_client(
            "Muse", ["https://c.example/cb"])
        self.verifier = "v" * 50

    def authorize(self, **kw):
        args = dict(client_id=self.client["client_id"],
                    redirect_uri="https://c.example/cb", scope=OAUTH_SCOPE,
                    resource=RESOURCE_URL, code_challenge=pkce(self.verifier),
                    code_challenge_method="S256", state="st")
        args.update(kw)
        return self.b.oauth_create_request(**args)

    def assertion(self, req, decision="approve", **over):
        now = int(time.time())
        payload = {"iss": "https://ailinux.me", "site": "https://ailinux.me",
                   "aud": BASE_URL, "purpose": "projectsheets_consent",
                   "request_id": req["request_id"], "decision": decision,
                   "sub": "markus", "is_admin": True,
                   "roles": ["administrator"], "iat": now, "exp": now + 300,
                   "nonce": "nonce-" + str(time.time_ns())}
        payload.update(over)
        return sign_wordpress_assertion(payload, SECRET)

    def test_standard_authorize_no_agent_no_projects(self):
        req = self.authorize()
        d = self.b.oauth_consent_details(req["request_id"])
        self.assertTrue(d["agent"].startswith("muse-"))
        self.assertEqual([], d["projects"])
        page = consent_ui(self.b, req["request_id"]).decode()
        # slice13: login first, no project list/selection pre-auth
        self.assertIn("Sign in with your AILinux account first", page)
        self.assertNotIn("projectsheets_new_project", page)
        self.assertNotIn('type="password"', page)

    def test_scope_alias_mcp_accepted_normalized_unknown_rejected(self):
        req = self.authorize(scope="mcp")
        self.assertEqual(OAUTH_SCOPE,
                         self.b.oauth_consent_details(req["request_id"])["scope"])
        # Slice 18: unknown/missing scope normalizes to the only
        # issued scope instead of breaking hosted-client onboarding;
        # the consent page and token response state that scope.
        for scope in ("admin", ""):
            req = self.authorize(scope=scope)
            self.assertEqual(
                OAUTH_SCOPE,
                self.b.oauth_consent_details(req["request_id"])["scope"])

    def test_no_selection_no_approval_request_stays_pending(self):
        req = self.authorize()
        with self.assertRaises(PermissionError):
            self.b.oauth_approve_with_proof(
                req["request_id"], {"assertion": self.assertion(req)})
        self.assertEqual("pending_human_consent",
                         self.b.oauth_consent_details(req["request_id"])["status"])

    def test_signed_selection_creates_grant_only_there(self):
        pid = self.b.create_project("alpha", "Alpha", "g", "markus")
        other = self.b.create_project("beta", "Beta", "g", "markus")
        req = self.authorize()
        approved = self.b.oauth_approve_with_proof(
            req["request_id"],
            {"assertion": self.assertion(req, project_ids=[pid])})
        tokens = self.b.oauth_exchange_code(
            approved["code"], self.client["client_id"],
            "https://c.example/cb", self.verifier, RESOURCE_URL)
        agent = self.b.agent_for(tokens["access_token"])
        self.assertTrue(self.b.can_read(agent, pid))
        self.assertFalse(self.b.can_read(agent, other))
        with self.assertRaises(PermissionError):  # code is one-time
            self.b.oauth_exchange_code(
                approved["code"], self.client["client_id"],
                "https://c.example/cb", self.verifier, RESOURCE_URL)

    def test_new_project_in_consent_first_project(self):
        req = self.authorize()
        approved = self.b.oauth_approve_with_proof(
            req["request_id"],
            {"assertion": self.assertion(req, new_project_name="TriForce Board")})
        self.assertEqual(1, len(approved["project_ids"]))
        tokens = self.b.oauth_exchange_code(
            approved["code"], self.client["client_id"],
            "https://c.example/cb", self.verifier, RESOURCE_URL)
        agent = self.b.agent_for(tokens["access_token"])
        pid = approved["project_ids"][0]
        self.assertTrue(self.b.can_read(agent, pid))
        self.assertEqual("owner", self.b.role("markus", pid))

    def test_selection_cannot_widen_prebound_request(self):
        pid = self.b.create_project("alpha", "Alpha", "g", "markus")
        other = self.b.create_project("beta", "Beta", "g", "markus")
        req = self.authorize(project_ids=[pid])
        with self.assertRaises(PermissionError):
            self.b.oauth_approve_with_proof(
                req["request_id"],
                {"assertion": self.assertion(req, project_ids=[other])})

    def test_mcp_jsonrpc(self):
        pid = self.b.create_project("alpha", "Alpha", "g", "markus")
        self.b.grant("agent-x", pid)
        status, resp = mcp_handle(self.b, "agent-x", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}})
        self.assertEqual(200, status)
        self.assertEqual("2025-03-26", resp["result"]["protocolVersion"])
        self.assertIn("instructions", resp["result"])
        status, resp = mcp_handle(self.b, "agent-x", {
            "jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual((202, None), (status, resp))
        status, resp = mcp_handle(self.b, "agent-x", {
            "jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = resp["result"]["tools"]
        self.assertEqual(40, len(tools))
        self.assertEqual(set(TOOLS), {t["name"] for t in tools})
        for t in tools:
            schema = t["inputSchema"]
            self.assertEqual("object", schema["type"])
            self.assertTrue(set(schema["required"]) <= set(schema["properties"]))
            self.assertTrue(t["description"])
        status, resp = mcp_handle(self.b, "agent-x", {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "board_whoami", "arguments": {}}})
        self.assertFalse(resp["result"]["isError"])
        self.assertEqual("agent-x", resp["result"]["structuredContent"]["agent"])
        # foreign project: clean isError, no stacktrace
        other = self.b.create_project("beta", "Beta", "g", "markus")
        status, resp = mcp_handle(self.b, "agent-x", {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "board_project_brief",
                       "arguments": {"project_id": other}}})
        self.assertTrue(resp["result"]["isError"])
        self.assertNotIn("Traceback", json.dumps(resp))
        status, resp = mcp_handle(self.b, "agent-x", {
            "jsonrpc": "2.0", "id": 5, "method": "no/such"})
        self.assertEqual(-32601, resp["error"]["code"])
        status, resp = mcp_handle(self.b, "agent-x", {"bad": True})
        self.assertEqual(-32600, resp["error"]["code"])
        self.assertEqual(40, len(TOOL_SPECS))
        self.assertEqual(40, len(mcp_tools_list()))

class Slice8Http(unittest.TestCase):
    def setUp(self):
        self.board = Board(
            wordpress_proof_verifier=mock_wordpress_admin_proof_verifier())
        self.pid = self.board.create_project("alpha", "Alpha", "g", "markus")
        self.old = app.BOARD
        app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.verifier = "v" * 50

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r.status, dict(r.getheaders()), data

    def register(self):
        status, _, data = self.req(
            "POST", "/oauth/register",
            json.dumps({"client_name": "Muse",
                        "redirect_uris": ["https://c.example/cb"]}),
            {"Content-Type": "application/json"})
        self.assertEqual(201, status)
        return json.loads(data)["client_id"]

    def authorize_path(self, client_id, **over):
        q = {"response_type": "code", "client_id": client_id,
             "redirect_uri": "https://c.example/cb", "scope": "mcp",
             "resource": RESOURCE_URL,
             "code_challenge": pkce(self.verifier),
             "code_challenge_method": "S256", "state": "xyz"}
        q.update(over)
        return "/oauth/authorize?" + urlencode(q)

    def test_full_browser_flow_and_mcp(self):
        client_id = self.register()
        # duplicate identical resource tolerated
        path = self.authorize_path(client_id) + "&resource=" + RESOURCE_URL
        status, headers, _ = self.req("GET", path)
        self.assertEqual(302, status)
        consent = urlparse(headers["Location"])
        self.assertEqual("/oauth/consent", consent.path)
        request_id = parse_qs(consent.query)["request_id"][0]
        # differing duplicate resource -> OAuth error redirect
        status, headers, _ = self.req(
            "GET", self.authorize_path(client_id) +
            "&resource=https://evil.example/v1/mcp")
        self.assertEqual(302, status)
        self.assertIn("error=invalid_request", headers["Location"])
        # consent page pre-login: no project selection/names, no password
        status, _, data = self.req("GET", headers_path(consent))
        self.assertEqual(200, status)
        self.assertNotIn(b"projectsheets_projects", data)
        self.assertNotIn(b"Alpha", data)
        self.assertNotIn(b'type="password"', data)
        # decide without selection -> 403, still pending
        csrf = self.board.consent_csrf_token(request_id)
        form = {"request_id": request_id, "csrf_token": csrf,
                "approved": "true", "mock": "true",
                "wordpress_user": "markus"}
        status, _, _ = self.req(
            "POST", "/oauth/consent/decide", urlencode(form),
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(403, status)
        # decide with selection -> 302 callback with code+state, no code in body
        form["project_ids"] = str(self.pid)
        status, headers, data = self.req(
            "POST", "/oauth/consent/decide", urlencode(form),
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(302, status)
        cb = urlparse(headers["Location"])
        self.assertEqual("c.example", cb.hostname)
        params = parse_qs(cb.query)
        self.assertEqual(["xyz"], params["state"])
        code = params["code"][0]
        self.assertNotIn(code.encode(), data)
        # token endpoint form-encoded (standard client), PKCE wrong first
        token_form = {"grant_type": "authorization_code", "code": code,
                      "client_id": client_id,
                      "redirect_uri": "https://c.example/cb",
                      "code_verifier": "wrong", "resource": RESOURCE_URL}
        status, _, data = self.req(
            "POST", "/oauth/token", urlencode(token_form),
            {"Content-Type": "application/x-www-form-urlencoded"})
        # Slice 18: OAuth-shaped error, 400 invalid_grant.
        self.assertEqual(400, status)
        self.assertIn(b"invalid_grant", data)
        token_form["code_verifier"] = self.verifier
        status, _, data = self.req(
            "POST", "/oauth/token", urlencode(token_form),
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(200, status)
        token = json.loads(data)["access_token"]
        auth = {"Authorization": "Bearer " + token,
                "Content-Type": "application/json"}
        # MCP without token -> 401 + WWW-Authenticate
        status, headers, _ = self.req(
            "POST", "/v1/mcp",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            {"Content-Type": "application/json"})
        self.assertEqual(401, status)
        self.assertIn("resource_metadata", headers["WWW-Authenticate"])
        # initialize / tools/list / tools/call over HTTP
        for payload, check in (
                ({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18"}},
                 lambda r: r["result"]["serverInfo"]["name"]),
                ({"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                 lambda r: len(r["result"]["tools"]) == 40),
                ({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": "board_whoami", "arguments": {}}},
                 lambda r: r["result"]["structuredContent"]["projects"])):
            status, _, data = self.req("POST", "/v1/mcp",
                                       json.dumps(payload), auth)
            self.assertEqual(200, status)
            self.assertTrue(check(json.loads(data)))
        status, _, data = self.req(
            "POST", "/v1/mcp",
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            auth)
        self.assertEqual(202, status)
        self.assertEqual(b"", data)
        # legacy {tool,arguments} still works, documented
        status, _, data = self.req(
            "POST", "/v1/mcp",
            json.dumps({"tool": "board_whoami", "arguments": {}}), auth)
        self.assertEqual(200, status)
        self.assertIn("result", json.loads(data))
        status, _, _ = self.req("GET", "/v1/mcp", headers=auth)
        self.assertEqual(405, status)

    def test_deny_redirects_access_denied(self):
        client_id = self.register()
        status, headers, _ = self.req("GET", self.authorize_path(client_id))
        request_id = parse_qs(urlparse(headers["Location"]).query)["request_id"][0]
        form = {"request_id": request_id,
                "csrf_token": self.board.consent_csrf_token(request_id),
                "approved": "false", "mock": "true",
                "wordpress_user": "markus"}
        status, headers, _ = self.req(
            "POST", "/oauth/consent/decide", urlencode(form),
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(302, status)
        self.assertIn("error=access_denied", headers["Location"])
        self.assertIn("state=xyz", headers["Location"])

def headers_path(parsed):
    return parsed.path + "?" + parsed.query

if __name__ == "__main__":
    unittest.main()
