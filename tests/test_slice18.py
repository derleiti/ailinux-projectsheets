"""Slice 18: multi-LLM onboarding (ChatGPT, Grok, Muse, Mistral).

Markus 2026-12-18 12:37 CET: login combined with Grok, ChatGPT,
Muse, Mistral and other LLMs must work correctly first, including
account assignment of the data, before the deeper GitHub import.

Measured gaps before this slice (live 12:39 CET + code):
- OPTIONS on /v1/mcp answered 501, no CORS headers anywhere, so a
  browser client (Mistral web) fails preflight.
- /.well-known/openid-configuration 404 (some clients probe it).
- DCR rejected confidential clients (client_secret_post/basic),
  which Mistral/Grok style registration may request.
- Authorize/token rejected a missing resource or scope and unknown
  scopes, which hosted clients send (Grok manual form, mcp:tools).
- Loopback redirect URIs had to match the port exactly, breaking
  native clients that listen on a random port (RFC 8252).
- GET /v1/mcp answered 405 without the OAuth challenge.
- Token errors were 403 {"error": "<message>"}, not OAuth-shaped.
- No iss parameter on authorization responses (RFC 9207).
- Consent/web UI did not name the account assignment or which AI
  client stands behind a grant; no onboarding help with the exact
  MCP URL (Markus entered the URL without /v1/mcp in Grok).

Each hosted client is simulated as an HTTP chain with its typical
DCR fields, redirect URI, origin and parameters, through consent
(login first, no project names), approval of the owner's own
project, token exchange, initialize and tools/list (36 tools).
Real connects with Markus's accounts remain the live proof.
"""
import base64, hashlib, http.client, json, sys, threading, time
import unittest
from http.server import HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, "..")
import app
from app import (Board, BASE_URL, ISSUER_URL, RESOURCE_URL, OAUTH_SCOPE,
                 sign_wordpress_assertion, web_ui)

SECRET = "slice18-test-secret"

CLIENTS = [
    # name, redirect_uri, origin, dcr extra, authorize extra, token auth
    ("ChatGPT", "https://chatgpt.com/connector/oauth/callback",
     "https://chatgpt.com", {}, {"scope": OAUTH_SCOPE,
     "resource": RESOURCE_URL}, "none"),
    ("Grok", "https://grok.com/connectors-oauth-exchange-code/",
     "https://grok.com",
     {"token_endpoint_auth_method": "client_secret_post"},
     {}, "post"),  # manual form: no scope, no resource
    ("Muse", "https://claude.ai/api/mcp/auth_callback",
     "https://claude.ai",
     {"grant_types": ["authorization_code", "refresh_token"],
      "response_types": ["code"], "scope": OAUTH_SCOPE},
     {"scope": OAUTH_SCOPE, "resource": RESOURCE_URL}, "none"),
    ("Mistral", "https://callback.mistral.ai/v1/integrations_auth/oauth2_callback",
     "https://chat.mistral.ai",
     {"token_endpoint_auth_method": "client_secret_basic",
      "scope": "mcp:tools"},
     {"scope": "mcp", "resource": BASE_URL}, "basic"),
]


def pkce(v):
    return base64.urlsafe_b64encode(
        hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def assertion(request_id, sub="alice", sub_id=7):
    now = int(time.time())
    payload = {"iss": "https://ailinux.me", "site": "https://ailinux.me",
               "aud": BASE_URL, "purpose": "projectsheets_consent",
               "request_id": request_id, "decision": "login",
               "sub": sub, "sub_id": sub_id, "is_admin": False,
               "roles": ["subscriber"], "iat": now, "exp": now + 300,
               "nonce": "nonce-" + str(time.time_ns())}
    return sign_wordpress_assertion(payload, SECRET)


class Slice18Http(unittest.TestCase):
    def setUp(self):
        self.board = Board(wordpress_proof_secret=SECRET)
        self.mine = self.board.create_project(
            "alpha", "Alpha", "g", "alice", owner_wp_id=7)
        self.foreign = self.board.create_project(
            "beta", "BetaSecret", "g", "markus", owner_wp_id=1)
        self.old = app.BOARD
        app.BOARD = self.board
        self.server = HTTPServer(("127.0.0.1", 0), app.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.form = {"Content-Type": "application/x-www-form-urlencoded"}
        self.cookie = ""

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        app.BOARD = self.old

    def req(self, method, path, body=None, headers=None):
        hdrs = dict(headers or {})
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request(method, path, body=body, headers=hdrs)
        r = conn.getresponse(); data = r.read(); conn.close()
        out = dict(r.getheaders())
        raw = out.get("Set-Cookie", "")
        if raw.startswith("ps_consent=") and "Max-Age=0" not in raw:
            self.cookie = raw.split(";")[0]
        return r.status, out, data

    def jreq(self, method, path, obj=None, headers=None):
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        status, out, data = self.req(
            method, path,
            json.dumps(obj) if obj is not None else None, hdrs)
        return status, out, json.loads(data or b"{}")

    def run_client(self, name, redirect, origin, dcr_extra,
                   auth_extra, token_auth):
        verifier = "v" * 50 + name
        # Discovery as the client would read it.
        status, _, prm = self.jreq(
            "GET", "/.well-known/oauth-protected-resource/v1/mcp",
            headers={"Origin": origin})
        self.assertEqual(200, status)
        self.assertEqual(RESOURCE_URL, prm["resource"])
        # DCR with the client's typical fields.
        dcr = {"client_name": name, "redirect_uris": [redirect]}
        dcr.update(dcr_extra)
        status, headers, client = self.jreq(
            "POST", "/oauth/register", dcr, {"Origin": origin})
        self.assertEqual(201, status, client)
        self.assertEqual(origin,
                         headers.get("Access-Control-Allow-Origin"))
        client_id = client["client_id"]
        client_secret = client.get("client_secret", "")
        if token_auth != "none":
            self.assertTrue(client_secret)
            stored = self.board.db.execute(
                "SELECT client_secret_hash FROM oauth_clients "
                "WHERE client_id=?", (client_id,)).fetchone()[0]
            self.assertNotEqual(client_secret, stored)  # hash only
        # Authorize -> consent page, login first, no project names.
        params = {"response_type": "code", "client_id": client_id,
                  "redirect_uri": redirect, "state": "st-" + name,
                  "code_challenge": pkce(verifier),
                  "code_challenge_method": "S256"}
        params.update(auth_extra)
        status, headers, _ = self.req(
            "GET", "/oauth/authorize?" + urlencode(params))
        self.assertEqual(302, status)
        consent_path = urlparse(headers["Location"]).path + "?" + \
            urlparse(headers["Location"]).query
        rid = parse_qs(urlparse(headers["Location"]).query)[
            "request_id"][0]
        status, headers, data = self.req("GET", consent_path)
        self.assertEqual(200, status)
        page = data.decode()
        self.assertNotIn("Alpha", page)
        self.assertNotIn("BetaSecret", page)
        self.assertIn(name, page)
        self.assertIn(urlparse(redirect).hostname, page)
        self.assertIn("belong to the AILinux account", page)
        # CSP form-action carries exactly this callback origin.
        self.assertIn(f"{urlparse(redirect).scheme}://"
                      f"{urlparse(redirect).netloc}",
                      headers.get("Content-Security-Policy", ""))
        # AILinux login (signed assertion fixture), then approve own.
        csrf = self.board.consent_csrf_token(rid)
        status, _, _ = self.req(
            "POST", "/oauth/consent/login-callback", urlencode(
                {"request_id": rid, "csrf_token": csrf,
                 "assertion": assertion(rid)}), self.form)
        self.assertEqual(303, status)
        status, _, data = self.req("GET", consent_path)
        page = data.decode()
        self.assertIn("Alpha", page)          # own project visible
        self.assertNotIn("BetaSecret", page)  # foreign stays hidden
        self.assertIn("alice", page)          # account assignment
        scsrf = self.board.consent_session_csrf(
            self.cookie.split("=", 1)[1])
        sproof = self.board.consent_repeat_proof(
            rid, self.cookie.split("=", 1)[1])
        status, headers, _ = self.req(
            "POST", "/oauth/consent/decide-session", urlencode(
                {"request_id": rid, "csrf_token": scsrf,
                 "consent_proof": sproof, "approved": "true",
                 "projectsheets_projects": str(self.mine)}), self.form)
        self.assertEqual(302, status)
        loc = urlparse(headers["Location"])
        self.assertEqual(urlparse(redirect).hostname, loc.hostname)
        q = parse_qs(loc.query)
        self.assertEqual("st-" + name, q["state"][0])
        self.assertEqual(ISSUER_URL, q["iss"][0])
        code = q["code"][0]
        # Token exchange in the client's typical shape.
        form = {"grant_type": "authorization_code", "code": code,
                "client_id": client_id, "redirect_uri": redirect,
                "code_verifier": verifier}
        hdrs = dict(self.form); hdrs["Origin"] = origin
        if token_auth == "post":
            form["client_secret"] = client_secret
        elif token_auth == "basic":
            hdrs["Authorization"] = "Basic " + base64.b64encode(
                f"{client_id}:{client_secret}".encode()).decode()
            del form["client_id"]
        status, headers, data = self.req(
            "POST", "/oauth/token", urlencode(form), hdrs)
        self.assertEqual(200, status, data)
        tokens = json.loads(data)
        self.assertEqual(OAUTH_SCOPE, tokens["scope"])
        self.assertIn("alice::", tokens["agent"])
        # Initialize + tools/list + whoami with the issued token.
        auth = {"Authorization": "Bearer " + tokens["access_token"],
                "Origin": origin}
        status, headers, init = self.jreq("POST", "/v1/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"}}, auth)
        self.assertEqual(200, status)
        self.assertEqual("2025-06-18",
                         init["result"]["protocolVersion"])
        status, _, listed = self.jreq("POST", "/v1/mcp", {
            "jsonrpc": "2.0", "id": 2, "method": "tools/list",
            "params": {}}, auth)
        self.assertEqual(44, len(listed["result"]["tools"]))
        status, _, who = self.jreq("POST", "/v1/mcp", {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "board_whoami", "arguments": {}}}, auth)
        projects = who["result"]["structuredContent"]["projects"]
        self.assertEqual([self.mine], [p["id"] for p in projects])
        self.cookie = ""
        return tokens

    def test_each_hosted_client_onboards(self):
        for client in CLIENTS:
            with self.subTest(client=client[0]):
                self.run_client(*client)

    def test_cors_preflight_and_foreign_origin(self):
        for origin in ("https://chat.mistral.ai", "https://chatgpt.com",
                       "https://claude.ai", "https://grok.com"):
            status, headers, _ = self.req("OPTIONS", "/v1/mcp", headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers":
                    "authorization,content-type"})
            self.assertEqual(204, status, origin)
            self.assertEqual(origin,
                             headers.get("Access-Control-Allow-Origin"))
            self.assertIn("Authorization",
                          headers.get("Access-Control-Allow-Headers", ""))
        status, headers, _ = self.req("OPTIONS", "/v1/mcp", headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST"})
        self.assertEqual(403, status)
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        # 401 challenge is readable cross-origin for known clients.
        status, headers, _ = self.jreq("POST", "/v1/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {}}, {"Origin": "https://chat.mistral.ai"})
        self.assertEqual(401, status)
        self.assertIn("resource_metadata",
                      headers.get("WWW-Authenticate", ""))
        self.assertEqual("https://chat.mistral.ai",
                         headers.get("Access-Control-Allow-Origin"))

    def test_discovery_variants(self):
        for path in ("/.well-known/oauth-authorization-server",
                     "/.well-known/oauth-authorization-server/oauth",
                     "/oauth/.well-known/oauth-authorization-server",
                     "/.well-known/openid-configuration"):
            status, _, meta = self.jreq("GET", path)
            self.assertEqual(200, status, path)
            self.assertEqual(ISSUER_URL, meta["issuer"])
            self.assertTrue(meta["registration_endpoint"].endswith(
                "/oauth/register"))
            self.assertFalse(
                meta["client_id_metadata_document_supported"])
            self.assertTrue(
                meta["authorization_response_iss_parameter_supported"])
        # GET probe without token gets the OAuth challenge, not 405.
        status, headers, _ = self.req("GET", "/v1/mcp")
        self.assertEqual(401, status)
        self.assertIn("WWW-Authenticate", headers)

    def test_open_redirect_and_foreign_resource_rejected(self):
        status, _, client = self.jreq("POST", "/oauth/register", {
            "client_name": "X",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]})
        self.assertEqual(201, status)
        params = {"response_type": "code",
                  "client_id": client["client_id"],
                  "redirect_uri": "https://evil.example/cb",
                  "code_challenge": pkce("v" * 50),
                  "code_challenge_method": "S256", "state": "s"}
        status, headers, _ = self.req(
            "GET", "/oauth/authorize?" + urlencode(params))
        self.assertEqual(403, status)
        self.assertNotIn("evil.example", headers.get("Location", ""))
        params["redirect_uri"] = "https://claude.ai/api/mcp/auth_callback"
        params["resource"] = "https://other.example/mcp"
        status, headers, _ = self.req(
            "GET", "/oauth/authorize?" + urlencode(params))
        self.assertEqual(302, status)  # error redirect to registered cb
        q = parse_qs(urlparse(headers["Location"]).query)
        self.assertEqual("invalid_request", q["error"][0])
        self.assertEqual(ISSUER_URL, q["iss"][0])
        # Plain PKCE stays rejected.
        params.pop("resource")
        params["code_challenge_method"] = "plain"
        status, headers, _ = self.req(
            "GET", "/oauth/authorize?" + urlencode(params))
        q = parse_qs(urlparse(headers["Location"]).query)
        self.assertEqual("invalid_request", q["error"][0])

    def test_wrong_client_secret_is_invalid_client(self):
        status, _, client = self.jreq("POST", "/oauth/register", {
            "client_name": "Mistral",
            "redirect_uris": [CLIENTS[3][1]],
            "token_endpoint_auth_method": "client_secret_basic"})
        self.assertEqual(201, status)
        form = {"grant_type": "authorization_code", "code": "nope",
                "redirect_uri": CLIENTS[3][1], "code_verifier": "v" * 50}
        hdrs = dict(self.form)
        hdrs["Authorization"] = "Basic " + base64.b64encode(
            f"{client['client_id']}:wrong".encode()).decode()
        status, headers, data = self.req(
            "POST", "/oauth/token", urlencode(form), hdrs)
        self.assertEqual(401, status)
        self.assertEqual("invalid_client", json.loads(data)["error"])
        self.assertIn("Basic", headers.get("WWW-Authenticate", ""))

    def test_loopback_random_port_native_client(self):
        status, _, client = self.jreq("POST", "/oauth/register", {
            "client_name": "Claude Code",
            "redirect_uris": ["http://127.0.0.1:33418/callback"]})
        self.assertEqual(201, status)
        params = {"response_type": "code",
                  "client_id": client["client_id"],
                  "redirect_uri": "http://127.0.0.1:51234/callback",
                  "code_challenge": pkce("v" * 50),
                  "code_challenge_method": "S256", "state": "s"}
        status, headers, _ = self.req(
            "GET", "/oauth/authorize?" + urlencode(params))
        self.assertEqual(302, status)
        self.assertIn("/oauth/consent", headers["Location"])

    def test_foreign_wp_user_cannot_approve_others_project(self):
        client = self.board.oauth_register_client(
            "ChatGPT", [CLIENTS[0][1]])
        req = self.board.oauth_create_request(
            client["client_id"], CLIENTS[0][1], OAUTH_SCOPE,
            RESOURCE_URL, pkce("v" * 50), "S256", "s")
        with self.assertRaises(PermissionError):
            self.board.oauth_approve(
                req["request_id"], "alice", True,
                project_ids=[self.foreign], human_wp_id=7)

    def test_onboarding_ui_and_grant_client_name(self):
        self.run_client(*CLIENTS[0])
        page = web_ui(self.board).decode()
        self.assertIn("Connect your AI", page)
        self.assertIn(RESOURCE_URL, page)
        for name in ("ChatGPT", "Grok", "Muse", "Mistral"):
            self.assertIn(name, page)
        self.assertIn("untested", page)
        owner_page = web_ui(self.board, user="alice", csrf="x",
                            wp_id=7).decode()
        self.assertIn("via ChatGPT", owner_page)  # grant assignment
        self.assertIn("Revoke grant", owner_page)
        self.assertNotIn("BetaSecret", owner_page)

    def test_protocol_versions_and_discover(self):
        tokens = self.run_client(*CLIENTS[2])
        auth = {"Authorization": "Bearer " + tokens["access_token"]}
        for version in ("2026-07-28", "2025-11-25", "2024-11-05"):
            status, _, init = self.jreq("POST", "/v1/mcp", {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": version}}, auth)
            self.assertEqual(version, init["result"]["protocolVersion"])
        status, _, disc = self.jreq("POST", "/v1/mcp", {
            "jsonrpc": "2.0", "id": 2, "method": "server/discover",
            "params": {}}, auth)
        self.assertIn("2026-07-28",
                      disc["result"]["supportedVersions"])


if __name__ == "__main__":
    unittest.main()
