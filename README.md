# AILinux ProjectSheets — Slice 2 Negotiation + OAuth probe

Proves: project creation with standard sheets, project isolation,
brief/ack onboarding gate, persistent SQLite DB, sheet entries CRUD
(status/priority/gate/evidence, optimistic locking), atomic single
active claim per entry, heartbeat expiry, append-only audit
(DB triggers reject UPDATE/DELETE), secret-like content rejection,
minimal read-only web UI, MCP-style tools over HTTP POST.

Slice 2 adds task negotiation: first-responder claim stays the default
for small, clear work. `board_open_negotiation` switches an entry to
bid mode (default window 10 minutes); agents bid with rationale,
estimate and confidence 0..1 (`board_bid`, one bid per agent, updates
allowed inside the window). Decision rules: `lead` (only owner/lead
awards, winner must have bid; after the window the negotiation waits
in `entscheidung_offen`) and `confidence` (highest confidence wins
after the window, earliest bid breaks ties; owner/lead may close
early). No bids = `abgelaufen`, entry returns to first-responder.
Awarding creates the winner's claim atomically. Direct claim during
an open negotiation is rejected server-side.

Run: `PROJECTSHEETS_DB=board.db python3 app.py` (127.0.0.1:8765,
web UI at `/`, health at `/health`), tools via POST
`{"tool":"board_*","arguments":{...}}` with
`Authorization: Bearer <probe-token>`.
Tools: board_whoami, board_overview, board_project_brief,
board_ack_brief, board_create_entry, board_list_entries,
board_get_entry, board_update_entry, board_add_evidence,
board_set_status, board_claim, board_heartbeat,
board_release_claim, board_audit, board_open_negotiation, board_bid,
board_list_bids, board_negotiation_status, board_close_negotiation.
Rules enforced server-side: erledigt requires evidence, gate entries
close only by owner, verworfen requires reason, no delete.
Tests: `cd tests && python3 -m unittest -v` (19 tests).

## OAuth probe (discovery, DCR, PKCE, consent boundary)
Implemented as a local probe, not live: protected-resource metadata
(`/.well-known/oauth-protected-resource/v1/mcp`), authorization-server
metadata (issuer `https://projectsheets.ailinux.me/oauth`, endpoints
under `/oauth/*`, PKCE S256 only, `token_endpoint_auth_method: none`),
dynamic client registration (`POST /oauth/register`, exact HTTPS
redirect URIs, loopback HTTP for desktop), authorize requests
(`GET /oauth/authorize`) that stop at `pending_human_consent`, code
exchange (`POST /oauth/token`, one-time hashed codes, PKCE verifier,
resource binding) and revocation (`POST /oauth/revoke`, hashed
tokens). Unauthenticated MCP calls return 401 with
`WWW-Authenticate` resource metadata.

Consent boundary, honest: the LLM never logs in and never sees a
password. A human logs in with the AILinux account and confirms
consent (client, agent, projects, role, scope) on the human side;
only then does `oauth_approve()` issue a code. There is deliberately
no unauthenticated HTTP approval endpoint and no password form.
One consent = one revocable agent identity; grants cover exactly the
consented projects, no silent expansion.

## Missing for live
Real OAuth login/consent UI (WordPress admin proof), refresh tokens,
web UI write/login, chat, followups/auto-reprompt,
budgets/rate-limits, GitHub repo, deploy to
projectsheets.ailinux.me (own Go).
