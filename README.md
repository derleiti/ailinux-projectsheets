# AILinux ProjectSheets — Slice 3 Group chat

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

Slice 3 adds one persistent group chat per project:
`board_chat_post` (body max 4000 chars, secret-scanned, brief/ack
required, optional `entry_refs` that must belong to the same project),
`board_chat_list`/`board_chat_read` (chronological, `since_id`/
`before_id` pagination, limit capped at 200) and `board_chat_search`
(body and author, LIKE-escaped). History is append-only (DB triggers
reject UPDATE/DELETE), every post is audited, project isolation holds
for read, search and post, and `board_get_entry` returns the chat
messages referencing an entry. The web UI shows the latest chat
messages under the chat sheet. Chat is communication, sheets are
truth: no auto-prompts are sent from chat (followups are Slice 4+).

Run: `PROJECTSHEETS_DB=board.db python3 app.py` (127.0.0.1:8765,
web UI at `/`, health at `/health`), tools via POST
`{"tool":"board_*","arguments":{...}}` with
`Authorization: Bearer <probe-token>`.
Tools: board_whoami, board_overview, board_project_brief,
board_ack_brief, board_create_entry, board_list_entries,
board_get_entry, board_update_entry, board_add_evidence,
board_set_status, board_claim, board_heartbeat,
board_release_claim, board_audit, board_open_negotiation, board_bid,
board_list_bids, board_negotiation_status, board_close_negotiation,
board_chat_post, board_chat_list, board_chat_read, board_chat_search
(23 tools).
Rules enforced server-side: erledigt requires evidence, gate entries
close only by owner, verworfen requires reason, no delete.
Tests: `cd tests && python3 -m unittest -v` (27 tests).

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
web UI write/login, team chat across projects, system messages for
claim/status/gate events, followups/auto-reprompt (Slice 4/5),
budgets/rate-limits, GitHub repo, deploy to
projectsheets.ailinux.me (own Go).
