# AILinux ProjectSheets — Slice 1 Board-MVP

Proves: project creation with standard sheets, project isolation,
brief/ack onboarding gate, persistent SQLite DB, sheet entries CRUD
(status/priority/gate/evidence, optimistic locking), atomic single
active claim per entry, heartbeat expiry, append-only audit
(DB triggers reject UPDATE/DELETE), secret-like content rejection,
minimal read-only web UI, MCP-style tools over HTTP POST.

Run: `PROJECTSHEETS_DB=board.db python3 app.py` (127.0.0.1:8765,
web UI at `/`, health at `/health`), tools via POST
`{"tool":"board_*","arguments":{...}}` with
`Authorization: Bearer <probe-token>`.
Tools: board_whoami, board_overview, board_project_brief,
board_ack_brief, board_create_entry, board_list_entries,
board_get_entry, board_update_entry, board_add_evidence,
board_set_status, board_claim, board_heartbeat,
board_release_claim, board_audit.
Rules enforced server-side: erledigt requires evidence, gate entries
close only by owner, verworfen requires reason, no delete.
Tests: `cd tests && python3 -m unittest -v` (10 tests).

## OAuth consent boundary (stub, not live)
Production flow per design §14: discovery/401 → DCR → authorize URL
(PKCE, resource https://projectsheets.ailinux.me/v1/mcp) → human logs in
with AILinux account and confirms consent (agent, projects, role, scope)
→ code-to-token exchange → bearer. The LLM never sees a password; one
consent = one revocable agent identity. This probe replaces consent with
an owner-called `grant()` issuing an opaque token.

## Missing for live
Real OAuth (WordPress admin proof), web UI write/login, chat,
negotiation/bids, followups/auto-reprompt, budgets/rate-limits,
GitHub repo, deploy to projectsheets.ailinux.me (own Go).
