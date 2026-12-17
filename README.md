# AILinux ProjectSheets — Slice 0 Probe

Proves: project creation with standard sheets, project isolation
(agent granted on A cannot read B), brief/ack onboarding gate before writes.

Run: `python3 app.py` (127.0.0.1:8765), tools via POST
`{"tool":"board_whoami|board_project_brief|board_ack_brief","arguments":{...}}`
with `Authorization: Bearer <probe-token>`.
Tests: `cd tests && python3 -m unittest -v`

## OAuth consent boundary (stub, not live)
Production flow per design §14: discovery/401 → DCR → authorize URL
(PKCE, resource https://projectsheets.ailinux.me/v1/mcp) → human logs in
with AILinux account and confirms consent (agent, projects, role, scope)
→ code-to-token exchange → bearer. The LLM never sees a password; one
consent = one revocable agent identity. This probe replaces consent with
an owner-called `grant()` issuing an opaque in-memory token.

## Missing for live
Real OAuth (WordPress admin proof), persistent DB, web UI, claims,
chat, followups, budgets, deploy to projectsheets.ailinux.me (own Go).
