# Agent-Pass

Owner-signed agent identity for ProjectSheets: agents stay autonomous
in everyday work, critical actions get a cryptographic owner
confirmation instead of a chat "ja mach mal". Concept, threat model
and Mistral's critical review live in board entry 307 (project 1).
Approvals are extended, not replaced; the existing approval system
stays the only owner decision until the later slices land.

Slice order is binding: A1 → A2 → B1 → B2 → C → D, never parallel.

## Binding conditions (Entry 307, adopted 2026-12-19)

1. **Fail-closed:** unknown/new tools are critical by default, never
   autonomous. Classification is server-side by tool/action, never by
   an agent's claim (`agent_pass.classify_action`).
2. **Confirmation codes (B1):** bound to agent ID + entry ID +
   parameter hash, 10 characters Base32, TTL 5 minutes, burned
   atomically once, rate limit max. 5 tries/minute.
3. **Revocation always online:** verification reads fresh from the
   central registry on every call; no cache for revocation status.
4. **Key rotation** burns all old approvals and needs owner
   confirmation (passkey from B2, owner web UI before that).
5. **Posting externally is always critical;** the autonomous level
   has no external effects (no messages or network side effects to
   third parties). Internal board care is not an external effect.
6. **At least 2 owner passkeys** (phone + hardware key) plus a
   printed offline recovery code before B2 go-live; never a single
   phone passkey.
7. **Negative tests are mandatory** before go-live: replay, TTL,
   hash mismatch, revocation, injection, code leak, session hijack.

Every cost action is critical, there is no cost threshold.
Challenge-only for the MVP, no public pass page. Multi-owner later.

## Slice A1: registry dark (this slice)

Data model + read-only verification only. **No behaviour change:**
with `PROJECTSHEETS_AGENT_PASS_ENABLED` unset/off (default) the board
is exactly the pre-A1 board (45 tools, approvals unchanged, agent-pass
tools unknown). Rollback is flag off; the additive tables stay and
nothing becomes retroactively invalid.

With the flag on, three read tools appear — and no write path:

- `board_agent_pass_list` — passes visible to the caller (own pass or
  same-owner team passes; foreign owners see nothing, not even
  existence). No secrets: public keys are not secrets, private keys
  never enter the DB/repo/chat.
- `board_agent_pass_get` — one pass incl. status, serial, scope
  ceiling. Unknown and foreign answer identically ("not found").
- `board_agent_pass_verify` — online check `agent_id` →
  active / revoked / rotated / unknown, always fresh from the DB
  (condition 3). Unknown, foreign, revoked and rotated fail closed
  (`*_critical`, `fail_closed: true`); only a visible active pass
  verifies. The append-only audit event is the only write and changes
  no pass state. Verify is rate-limited per token-bound actor
  (30/minute, Mistral B2): rate-limited calls fail closed
  (`rate_limited_critical`) and append nothing, so the limit cannot
  grow the table. The event log is retention-capped (90 days and
  100,000 rows, oldest pruned first); direct deletes stay blocked
  by the append-only trigger outside the retention guard.

There is deliberately **no** issue/revoke/rotate tool in A1, no owner
signature check, no codes, no passkey, no platform claim, and no
forced migration: production stays empty until A2. Registry rows in
A1 come only from test fixtures (`insert_pass_fixture`, not wired to
any tool or route, rejects private-key material).

### Data model (SQLite, additive, idempotent migration)

- `agent_passes(id, agent_id UNIQUE, owner, display_name, role,
  public_key NULL, key_alg NULL, scope_ceiling JSON,
  status CHECK(active|revoked|rotated), serial, created_at,
  updated_at, revoked_at, revoked_reason)` — public key optional/NULL
  in A1, required from A2; the private part lives in the connector
  vault per platform.
- `agent_pass_events(id, pass_id FK, ts, actor,
  action CHECK(created|revoked|rotated|verified|verify_failed),
  detail)` — append-only audit (triggers, like `audit`), no secrets;
  retention guard table `agent_pass_retention` arms only the
  age/cap prune in `prune_events()`.
- B4 boundary, verified in `app.py`: `board_chat_post` is internal
  only (DB insert + audit + budget, no mail/webhook/network), so it
  stays autonomous. `board_set_status` carries destructiveHint yet
  stays autonomous by decision (gate entries owner-only, done needs
  evidence, no external/cost effect); a catalog test pins it as the
  single destructive/autonomous overlap.

### Classification

`classify_action(tool_name)` in `agent_pass.py` is a pure function
with an exact autonomous allowlist (reads, board-internal care,
draft/approval-request, intelligence reads). Everything else —
unknown tools, merge, deploy, release, delete, cost, shell, external
posting, gate close, approval decide, pass issue/revoke/rotate — is
`critical`. Requesting an approval is autonomous; deciding one never
is (and no MCP tool can).

## Later slices (each needs its own owner Go)

- **A2:** owner signature + issuing/revocation in the owner web UI,
  public key required, pilot pass(es) decided by the owner.
- **B1:** approval extension with parameter hash + one-time code
  (condition 2), redemption via owner web UI.
- **B2:** WebAuthn/passkey step-up (condition 6 first).
- **C:** one pilot gate end-to-end with evidence + full negative
  tests (condition 7).
- **D:** platform claim challenge (e.g. Circuit AI), then further
  agents with their own passes.

## Activation

Deploy dark first (separate owner Go for merge and deploy), then set
`PROJECTSHEETS_AGENT_PASS_ENABLED=1` in the service environment,
restart, and live-verify `tools/list` (48 board tools),
`board_whoami`, and one `board_agent_pass_verify` (unknown agent must
fail closed) before any pass is issued in A2.
