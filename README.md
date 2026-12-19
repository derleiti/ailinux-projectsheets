# AILinux ProjectSheets — Slice 13 edit/delete + multi-user onboarding

Proves: project creation with standard sheets, project isolation,
brief/ack onboarding gate, persistent SQLite DB, sheet entries CRUD
(status/priority/gate/evidence, optimistic locking), atomic single
active claim per entry, heartbeat expiry, append-only audit
(DB triggers reject UPDATE/DELETE), secret-like content rejection,
web UI with WordPress-proof owner login + owner-only writes
(project/entry/chat, session + CSRF), real MCP (JSON-RPC) over HTTP POST.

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
truth: no auto-prompts are sent from chat.

Slice 4 adds the manual followup-prompt store in the `folgeprompts`
sheet: `board_followup_store` (target agent or `team`, prompt max 4000
chars, reason required, secret-scanned, brief/ack required, optional
`parent_id`/`entry_ref`/`expires_at`) creates status `entwurf`.
Only owner/lead approve (`board_followup_approve`, author cannot
self-approve unless owner) to `freigegeben`; the target (or owner/lead,
or anyone for `team`) completes with evidence (`board_followup_complete`)
to `erledigt`; author or owner/lead discards with reason
(`board_followup_discard`) to `verworfen`. Dedup: same target + normalized
prompt hash is rejected while active and within a 60-minute window
(discarded frees it). Chain depth derives from `parent_id`, max 3,
deeper is rejected server-side. The target picks approved followups up
via `board_followup_list` or the brief (`followups_for_me`). A followup
can never approve a gate, merge, release or deploy.

Slice 4 also adds the budget/rate-limit skeleton: per agent and class
(`write` 500/day 60/min, `chat` 200/30, `followup` 50/10,
`auto_reprompt` 30/5), counted in
an append-only ledger, enforced on entry create/update/evidence/status/
claim, chat post and followup store. The human owner is exempt.
`board_budget_status` shows own usage (owner/lead may view others),
`board_budget_set` is owner-only, limit 0 blocks a class entirely.
Overruns raise BudgetExceeded, HTTP 429 with `Retry-After`; failed
operations do not consume budget.

Slice 5 adds rule-based auto-reprompt delivery of APPROVED followups
only. It is off by default per project; only the owner enables it
(`board_auto_reprompt_set`, optional `cooldown_seconds`, default 300)
or hits the kill-switch (same tool, `enabled:false`, immediate, pending
followups stay readable). Enabling delivers the approved backlog;
approval while enabled attempts delivery at once; owner/lead can run
pending deliveries (`board_auto_reprompt_run`). Delivery creates a
board entry in the todo sheet (no gate, author `system`, prompt + reason
+ rules) plus a chat system message (`kind=auto_reprompt`) referencing
the entry, and charges the `auto_reprompt` budget to both author and
target (once if identical; `team` charges the author). Hard loop
protection, server-side: one delivery per followup (unique), dedup hash
window, per-target cooldown, chain depth max 3, expiry, target grant
required, per-agent pause (`board_auto_reprompt_pause_agent`, owner
only). Skipped deliveries (disabled, cooldown, budget, paused, expired,
duplicate) stay `freigegeben` and pending with a reason and
`retry_after` where applicable; approval never fails because delivery
was skipped. Every setting change and delivery is audit-logged. A
delivery never approves a gate, merge, release, deploy, deletion or
cost, and the delivered entry says so. `board_auto_reprompt_status`
and the brief show enabled/cooldown/paused/pending/delivered.

Slice 7 adds the real WordPress-admin-proof path: the mu-plugin in
`wordpress/projectsheets-owner.php` (install mode 644) issues a
short-lived HMAC-signed assertion after WordPress admin login and
explicit decision, bound to request, decision, site, audience and a
one-time nonce; ProjectSheets verifies signature, expiry, nonce
replay, admin role and request binding server-side, consent POSTs
require a CSRF token, OAuth paths send CSP `form-action 'self' https:`
plus COOP allow-popups, and mock proof mode refuses to start on a
public base URL. Shared secret via `PROJECTSHEETS_WP_PROOF_SECRET`
(service env) and `PROJECTSHEETS_WP_PROOF_SECRET` constant in
wp-config.php, never committed. Slice 6 added OAuth live preparation
plus scheduler and system messages. Refresh tokens are hashed, rotating (30 days, access token
1 h), bound to client/resource/project grants; reuse of a rotated
refresh token revokes the whole token family and is audit-logged.
Revoking a refresh token revokes its family, revoking an access token
only itself. The human consent page stub (`GET /oauth/consent`) shows
client/agent/projects/role/scope, has no password form, and stays
disabled until a WordPress-admin-proof verifier is injected
server-side (`Board(..., wordpress_proof_verifier=...)`, contract in
OAUTH_LIVE.md; mock verifier is test/local-dev only, default is deny).
The scheduler (`Board.scheduler_tick`, thread on server start,
`PROJECTSHEETS_SCHEDULER_INTERVAL` seconds, default 60, 0 = off)
delivers pending approved auto-reprompts after cooldown/budget
windows and expires claims/negotiations under all Slice 5 rules;
status via `board_scheduler_status` (36 tools) and the brief. Claim,
status and gate events appear as chat system messages
(`kind=claim|status|gate`, author `system`, entry references, no chat
budget, they prompt nobody).

Queue status: an entry assigned to an agent but not started yet is
`in_queue` with `assigned_agent`/`assigned_at`/`assigned_source`
visible in `board_list_entries`/`board_get_entry` and as an
"In queue · <agent>" badge in the web UI (overview counts in-queue
and in-work). Owner/lead assign via `board_assign_entry` (empty
target withdraws); approving a follow-up queues its referenced
non-gate entry for the target, and auto-reprompt deliveries are
created already queued. Only the assigned agent can claim a queued
entry (owner/lead override); claim sets `in_arbeit`, release/expiry
of an assigned entry returns it to `in_queue`, and the scheduler
returns entries queued longer than 24h (`QUEUE_TTL`) to `offen`.
Draft follow-ups do not queue anything; only approved ones do.

Approvals: an agent requests a binding, expiring (default 48h, max
7 days) owner decision on one exact action (`merge`, `deploy`,
`release`, `delete`, `cost`, `external_message`, `shell`, `other`, `gate_close`)
via `board_request_approval` with summary, why, consequence of "no",
exact scope (head SHA required for merge/deploy/release) and
evidence links. The Approvals tab (counter badge) and the Overview
"Needs your decision" section list pending approvals first; only the
human owner decides there (Approve / Reject / Request changes,
optional comment, CSRF-protected). There is deliberately no MCP
decide tool and the requesting agent can never decide its own
request. Approved is not done: the requesting agent reports
`completed`/`failed` with evidence via
`board_report_approval_result`; a head-SHA mismatch is rejected and
flagged, never silently completed. Expired approvals can neither be
decided nor reported completed. Request, decision and result are
audit-logged; no automatic execution. One bound exception: a
`gate_close` approval names the exact open gate entry IDs in
`gate_entry_ids` (shown on the approval card); after owner
approval only the requesting agent may execute it once via
`board_close_gate_entries` with evidence, closing exactly those
gates all-or-nothing and completing the approval. Generic
`board_set_status` on gates stays owner-only, no other approval
type closes gates, and a plain result report cannot complete a
`gate_close` approval.

Linked provenance: MCP instructions require every order/decision/result
to hang off one todo/status entry anchor. Follow-up prompts and
approvals carry `entry_ref`, chat/status updates carry `entry_refs`;
`board_get_entry` returns `linked_approvals`, `linked_followups`,
`chat_refs`, `audit`, `approval_required` and a `provenance` summary,
and entry lists/briefs expose the same links, so any agent can trace
order -> decision -> execution -> evidence and see whether owner
approval is required before acting. A draft follow-up or chat message
alone is not an order.

Slice 8 makes it connectable by a standard MCP client: streamable-HTTP
MCP on `POST /v1/mcp` (JSON-RPC 2.0 `initialize` with protocolVersion
negotiation, `notifications/initialized` -> 202, `ping`, `tools/list`
with honest inputSchemas for all 36 tools, `tools/call` mapping onto
the same dispatch/grants/budgets/gate rules; unknown method -32601,
tool errors as `isError` content, no stacktraces/secrets). The legacy
`{"tool":"board_*","arguments":{...}}` POST stays documented and
tested on the same endpoint. OAuth authorize now takes only standard
parameters (`agent` defaults to a normalized client-bound identity,
project selection happens in consent by the human: checkboxes of
existing projects plus "create new project", no selection = no
approval, grants only at the consent decision, signed selection in
the WordPress assertion, never widening a pre-bound request).
`GET /oauth/authorize` 302-redirects to consent (OAuth error redirect
only to registered redirect_uris; identical duplicate
`resource`/`scope` tolerated, differing duplicates rejected);
consent decide 302-redirects to the client callback with
`code`+`state` (deny: `error=access_denied`), code never in a body.
Scope decision: canonical `projectsheets`, alias `mcp` accepted and
normalized, discovery advertises both, unknown scopes rejected.
Token endpoint accepts form-encoded and JSON. Role from authorize is
always `agent`. Unknown-client fix (2026-12-17, observed live: the
Muse connect card skipped DCR and sent its issuer domain as
`client_id`, authorize died with `unknown client_id`): a well-formed
unknown `client_id` with a validated redirect_uri (HTTPS, no
fragment/credentials, never an own host) is auto-provisioned at
authorize time and audited; public clients have no secret, PKCE plus
the human consent gate (WordPress admin proof + signed project
selection, consent page shows client and redirect_uri) protect the
flow, and open DCR already allowed registering the same redirect.
DCR `client_name` is optional (RFC 7591), metadata is validated and
echoed with `scope` and `client_id_issued_at`.

Run: `PROJECTSHEETS_DB=board.db python3 app.py` (127.0.0.1:8765,
web UI at `/`, health at `/health`), MCP via POST `/v1/mcp` with
`Authorization: Bearer <token>`.
Tools: board_whoami, board_overview, board_project_brief,
board_ack_brief, board_create_entry, board_list_entries,
board_get_entry, board_update_entry, board_add_evidence,
board_set_status, board_claim, board_heartbeat,
board_release_claim, board_audit, board_open_negotiation, board_bid,
board_list_bids, board_negotiation_status, board_close_negotiation,
board_chat_post, board_chat_list, board_chat_read, board_chat_search,
board_followup_store, board_followup_list, board_followup_get,
board_followup_approve, board_followup_complete, board_followup_discard,
board_budget_status, board_budget_set,
board_auto_reprompt_status, board_auto_reprompt_set,
board_auto_reprompt_pause_agent, board_auto_reprompt_run,
board_scheduler_status (36 tools).
Rules enforced server-side: erledigt requires evidence, gate entries
close only by owner, verworfen requires reason; agents have no
delete tool, the human owner edits/deletes everything in the web UI
(own projects only, audit-logged).
Tests: `cd tests && python3 -m unittest discover -v` (123 tests).

Slice 15 (consent resubmit cookieless): the decide-session success
response clears the consent cookie, so a resubmit arriving after it
(double tap, back-navigation, custom-tab restore) is cookieless. The
selection form therefore carries a signed, request-bound repeat proof
(HMAC over request_id + session hash, never the raw session token);
with the session CSRF it re-issues a fresh code for the same approved
request inside the session window. No proof / wrong proof / expired
session stays 401 (HTML for browsers).

Slice 16 (consent form-action + English UI): CSP form-action governs
the redirect chain after a form submission, so the consent page
policy must allow the client's validated callback origin or the
browser silently blocks the approve/deny redirect (live bug
2026-12-18 12:15 CET: approve POSTs arrived and were approved, no
code was ever exchanged). The consent page therefore sends
form-action 'self' + ailinux.me + login.ailinux.me + exactly that
request's redirect_uri origin (no blanket https:); the Apache vhost
must not intersect it with the global snippet CSP on /oauth/consent
(separate TriForce PR). All user-visible login/consent/web-UI and
browser error texts are English (Approve/Deny); sheet/priority/
status values stay unchanged, only their display labels are English.

Slice 17 (GitHub import, stacked on Slice 16): the owner web UI has
"Import from GitHub" (username field, default derleiti, owner session
+ CSRF + audit). Public repos are fetched token-free from
api.github.com with pagination (fixed host, validated username,
same-host redirects only, 10s timeout, honest rate-limit errors,
nothing written on fetch failure). One project per repo (name =
repo name, goal = description + URL) with a recognizable GitHub
status entry (URL, description, language, default branch,
visibility, open issues incl. PRs, stars/forks, last push,
archived/fork, import time). Re-import matches by stored GitHub
repo id/URL and updates the entry instead of duplicating; manually
created projects are adopted without overwriting name/goal. The
import creates no AI grants.

Slice 18 (multi-LLM onboarding): ChatGPT, Grok, Muse, Mistral and
generic MCP clients onboard through the same consent. Measured gaps
closed: CORS preflight for the known LLM browser origins (exact
allowlist, foreign origins get no grant; OPTIONS answered 501
before), `/.well-known/openid-configuration` alias, DCR for
confidential clients (`client_secret_post`/`client_secret_basic`,
secret returned once, only its hash stored, verified at token and
revocation endpoints), missing/foreign scope and resource handling
(missing or bare-origin resource and unknown scopes normalize to
the one issued scope/resource; a foreign resource is rejected),
loopback redirect URIs match port-agnostically (RFC 8252), GET
/v1/mcp without a token returns the OAuth challenge instead of a
bare 405, OAuth-shaped token errors (`invalid_grant` /
`invalid_client`), `iss` on authorization responses, explicit
`client_id_metadata_document_supported: false` so Claude falls
back to DCR, protocol versions 2026-07-28/2025-11-25 plus
`server/discover`. Consent and web UI name the account assignment
(grant belongs to the signed-in AILinux account and the named AI
client, callback host shown for checking); the grant list shows
which client stands behind each agent identity, revocable per
grant. The web UI has a "Connect your AI" section with the exact
MCP URL `https://projectsheets.ailinux.me/v1/mcp` and per-client
steps. Honest status: the Muse connection is verified live,
ChatGPT consent is proven with the full connect pending, Grok /
Muse / Mistral are simulated in tests and marked untested until a
real connect with Markus's account proves them.

## OAuth (discovery, DCR, PKCE, consent boundary)
Live since 2026-12-17 at https://projectsheets.ailinux.me (health and
web UI 200, MCP without token 401); Slice 7 was merged (PR #1) and
deployed 2026-12-17 evening, Slice 8 is branch/PR until Markus
approves merge and deploy: protected-resource metadata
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

## Missing for live connect
Merge + deploy of Slice 8 (mu-plugin update mode 644, service restart
with backup), each with Markus' own Go, then live verification: real
connect via the card with Markus' consent (project selection in
consent), then `tools/list` and a real `tools/call` through the
connected client. Health 200 alone is not proof. Web UI write/login
and team chat across projects remain open. See OAUTH_LIVE.md.

## Source code (Slice 20, read-only mirror)

Git stays the truth for code; the board DB never stores file
contents. For projects imported from GitHub, the owner can sync a
bare mirror per project from the project page ("Sync source
mirror"). Mirrors live under the data directory (`mirrors/<id>.git`
next to the DB, override with `PROJECTSHEETS_MIRROR_DIR`), are
cloned/fetched token-free from the fixed
`https://github.com/<owner>/<repo>.git` URL built from validated
import metadata (no free-form URL, no token field, https-only
protocol allowlist, hooks/submodules/LFS off, timeouts and a size
cap), and a failed sync keeps the previous mirror readable. The DB
stores only sync status: branch, commit, times, README path.

The project page shows mirror status and README; "Browse source
code" opens a read-only tree/file browser (line numbers, binary and
oversized files reported honestly, symlinks shown, never followed).
Agents with a project grant get the same read surface as MCP tools
`source_status`, `source_tree`, `source_file` (all
`readOnlyHint: true`, 44 tools total). Paths are validated and only
ever handed to `git ls-tree`/`cat-file` at the synced commit inside
the mirror. Editing arrives in a later slice as branch/PR with
tests and owner gates; nothing here writes to GitHub or production.

## Intelligence gateway (Slice A, dark by default)

One MCP endpoint outside, two services inside. With
`PROJECTSHEETS_INTELLIGENCE_GATEWAY_ENABLED=1` the board aggregates
the internal Intelligence catalog (`intel_*` tools) into the same
`tools/list` and routes `intel_*` `tools/call`s to the localhost
Intelligence service (`PROJECTSHEETS_INTELLIGENCE_URL`, default
`http://127.0.0.1:18767/v1/mcp`; loopback http only, anything else
keeps the gateway dark). The caller's bearer token is forwarded only
to that loopback upstream — same audience, Intelligence introspects
it and enforces `projectsheets:read/write/admin` scopes and project
grants itself; legacy-scope tokens get a clean `insufficient_scope`
error and a board-only catalog. The token is never logged. Upstream
calls are timeout- and size-bounded, redirects are not followed, the
catalog is cached briefly per scope, and a circuit breaker degrades
to board-only tools when Intelligence is down. Default is OFF
(behaviour identical to the pre-gateway board); rollback is flag off.
Activation (separate owner Go): deploy dark, set the flag in the
service environment, restart, then live-verify `tools/list`,
`board_whoami` and one `intel_doc_search` with a fresh consent.

## GitHub App onboarding (Slices 1+2, dark by default)

A ProjectSheets user can connect a GitHub account or organisation once
via a dedicated **GitHub App** (working name `AILinux ProjectSheets`,
app owner `derleiti`). This is deliberately not a PAT and not an OAuth
app with a broad `repo` scope: the app is installed per account, the
installer/org admin selects the repositories (default recommendation:
only selected repositories, not all), and ProjectSheets receives
short-lived installation tokens (1 hour, RAM cache only).

Slice 1 connects, verifies, lists and locally disconnects
installations (`GET /github`, `GET /github/connect`,
`GET /github/setup`, `POST /github/disconnect`). Connecting creates
**no agent grants** and imports nothing; agents still only see
projects with their own grant.

Slice 2 adds the repository selection and private mirror sync. Per
active installation, "Select repositories to import"
(`POST /github/repositories`, POST-only so private repository names
and the search text never travel in a URL) lists every repository
the installation may read via `GET /installation/repositories`,
paginated at 100 per page, with server-side search and checkboxes
showing visibility (public/private), owner, language, default
branch and archived/fork markers. Nothing is preselected: only
checked repositories are imported (`POST /github/import`), private
and organisation repositories included. The full list is fetched
and the selection validated before anything is written, so a rate
limit (reported honestly with the reset time) or a repository that
was deselected on GitHub imports nothing half-way. Import is
idempotent by GitHub repository id; existing projects are adopted
without ever overwriting their name or goal, and importing still
creates **no agent grants** — private repository metadata lands
only in the owner's project and its GitHub status entry (which now
also records visibility and the installation account). The project
additionally stores `github_owner`, `github_visibility`,
`github_installation_id`, `github_access_state`
(`ok`/`lost`/`never`) and `github_synced_at` in additive columns
that are only created while the flag is on.

The source mirror sync works for installation-linked (private/org)
projects too. Before every sync the server re-checks that the
installation is still active for this user and that the repository
(by GitHub repo id, so renames/transfers heal the stored link) is
still in the installation's selection. Otherwise the sync fails
honestly with "GitHub access lost", the project is marked
`github_access_state=lost`, and the previous mirror stays readable;
disconnecting an installation marks its projects the same way.
The short-lived installation token is passed to git only as an
`Authorization: Bearer` HTTP header via git's environment config
(`GIT_CONFIG_*` `http.https://github.com/.extraHeader`, redirects
disabled) — never in the remote URL, `.git/config`, the process
list/argv, the database, audit, logs or error messages (git error
tails are scrubbed). All existing mirror rules stay: fixed
https-only `github.com/<owner>/<repo>.git` URL, hooks/submodules/
LFS off, size cap, atomic clone, failed sync keeps the old mirror.
Webhook processing and the full revocation state machine are
Slice 3. The webhook endpoint (`POST /github/webhook`)
already exists dark: the HMAC-SHA256 signature is checked, a valid
delivery is answered `202` and discarded unprocessed, an invalid one
`401`. Disconnecting only unlinks ProjectSheets locally; it deletes
nothing on GitHub and no projects or data here. Permissions are
read-only: **Metadata read** and **Contents read** (no write, no
administration, no secrets/actions/workflows/members).

Everything is behind `PROJECTSHEETS_GITHUB_APP_ENABLED` (default
off). With the flag off there is no GitHub UI, every `/github*`
route answers `404` exactly like an unknown path, and a fresh
database gets neither the `github_installations` table nor the new
project columns. Rollback is flag off (UI/routes gone, data and
mirrors stay; installation-linked projects then report "GitHub
access lost" on sync instead of syncing); the code can additionally
be rolled back to the previous commit — the additive table/columns
are inert for old code and can be dropped manually after a DB
backup. No tokens are stored anywhere: installation tokens live
only in the RAM cache and, during a private sync, in the git child
process environment.

### Manual app registration (Markus, in the browser)

The app registration and the private key are a manual owner step; the
key must never be pasted into a chat.

1. On GitHub, as `derleiti`: Settings → Developer settings → GitHub
   Apps → New GitHub App.
2. Name: `AILinux ProjectSheets` (must be globally unique on GitHub;
   keep an alternative ready). Homepage URL:
   `https://projectsheets.ailinux.me`.
3. Setup URL: `https://projectsheets.ailinux.me/github/setup`
   (enable "Redirect on update" so repo-selection changes also return
   there). Webhook URL:
   `https://projectsheets.ailinux.me/github/webhook`, set a webhook
   secret (long random value, only for the server env below).
4. Repository permissions: Metadata = Read-only, Contents =
   Read-only. Nothing else. Subscribe to events: `Installation` and
   `Installation repositories` (processing arrives in Slice 3; until
   then deliveries are signature-checked and discarded).
5. "Where can this GitHub App be installed?": Any account (so both
   `derleiti` and the `TwinWeave-AI` organisation can install it).
6. Create the app, note the App ID and the app slug (from the app
   URL), then "Generate a private key" and store the downloaded
   `.pem` file only on the server, outside the webroot, mode `0600`.
7. Set the service environment (never commit these values):
   `PROJECTSHEETS_GITHUB_APP_ID`,
   `PROJECTSHEETS_GITHUB_APP_SLUG`,
   `PROJECTSHEETS_GITHUB_APP_PRIVATE_KEY_PATH` (preferred, file mode
   `0600`; alternatively `PROJECTSHEETS_GITHUB_APP_PRIVATE_KEY`),
   `PROJECTSHEETS_GITHUB_APP_WEBHOOK_SECRET`, and
   `PROJECTSHEETS_GITHUB_APP_STATE_SECRET` (long random value; if
   unset, the existing WordPress proof/session secret is used as
   fallback — with neither set, enabling the flag is an honest
   configuration error, never a weak default).
8. Deploy dark first, then set
   `PROJECTSHEETS_GITHUB_APP_ENABLED=1` and restart. Sign in on
   projectsheets.ailinux.me, open **GitHub**, connect the `derleiti`
   account first (select only the intended repositories), verify the
   installation shows as active, use "Select repositories to
   import" to import the checked private repositories, and sync a
   private project's source mirror once to verify. Then repeat for
   the `TwinWeave-AI` organisation (coordinate the repository
   selection with Marcel).
9. Key rotation: generate a new private key in the GitHub App
   settings, replace the server file/env, restart, verify a connect
   or token fetch, then delete the old key on GitHub.

## Agent-Pass Slice A1 (registry dark, off by default)

Owner-signed agent identity (board entry 307): agents stay autonomous
in everyday work, critical actions later get an owner passkey
confirmation instead of a chat approval. A1 is only the registry data
model plus read-only verification (`agent_pass.py`, docs in
`docs/AGENT-PASS.md`): with `PROJECTSHEETS_AGENT_PASS_ENABLED` off
(default) the board is exactly the pre-A1 board (45 tools, approvals
unchanged); with it on, three read tools appear
(`board_agent_pass_list/get/verify`, verify always fresh from the DB,
rate-limited per actor, unknown/revoked/rotated fail closed) and
still no write path, no signature check, no codes, no passkey.
Classification is fail-closed: `classify_action` knows an exact
autonomous allowlist, everything else (unknown tools,
merge/deploy/delete/cost/external posting) is critical. Rollback is
flag off; the additive tables stay.
