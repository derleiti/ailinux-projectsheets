"""Agent-Pass Slice A1: registry data model + read-only verification.

Dark by default (PROJECTSHEETS_AGENT_PASS_ENABLED, wired in app.py).
A1 changes no authorization: approvals remain the only owner decision,
there is no MCP write path (no issue/revoke/rotate tool), no owner
signature check yet (A2), no confirmation codes or passkeys (B1/B2),
no platform claim (D). Private keys never live here, in the DB, in the
repo or in chat: only an optional public key (NULL in A1, required
from A2), the private part stays in the connector vault per platform.

Binding conditions (Entry 307, Mistral review, adopted by Markus):
1. Fail-closed: unknown/new tools classify as critical, never
   autonomous. Classification is server-side by tool name only, never
   by an agent's claim about its own action.
2. Confirmation codes (B1): bound to agent ID + entry ID + parameter
   hash, 10 chars Base32, TTL 5 min, burned atomically once,
   rate limit 5 tries/min. Not implemented in A1.
3. Revocation is always checked online against this registry; verify
   reads fresh from the DB on every call, no cache anywhere.
4. Key rotation burns all old approvals and needs owner confirmation
   (passkey from B2). Rotation itself arrives in A2.
5. Posting externally is always critical; the autonomous level has
   no external effects (no messages/network side effects to third
   parties). Internal board care (entries/chat/evidence) is not an
   external effect.
6. At least 2 owner passkeys (phone + hardware key) plus a printed
   offline recovery code before B2 go-live; never a single phone
   passkey.
7. Negative tests are mandatory before go-live (replay, TTL, hash
   mismatch, revocation, injection, code leak, session hijack);
   A1 ships its share in tests/test_agent_pass.py.
Every cost action is critical, no threshold. Challenge-only for the
MVP, no public pass page. Approvals are extended, not replaced.
"""
import json
import time

# Autonomous allowlist: exact tool names only. Anything not listed
# here -- unknown tools, new tools, merge/deploy/release/delete/cost/
# external posting/shell/gate-close/approval-decide/pass issue,
# revoke or rotate -- is critical (condition 1 + 5). Board-internal
# care and read tools are autonomous; requesting an approval is
# autonomous, deciding one never is (and no MCP tool can).
AUTONOMOUS_TOOLS = frozenset({
    # board reads
    "board_whoami", "board_overview", "board_project_brief",
    "board_list_entries", "board_get_entry", "board_audit",
    "board_list_bids", "board_negotiation_status",
    "board_chat_list", "board_chat_read", "board_chat_search",
    "board_followup_list", "board_followup_get",
    "board_budget_status", "board_auto_reprompt_status",
    "board_scheduler_status", "source_status", "source_tree",
    "source_file", "board_list_approvals", "board_get_approval",
    # board-internal care (no external effect). B4 verified in
    # app.py Board.chat_post: DB insert + audit + budget only, no
    # mail/webhook/network side effect, so board_chat_post stays
    # autonomous. board_set_status is destructiveHint (can close
    # entries) yet autonomous by decision: gate entries close only
    # by the owner, done needs evidence, no external/cost effect;
    # the catalog test pins this as the single destructive overlap.
    "board_ack_brief", "board_create_entry", "board_update_entry",
    "board_add_evidence", "board_set_status", "board_claim",
    "board_assign_entry", "board_heartbeat", "board_release_claim",
    "board_open_negotiation", "board_bid", "board_chat_post",
    "board_followup_store", "board_request_approval",
    "board_report_approval_result",
    # agent-pass A1 reads
    "board_agent_pass_list", "board_agent_pass_get",
    "board_agent_pass_verify",
    # intelligence reads (gateway catalog)
    "intel_project_context", "intel_memory_list",
    "intel_memory_verify", "intel_dependency_graph",
    "intel_dependency_impact", "intel_impact_analysis",
    "intel_agent_match", "intel_negotiation_list",
    "intel_project_health", "intel_knowledge_list",
    "intel_knowledge_verify", "intel_github_snapshot",
    "intel_doc_get", "intel_doc_search", "intel_doc_validate",
    "intel_doc_history", "intel_artifact_get", "intel_artifact_list",
    "intel_artifact_verify", "intel_bughunt_list",
    "intel_finding_list", "intel_finding_get",
})

# Known critical names, documented for reviewers/tests. Classification
# does not depend on this set: not-autonomous already means critical.
KNOWN_CRITICAL_TOOLS = frozenset({
    "merge", "deploy", "release", "delete", "cost", "shell",
    "external_message", "external_post", "post_external", "publish",
    "send_external_message", "gate_close", "board_close_gate_entries",
    "board_decide_approval", "board_approve_approval",
    "board_agent_pass_issue", "board_agent_pass_revoke",
    "board_agent_pass_rotate", "board_budget_set",
    "board_auto_reprompt_set", "board_auto_reprompt_pause_agent",
    "board_auto_reprompt_run", "board_close_negotiation",
    "board_followup_approve", "board_followup_complete",
    "board_followup_discard",
})

PASS_STATUSES = ("active", "revoked", "rotated")
EVENT_ACTIONS = ("created", "revoked", "rotated", "verified",
                 "verify_failed")
MAX_AGENT_ID_LENGTH = 200
# B2 (Mistral review): verify appends an audit event, so it is
# rate-limited per token-bound actor and the event log is capped.
# Rate-limited calls fail closed and append nothing, so the limit
# itself cannot grow the table. Retention prunes by age and count;
# normal deletes stay blocked by the append-only trigger.
VERIFY_RATE_LIMIT_PER_MINUTE = 30
EVENT_RETENTION_DAYS = 90
EVENT_MAX_ROWS = 100_000


def classify_action(tool_name):
    """Pure, server-side: 'autonomous' only for the exact allowlist.

    Everything else -- unknown, new, malformed, external posting,
    cost, merge/deploy/delete/shell -- is 'critical' (fail-closed).
    An agent-supplied label can never downgrade an action because
    only the tool name is read, nothing else.
    """
    if isinstance(tool_name, str) and tool_name in AUTONOMOUS_TOOLS:
        return "autonomous"
    return "critical"


def ensure_tables(conn):
    """Additive, idempotent migration. Safe to run on every start;
    existing rows are preserved. Rollback is flag-off: the tables
    stay, nothing becomes retroactively invalid."""
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS agent_passes(
      id INTEGER PRIMARY KEY,
      agent_id TEXT UNIQUE,
      owner TEXT,
      display_name TEXT,
      role TEXT,
      public_key TEXT,
      key_alg TEXT,
      scope_ceiling TEXT DEFAULT '[]',
      status TEXT CHECK(status IN ('active','revoked','rotated')),
      serial INTEGER DEFAULT 1,
      created_at REAL,
      updated_at REAL,
      revoked_at REAL,
      revoked_reason TEXT);
    CREATE TABLE IF NOT EXISTS agent_pass_events(
      id INTEGER PRIMARY KEY,
      pass_id INT REFERENCES agent_passes(id),
      ts REAL,
      actor TEXT,
      action TEXT CHECK(action IN
        ('created','revoked','rotated','verified','verify_failed')),
      detail TEXT DEFAULT '');
    CREATE INDEX IF NOT EXISTS agent_pass_event_pass
      ON agent_pass_events(pass_id,id);
    CREATE INDEX IF NOT EXISTS agent_pass_event_actor_ts
      ON agent_pass_events(actor,ts);
    CREATE INDEX IF NOT EXISTS agent_pass_event_ts
      ON agent_pass_events(ts);
    CREATE TABLE IF NOT EXISTS agent_pass_retention(
      id INTEGER PRIMARY KEY CHECK(id=1),
      cutoff REAL, max_delete_id INTEGER);
    CREATE TRIGGER IF NOT EXISTS agent_pass_events_no_update
      BEFORE UPDATE ON agent_pass_events
      BEGIN SELECT RAISE(ABORT,'agent_pass_events append-only'); END;
    """)
    # Retention-aware delete guard: replaces the unconditional
    # append-only delete trigger from the first A1 draft. A delete
    # passes only while prune_events() has armed the guard row for
    # exactly the rows it may remove (older than cutoff, or beyond
    # the row cap); every other delete still aborts.
    conn.execute(
        "DROP TRIGGER IF EXISTS agent_pass_events_no_delete")
    conn.execute("""
    CREATE TRIGGER agent_pass_events_no_delete
      BEFORE DELETE ON agent_pass_events
      WHEN NOT EXISTS(
        SELECT 1 FROM agent_pass_retention WHERE id=1 AND (
          (cutoff IS NOT NULL AND OLD.ts < cutoff) OR
          (max_delete_id IS NOT NULL AND OLD.id <= max_delete_id)))
      BEGIN SELECT RAISE(ABORT,'agent_pass_events append-only'); END;
    """)


def _validate_agent_id(agent_id):
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise ValueError("agent_id required")
    if len(agent_id) > MAX_AGENT_ID_LENGTH:
        raise ValueError("agent_id too long")
    return agent_id


def _owner_of(agent_id):
    """Agent identities look like 'owner::agent'; bare ids have no
    owner part. Used only for visibility, never for authorization."""
    if isinstance(agent_id, str) and "::" in agent_id:
        return agent_id.split("::", 1)[0]
    return ""


def _visible(requester, row):
    """Own pass, or a pass of the same owner (team agents of one
    owner see each other's public registry entries; public keys are
    not secrets). Foreign owners see nothing -- not even existence.
    """
    if not requester:
        return False
    if requester == row["agent_id"] or requester == row["owner"]:
        return True
    owner = _owner_of(requester)
    return bool(owner) and owner == row["owner"]


def _pass_dict(row):
    try:
        ceiling = json.loads(row["scope_ceiling"] or "[]")
        if not isinstance(ceiling, list):
            ceiling = []
    except (ValueError, TypeError):
        ceiling = []
    return {
        "id": row["id"], "agent_id": row["agent_id"],
        "owner": row["owner"], "display_name": row["display_name"],
        "role": row["role"], "public_key": row["public_key"],
        "key_alg": row["key_alg"], "scope_ceiling": ceiling,
        "status": row["status"], "serial": row["serial"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "revoked_at": row["revoked_at"],
        "revoked_reason": row["revoked_reason"],
    }


def _log_event(conn, pass_id, actor, action, detail="", now=None):
    conn.execute(
        "INSERT INTO agent_pass_events(pass_id,ts,actor,action,detail)"
        " VALUES(?,?,?,?,?)",
        (pass_id, time.time() if now is None else now,
         str(actor)[:MAX_AGENT_ID_LENGTH], action,
         str(detail)[:MAX_AGENT_ID_LENGTH]))


def insert_pass_fixture(conn, agent_id, owner, display_name="",
                        role="", public_key=None, key_alg=None,
                        scope_ceiling=None, status="active", serial=1,
                        now=None):
    """Test/seed helper ONLY. Not wired to any MCP tool or route in
    A1: production stays empty until A2 adds owner-signed issuing.
    Rejects private-key material outright."""
    _validate_agent_id(agent_id)
    if status not in PASS_STATUSES:
        raise ValueError(f"unknown pass status {status}")
    if public_key and "PRIVATE KEY" in public_key:
        raise ValueError("private keys never enter the registry")
    ts = time.time() if now is None else now
    cur = conn.execute(
        "INSERT INTO agent_passes(agent_id,owner,display_name,role,"
        "public_key,key_alg,scope_ceiling,status,serial,created_at,"
        "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (agent_id, owner, display_name, role, public_key, key_alg,
         json.dumps(list(scope_ceiling or [])), status, serial, ts, ts))
    _log_event(conn, cur.lastrowid, owner, "created",
               f"fixture serial={serial}", now=ts)
    conn.commit()
    return cur.lastrowid


def list_passes(conn, requester):
    rows = conn.execute(
        "SELECT * FROM agent_passes ORDER BY agent_id").fetchall()
    return {"passes": [_pass_dict(r) for r in rows
                       if _visible(requester, r)]}


def get_pass(conn, requester, agent_id):
    _validate_agent_id(agent_id)
    row = conn.execute(
        "SELECT * FROM agent_passes WHERE agent_id=?",
        (agent_id,)).fetchone()
    if row is None or not _visible(requester, row):
        # Same answer for unknown and foreign: no existence leak.
        raise PermissionError("agent pass not found")
    return _pass_dict(row)


def prune_events(conn, now=None, retention_days=EVENT_RETENTION_DAYS,
                 max_rows=EVENT_MAX_ROWS):
    """Retention cap for the audit log (B2). Deletes events older
    than retention_days and, beyond max_rows, the oldest excess.
    Arms the retention guard only for this delete, then disarms;
    caller commits. Returns rows deleted."""
    ts = time.time() if now is None else now
    cutoff = ts - retention_days * 86400
    count = conn.execute(
        "SELECT COUNT(*) FROM agent_pass_events").fetchone()[0]
    max_delete_id = None
    if count > max_rows:
        row = conn.execute(
            "SELECT id FROM agent_pass_events ORDER BY id"
            " LIMIT 1 OFFSET ?", (count - max_rows - 1,)).fetchone()
        max_delete_id = row[0] if row else None
    before = conn.total_changes
    conn.execute(
        "INSERT OR REPLACE INTO agent_pass_retention"
        "(id,cutoff,max_delete_id) VALUES(1,?,?)",
        (cutoff, max_delete_id))
    try:
        conn.execute(
            "DELETE FROM agent_pass_events WHERE ts<? OR"
            " (? IS NOT NULL AND id<=?)",
            (cutoff, max_delete_id, max_delete_id))
    finally:
        conn.execute("DELETE FROM agent_pass_retention WHERE id=1")
    return conn.total_changes - before - 2  # guard insert+delete


def _verify_rate_limited(conn, requester, ts):
    recent = conn.execute(
        "SELECT COUNT(*) FROM agent_pass_events WHERE actor=?"
        " AND action IN ('verified','verify_failed') AND ts>?",
        (str(requester)[:MAX_AGENT_ID_LENGTH], ts - 60)).fetchone()[0]
    return recent >= VERIFY_RATE_LIMIT_PER_MINUTE


def verify_pass(conn, requester, agent_id, now=None):
    """Online revocation check (condition 3): fresh DB read on every
    call, no cache. Unknown, foreign, revoked and rotated passes all
    fail closed as critical; only a visible active pass verifies.
    The audit event append is the only write, and it changes no
    pass state."""
    _validate_agent_id(agent_id)
    ts = time.time() if now is None else now
    prune_events(conn, now=ts)
    if _verify_rate_limited(conn, requester, ts):
        conn.commit()  # persist retention only; append nothing
        return {"agent_id": agent_id, "status": "rate_limited",
                "verdict": "rate_limited_critical", "active": False,
                "fail_closed": True}
    row = conn.execute(
        "SELECT * FROM agent_passes WHERE agent_id=?",
        (agent_id,)).fetchone()
    if row is None or not _visible(requester, row):
        _log_event(conn, None, requester, "verify_failed",
                   f"unknown agent_id={agent_id}", now=ts)
        conn.commit()
        return {"agent_id": agent_id, "status": "unknown",
                "verdict": "unknown_critical", "active": False,
                "fail_closed": True}
    status = row["status"]
    active = status == "active"
    _log_event(conn, row["id"], requester,
               "verified" if active else "verify_failed",
               f"status={status} serial={row['serial']}", now=ts)
    conn.commit()
    result = _pass_dict(row)
    result.update({
        "verdict": "active" if active else f"{status}_critical",
        "active": active, "fail_closed": not active})
    return result
