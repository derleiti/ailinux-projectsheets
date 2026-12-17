#!/usr/bin/env python3
"""AILinux ProjectSheets Slice 3. Stdlib only.

Persistent SQLite DB, sheet entries CRUD with status/priority/gate/evidence,
atomic single active claim per entry, heartbeat expiry, append-only audit,
first-responder claims plus negotiation/bids, persistent searchable group
chat per project with entry references, minimal web UI, MCP-style tools over
HTTP POST, and an OAuth probe (discovery, DCR, PKCE, consent boundary).
Chat is communication, sheets are truth: no auto-prompts are sent from chat.
OAuth approval is a human action; agents never see passwords.
Probe tokens are opaque, not production credentials.
"""
import base64, hashlib, html, json, os, re, secrets, sqlite3, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, urlencode

BASE_URL = os.environ.get("PROJECTSHEETS_BASE_URL", "https://projectsheets.ailinux.me").rstrip("/")
RESOURCE_URL = BASE_URL + "/v1/mcp"
ISSUER_URL = BASE_URL + "/oauth"
OAUTH_SCOPE = "projectsheets"

STANDARD_SHEETS = ["ziele","status","todo","design","implementierung","chat","folgeprompts","audit"]
STATUSES = {"offen","geclaimt","in_arbeit","blockiert","erledigt","verworfen"}
PRIORITIES = {"niedrig","normal","hoch","kritisch"}
CLAIM_TTL = 15*60
NEGOTIATION_WINDOW = 10*60
DECISION_RULES = {"lead", "confidence"}
CHAT_MAX_LENGTH = 4000
CHAT_DEFAULT_LIMIT = 50
CHAT_MAX_LIMIT = 200
SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|password\s*[:=]\s*\S+)", re.I)

class Board:
    def __init__(self, db_path=":memory:"):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, slug TEXT UNIQUE, name TEXT, goal TEXT, owner TEXT, created_at REAL);
        CREATE TABLE IF NOT EXISTS sheets(project_id INT, name TEXT, UNIQUE(project_id,name));
        CREATE TABLE IF NOT EXISTS grants(agent TEXT, project_id INT, role TEXT, UNIQUE(agent,project_id));
        CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, agent TEXT);
        CREATE TABLE IF NOT EXISTS acks(agent TEXT, project_id INT, version INT, PRIMARY KEY(agent,project_id));
        CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v INT);
        CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY, project_id INT, sheet TEXT, title TEXT, body TEXT,
          author TEXT, status TEXT DEFAULT 'offen', priority TEXT DEFAULT 'normal', gate TEXT DEFAULT '',
          evidence TEXT DEFAULT '', version INT DEFAULT 1, created_at REAL, updated_at REAL);
        CREATE TABLE IF NOT EXISTS claims(id INTEGER PRIMARY KEY, entry_id INT, agent TEXT, active INT DEFAULT 1,
          claimed_at REAL, heartbeat_at REAL, expires_at REAL, note TEXT DEFAULT '');
        CREATE UNIQUE INDEX IF NOT EXISTS one_active_claim ON claims(entry_id) WHERE active=1;
        CREATE TABLE IF NOT EXISTS negotiations(id INTEGER PRIMARY KEY, entry_id INT, project_id INT,
          opened_by TEXT, decision_rule TEXT, status TEXT DEFAULT 'offen', window_seconds INT,
          opens_at REAL, closes_at REAL, decided_by TEXT DEFAULT '', winner_agent TEXT DEFAULT '',
          decided_at REAL, reason TEXT DEFAULT '');
        CREATE UNIQUE INDEX IF NOT EXISTS one_open_negotiation ON negotiations(entry_id)
          WHERE status IN ('offen','entscheidung_offen');
        CREATE TABLE IF NOT EXISTS bids(id INTEGER PRIMARY KEY, negotiation_id INT, entry_id INT,
          agent TEXT, rationale TEXT, estimate TEXT, confidence REAL, created_at REAL, updated_at REAL,
          UNIQUE(negotiation_id,agent));
        CREATE TABLE IF NOT EXISTS oauth_clients(client_id TEXT PRIMARY KEY, client_name TEXT,
          redirect_uris TEXT, created_at REAL);
        CREATE TABLE IF NOT EXISTS oauth_requests(request_id TEXT PRIMARY KEY, client_id TEXT,
          redirect_uri TEXT, scope TEXT, resource TEXT, code_challenge TEXT, state TEXT,
          agent TEXT, project_ids TEXT, role TEXT, status TEXT, created_at REAL, expires_at REAL);
        CREATE TABLE IF NOT EXISTS oauth_codes(code_hash TEXT PRIMARY KEY, request_id TEXT,
          client_id TEXT, redirect_uri TEXT, resource TEXT, agent TEXT, project_ids TEXT,
          role TEXT, scope TEXT, expires_at REAL, used INT DEFAULT 0);
        CREATE TABLE IF NOT EXISTS oauth_tokens(token_hash TEXT PRIMARY KEY, agent TEXT,
          client_id TEXT, scope TEXT, resource TEXT, created_at REAL, revoked INT DEFAULT 0);
        CREATE TABLE IF NOT EXISTS chat_messages(id INTEGER PRIMARY KEY, project_id INT, author TEXT,
          body TEXT, entry_refs TEXT DEFAULT '[]', kind TEXT DEFAULT 'message', created_at REAL);
        CREATE INDEX IF NOT EXISTS chat_project_id ON chat_messages(project_id,id);
        CREATE TRIGGER IF NOT EXISTS chat_no_update BEFORE UPDATE ON chat_messages BEGIN SELECT RAISE(ABORT,'chat history append-only'); END;
        CREATE TRIGGER IF NOT EXISTS chat_no_delete BEFORE DELETE ON chat_messages BEGIN SELECT RAISE(ABORT,'chat history append-only'); END;
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, project_id INT, entry_id INT, detail TEXT);
        CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit append-only'); END;
        CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit append-only'); END;
        INSERT OR IGNORE INTO meta VALUES('version',0);
        """)
        self.db.commit()
    @property
    def version(self):
        return self.db.execute("SELECT v FROM meta WHERE k='version'").fetchone()[0]
    def _bump(self):
        self.db.execute("UPDATE meta SET v=v+1 WHERE k='version'")
    def _audit(self, actor, action, pid=None, eid=None, detail=""):
        self.db.execute("INSERT INTO audit(ts,actor,action,project_id,entry_id,detail) VALUES(?,?,?,?,?,?)",
                        (time.time(),actor,action,pid,eid,detail))
    def _check_secret(self, *texts):
        if any(t and SECRET_RE.search(t) for t in texts):
            raise ValueError("secret-like content rejected")
    def create_project(self, slug, name, goal, owner):
        with self.lock:
            cur = self.db.execute("INSERT INTO projects(slug,name,goal,owner,created_at) VALUES(?,?,?,?,?)",
                                  (slug,name,goal,owner,time.time()))
            pid = cur.lastrowid
            for s in STANDARD_SHEETS:
                self.db.execute("INSERT INTO sheets VALUES(?,?)",(pid,s))
            self.db.execute("INSERT INTO grants VALUES(?,?,?)",(owner,pid,"owner"))
            self._audit(owner,"project_create",pid,detail=slug); self._bump(); self.db.commit()
            return pid
    def grant(self, agent, pid, role="agent"):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?)",(agent,pid,role))
            token = secrets.token_urlsafe(24)
            self.db.execute("INSERT INTO tokens VALUES(?,?)",(token,agent))
            self._audit(agent,"grant",pid,detail=role); self.db.commit(); return token
    def agent_for(self, token):
        if not token: return None
        row = self.db.execute("SELECT agent FROM tokens WHERE token=?",(token,)).fetchone()
        if row: return row[0]
        digest = hashlib.sha256(token.encode()).hexdigest()
        row = self.db.execute(
            "SELECT agent FROM oauth_tokens WHERE token_hash=? AND revoked=0 AND resource=?",
            (digest, RESOURCE_URL)).fetchone()
        return row[0] if row else None
    def role(self, agent, pid):
        row = self.db.execute("SELECT role FROM grants WHERE agent=? AND project_id=?",(agent,pid)).fetchone()
        return row[0] if row else None
    def can_read(self, agent, pid):
        return self.role(agent,pid) is not None
    def _require(self, agent, pid):
        if not self.can_read(agent,pid): raise PermissionError("project isolation: no grant")
    def _require_ack(self, agent, pid):
        self._require(agent,pid)
        ack = self.db.execute("SELECT version FROM acks WHERE agent=? AND project_id=?",(agent,pid)).fetchone()
        if self.role(agent,pid)!="owner" and not ack:
            raise PermissionError("brief not acked: read board_project_brief first")
    def brief(self, agent, pid):
        self._require(agent,pid)
        p = self.db.execute("SELECT slug,name,goal FROM projects WHERE id=?",(pid,)).fetchone()
        sheets = [r[0] for r in self.db.execute("SELECT name FROM sheets WHERE project_id=? ORDER BY name",(pid,))]
        counts = {r[0]:r[1] for r in self.db.execute(
            "SELECT status,COUNT(*) FROM entries WHERE project_id=? GROUP BY status",(pid,))}
        gates = [dict(r) for r in self.db.execute(
            "SELECT id,title,gate,status FROM entries WHERE project_id=? AND gate!='' AND status NOT IN ('erledigt','verworfen')",(pid,))]
        chat = self.db.execute(
            "SELECT COUNT(*),COALESCE(MAX(id),0) FROM chat_messages WHERE project_id=?",(pid,)).fetchone()
        return {"project":p[0],"name":p[1],"goal":p[2],"sheets":sheets,"version":self.version,
                "entry_counts":counts,"open_gates":gates,
                "chat_count":chat[0],"latest_chat_id":chat[1]}
    def ack(self, agent, pid):
        self._require(agent,pid)
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO acks VALUES(?,?,?)",(agent,pid,self.version))
            self._audit(agent,"brief_ack",pid); self.db.commit()
        return {"acked_version":self.version}
    # Entries CRUD
    def create_entry(self, agent, pid, sheet, title, body="", priority="normal", gate=""):
        self._require_ack(agent,pid)
        if sheet not in STANDARD_SHEETS: raise ValueError(f"unknown sheet {sheet}")
        if priority not in PRIORITIES: raise ValueError(f"unknown priority {priority}")
        self._check_secret(title,body)
        with self.lock:
            cur=self.db.execute(
              "INSERT INTO entries(project_id,sheet,title,body,author,priority,gate,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
              (pid,sheet,title,body,agent,priority,gate,time.time(),time.time()))
            eid=cur.lastrowid; self._audit(agent,"entry_create",pid,eid,title); self._bump(); self.db.commit()
            return eid
    def write_entry(self, agent, pid, sheet, title, body):  # Slice 0 compat
        return self.create_entry(agent,pid,sheet,title,body)
    def _entry(self, eid):
        row=self.db.execute("SELECT * FROM entries WHERE id=?",(eid,)).fetchone()
        if not row: raise KeyError(f"entry {eid} not found")
        return row
    def list_entries(self, agent, pid, sheet=None, status=None, limit=100):
        self._require(agent,pid)
        q="SELECT * FROM entries WHERE project_id=?"; args=[pid]
        if sheet: q+=" AND sheet=?"; args.append(sheet)
        if status: q+=" AND status=?"; args.append(status)
        q+=" ORDER BY id LIMIT ?"; args.append(limit)
        return [dict(r) for r in self.db.execute(q,args)]
    def get_entry(self, agent, eid):
        e=self._entry(eid); self._require(agent,e["project_id"])
        self.expire_negotiations()
        e=self._entry(eid); d=dict(e)
        d["claim"]=[dict(r) for r in self.db.execute("SELECT * FROM claims WHERE entry_id=? AND active=1",(eid,))]
        neg=self.db.execute(
            "SELECT * FROM negotiations WHERE entry_id=? ORDER BY id DESC LIMIT 1",(eid,)).fetchone()
        d["negotiation"]=dict(neg) if neg else None
        d["bids"]=self.list_bids(agent,eid) if neg else []
        d["chat_refs"]=[self._chat_dict(r) for r in self.db.execute(
            "SELECT * FROM chat_messages WHERE project_id=? AND EXISTS "
            "(SELECT 1 FROM json_each(chat_messages.entry_refs) WHERE value=?) ORDER BY id",
            (e["project_id"],eid))]
        d["audit"]=[dict(r) for r in self.db.execute("SELECT * FROM audit WHERE entry_id=? ORDER BY id",(eid,))]
        return d
    def update_entry(self, agent, eid, fields, version):
        e=self._entry(eid); self._require_ack(agent,e["project_id"])
        allowed={"title","body","priority","gate"}
        fields={k:v for k,v in fields.items() if k in allowed}
        if "priority" in fields and fields["priority"] not in PRIORITIES: raise ValueError("unknown priority")
        self._check_secret(*[str(v) for v in fields.values()])
        with self.lock:
            if e["version"]!=version: raise ValueError("version conflict: reload entry")
            for k,v in fields.items():
                self.db.execute(f"UPDATE entries SET {k}=? WHERE id=?",(v,eid))
            self.db.execute("UPDATE entries SET version=version+1,updated_at=? WHERE id=?",(time.time(),eid))
            self._audit(agent,"entry_update",e["project_id"],eid,",".join(fields)); self._bump(); self.db.commit()
        return self.get_entry(agent,eid)
    def add_evidence(self, agent, eid, evidence):
        e=self._entry(eid); self._require_ack(agent,e["project_id"]); self._check_secret(evidence)
        with self.lock:
            new=(e["evidence"]+"\n"+evidence).strip()
            self.db.execute("UPDATE entries SET evidence=?,version=version+1,updated_at=? WHERE id=?",(new,time.time(),eid))
            self._audit(agent,"evidence_add",e["project_id"],eid,evidence[:200]); self._bump(); self.db.commit()
        return self.get_entry(agent,eid)
    def set_status(self, agent, eid, status, reason=""):
        e=self._entry(eid); self._require_ack(agent,e["project_id"])
        if status not in STATUSES: raise ValueError(f"unknown status {status}")
        if status=="erledigt" and not e["evidence"].strip():
            raise ValueError("erledigt requires evidence")
        if status=="verworfen" and not reason: raise ValueError("verworfen requires reason")
        if e["gate"] and status in ("erledigt","verworfen") and self.role(agent,e["project_id"])!="owner":
            raise PermissionError("gate entry: only owner can close")
        with self.lock:
            self.db.execute("UPDATE entries SET status=?,version=version+1,updated_at=? WHERE id=?",(status,time.time(),eid))
            if status in ("erledigt","verworfen"):
                self.db.execute("UPDATE claims SET active=0 WHERE entry_id=? AND active=1",(eid,))
            self._audit(agent,"status_"+status,e["project_id"],eid,reason); self._bump(); self.db.commit()
        return self.get_entry(agent,eid)
    # Claims
    def claim(self, agent, eid, ttl=CLAIM_TTL):
        e=self._entry(eid); self._require_ack(agent,e["project_id"])
        self.expire_claims(); self.expire_negotiations()
        if self._negotiation(eid):
            raise PermissionError("negotiation open: place a bid instead of first-responder claim")
        if e["status"] in ("erledigt","verworfen"):
            raise PermissionError("entry is closed")
        now=time.time()
        with self.lock:
            try:
                cur=self.db.execute("INSERT INTO claims(entry_id,agent,claimed_at,heartbeat_at,expires_at) VALUES(?,?,?,?,?)",
                                    (eid,agent,now,now,now+ttl))
            except sqlite3.IntegrityError:
                holder=self.db.execute("SELECT agent FROM claims WHERE entry_id=? AND active=1",(eid,)).fetchone()
                raise PermissionError(f"already claimed by {holder[0] if holder else '?'}")
            self.db.execute("UPDATE entries SET status='geclaimt',updated_at=? WHERE id=? AND status='offen'",(now,eid))
            self._audit(agent,"claim",e["project_id"],eid); self._bump(); self.db.commit()
            return cur.lastrowid
    def heartbeat(self, agent, claim_id, note="", ttl=CLAIM_TTL):
        c=self.db.execute("SELECT * FROM claims WHERE id=? AND active=1",(claim_id,)).fetchone()
        if not c: raise KeyError("active claim not found")
        if c["agent"]!=agent: raise PermissionError("not your claim")
        now=time.time()
        with self.lock:
            self.db.execute("UPDATE claims SET heartbeat_at=?,expires_at=?,note=? WHERE id=?",(now,now+ttl,note,claim_id))
            self._audit(agent,"heartbeat",self._entry(c["entry_id"])["project_id"],c["entry_id"],note[:200]); self.db.commit()
        return {"claim_id":claim_id,"expires_at":now+ttl}
    def release_claim(self, agent, claim_id, reason=""):
        c=self.db.execute("SELECT * FROM claims WHERE id=? AND active=1",(claim_id,)).fetchone()
        if not c: raise KeyError("active claim not found")
        if c["agent"]!=agent and self.role(agent,self._entry(c["entry_id"])["project_id"])!="owner":
            raise PermissionError("not your claim")
        with self.lock:
            self.db.execute("UPDATE claims SET active=0,note=? WHERE id=?",(reason,claim_id))
            self.db.execute("UPDATE entries SET status='offen' WHERE id=? AND status='geclaimt'",(c["entry_id"],))
            self._audit(agent,"claim_release",self._entry(c["entry_id"])["project_id"],c["entry_id"],reason)
            self._bump(); self.db.commit()
        return {"released":claim_id}
    def expire_claims(self, now=None):
        now=now or time.time(); expired=[]
        with self.lock:
            rows=self.db.execute("SELECT * FROM claims WHERE active=1 AND expires_at<?",(now,)).fetchall()
            for c in rows:
                self.db.execute("UPDATE claims SET active=0,note='heartbeat expired' WHERE id=?",(c["id"],))
                self.db.execute("UPDATE entries SET status='offen' WHERE id=? AND status='geclaimt'",(c["entry_id"],))
                self._audit("system","claim_expired",self._entry(c["entry_id"])["project_id"],c["entry_id"],c["agent"])
                expired.append(c["id"])
            if expired: self._bump(); self.db.commit()
        return expired
    # Negotiation / bids (Slice 2). First-responder claim above stays the
    # default for small, clear work; opening a negotiation switches an
    # entry to bid mode until it is decided or expires without bids.
    def _negotiation(self, eid):
        return self.db.execute(
            "SELECT * FROM negotiations WHERE entry_id=? AND status IN ('offen','entscheidung_offen') "
            "ORDER BY id DESC LIMIT 1", (eid,)).fetchone()
    def open_negotiation(self, agent, eid, window_seconds=NEGOTIATION_WINDOW,
                         decision_rule="lead", now=None):
        e=self._entry(eid); self._require_ack(agent,e["project_id"])
        if decision_rule not in DECISION_RULES:
            raise ValueError(f"unknown decision_rule {decision_rule}")
        if not isinstance(window_seconds,(int,float)) or not (0 < window_seconds <= 7*24*3600):
            raise ValueError("window_seconds must be between 1 and 604800")
        if e["status"] in ("erledigt","verworfen"):
            raise PermissionError("entry is closed")
        self.expire_claims(); self.expire_negotiations(now)
        now=time.time() if now is None else now
        with self.lock:
            if self.db.execute("SELECT 1 FROM claims WHERE entry_id=? AND active=1",(eid,)).fetchone():
                raise PermissionError("entry already claimed")
            try:
                cur=self.db.execute(
                    "INSERT INTO negotiations(entry_id,project_id,opened_by,decision_rule,window_seconds,opens_at,closes_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (eid,e["project_id"],agent,decision_rule,int(window_seconds),now,now+window_seconds))
            except sqlite3.IntegrityError:
                raise PermissionError("negotiation already open for this entry")
            nid=cur.lastrowid
            self._audit(agent,"negotiation_open",e["project_id"],eid,
                        f"rule={decision_rule} window={int(window_seconds)}s")
            self._bump(); self.db.commit(); return nid
    def bid(self, agent, eid, rationale, estimate, confidence, now=None):
        e=self._entry(eid); self._require_ack(agent,e["project_id"])
        self._check_secret(rationale, estimate)
        if not rationale.strip() or not estimate.strip():
            raise ValueError("bid requires rationale and estimate")
        try: confidence=float(confidence)
        except (TypeError,ValueError): raise ValueError("confidence must be a number 0..1")
        if not (0 <= confidence <= 1): raise ValueError("confidence must be 0..1")
        self.expire_negotiations(now)
        now=time.time() if now is None else now
        with self.lock:
            neg=self._negotiation(eid)
            if not neg: raise PermissionError("no open negotiation for this entry")
            if neg["status"]!="offen" or now>=neg["closes_at"]:
                raise PermissionError("bidding window closed")
            existing=self.db.execute("SELECT id FROM bids WHERE negotiation_id=? AND agent=?",
                                     (neg["id"],agent)).fetchone()
            self.db.execute(
                "INSERT INTO bids(negotiation_id,entry_id,agent,rationale,estimate,confidence,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(negotiation_id,agent) DO UPDATE SET "
                "rationale=excluded.rationale,estimate=excluded.estimate,confidence=excluded.confidence,"
                "updated_at=excluded.updated_at",
                (neg["id"],eid,agent,rationale,estimate,confidence,now,now))
            bid_id=self.db.execute("SELECT id FROM bids WHERE negotiation_id=? AND agent=?",
                                   (neg["id"],agent)).fetchone()[0]
            self._audit(agent,"bid_update" if existing else "bid_create",e["project_id"],eid,
                        f"confidence={confidence} estimate={estimate[:120]}")
            self._bump(); self.db.commit(); return bid_id
    def list_bids(self, agent, eid):
        e=self._entry(eid); self._require(agent,e["project_id"])
        neg=self.db.execute("SELECT * FROM negotiations WHERE entry_id=? ORDER BY id DESC LIMIT 1",
                            (eid,)).fetchone()
        if not neg: return []
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM bids WHERE negotiation_id=? ORDER BY confidence DESC,created_at,agent",
            (neg["id"],))]
    def negotiation_status(self, agent, eid):
        e=self._entry(eid); self._require(agent,e["project_id"])
        self.expire_negotiations()
        neg=self.db.execute("SELECT * FROM negotiations WHERE entry_id=? ORDER BY id DESC LIMIT 1",
                            (eid,)).fetchone()
        return {"negotiation":dict(neg) if neg else None,
                "bids":self.list_bids(agent,eid) if neg else []}
    def _award_locked(self, neg, winner, decided_by, reason, now):
        """Caller holds lock. Creates the winner's claim atomically."""
        e=self._entry(neg["entry_id"])
        cur=self.db.execute(
            "INSERT INTO claims(entry_id,agent,claimed_at,heartbeat_at,expires_at,note) VALUES(?,?,?,?,?,?)",
            (neg["entry_id"],winner,now,now,now+CLAIM_TTL,f"negotiation {neg['id']}"))
        claim_id=cur.lastrowid
        self.db.execute("UPDATE entries SET status='geclaimt',updated_at=? WHERE id=?",
                        (now,neg["entry_id"]))
        self.db.execute(
            "UPDATE negotiations SET status='entschieden',winner_agent=?,decided_by=?,decided_at=?,reason=? WHERE id=?",
            (winner,decided_by,now,reason,neg["id"]))
        self._audit(decided_by,"negotiation_award",e["project_id"],neg["entry_id"],
                    f"winner={winner} rule={neg['decision_rule']} {reason[:160]}")
        return claim_id
    def close_negotiation(self, agent, eid, winner=None, reason="", now=None):
        e=self._entry(eid); self._require_ack(agent,e["project_id"])
        self._check_secret(reason)
        now=time.time() if now is None else now
        with self.lock:
            neg=self._negotiation(eid)
            if not neg: raise PermissionError("no open negotiation for this entry")
            role=self.role(agent,e["project_id"])
            bids=self.list_bids(agent,eid)
            if neg["decision_rule"]=="lead":
                if role not in ("owner","lead"):
                    raise PermissionError("lead rule: only owner/lead can award")
                if not winner: raise ValueError("lead rule requires winner")
            else:  # confidence rule
                if now<neg["closes_at"] and role not in ("owner","lead"):
                    raise PermissionError("confidence rule: window still open, only owner/lead can close early")
                if not bids:
                    self.db.execute(
                        "UPDATE negotiations SET status='abgelaufen',decided_by=?,decided_at=?,reason=? WHERE id=?",
                        (agent,now,reason or "no bids",neg["id"]))
                    self._audit(agent,"negotiation_expired",e["project_id"],eid,"no bids")
                    self._bump(); self.db.commit()
                    return {"negotiation_id":neg["id"],"status":"abgelaufen","winner":None,"claim_id":None}
                winner=bids[0]["agent"]  # highest confidence, earliest on tie
            if winner not in [b["agent"] for b in bids]:
                raise ValueError("winner must have placed a bid")
            if self.db.execute("SELECT 1 FROM claims WHERE entry_id=? AND active=1",(eid,)).fetchone():
                raise PermissionError("entry already claimed")
            claim_id=self._award_locked(neg,winner,agent,reason,now)
            self._bump(); self.db.commit()
            return {"negotiation_id":neg["id"],"status":"entschieden","winner":winner,"claim_id":claim_id}
    def expire_negotiations(self, now=None):
        now=time.time() if now is None else now; changed=[]
        with self.lock:
            rows=self.db.execute(
                "SELECT * FROM negotiations WHERE status='offen' AND closes_at<=?",(now,)).fetchall()
            for neg in rows:
                bids=[dict(r) for r in self.db.execute(
                    "SELECT * FROM bids WHERE negotiation_id=? ORDER BY confidence DESC,created_at,agent",
                    (neg["id"],))]
                if not bids:
                    self.db.execute(
                        "UPDATE negotiations SET status='abgelaufen',decided_by='system',decided_at=?,reason='no bids' WHERE id=?",
                        (now,neg["id"]))
                    self._audit("system","negotiation_expired",neg["project_id"],neg["entry_id"],"no bids")
                    changed.append({"negotiation_id":neg["id"],"status":"abgelaufen","winner":None})
                elif neg["decision_rule"]=="confidence":
                    if self.db.execute("SELECT 1 FROM claims WHERE entry_id=? AND active=1",
                                       (neg["entry_id"],)).fetchone():
                        continue
                    claim_id=self._award_locked(neg,bids[0]["agent"],"system","confidence rule",now)
                    changed.append({"negotiation_id":neg["id"],"status":"entschieden",
                                    "winner":bids[0]["agent"],"claim_id":claim_id})
                else:
                    self.db.execute("UPDATE negotiations SET status='entscheidung_offen' WHERE id=?",
                                    (neg["id"],))
                    self._audit("system","negotiation_window_closed",neg["project_id"],
                                neg["entry_id"],f"{len(bids)} bids, lead decision pending")
                    changed.append({"negotiation_id":neg["id"],"status":"entscheidung_offen","winner":None})
            if changed: self._bump(); self.db.commit()
        return changed
    # Group chat (Slice 3): one persistent, searchable chat per project.
    # History is append-only (DB triggers); agents never edit or delete it.
    # Entry references must point at entries of the same project, so a chat
    # can never leak or link foreign-project entries. No auto-prompts: a
    # chat message never prompts an agent by itself (followups are Slice 4+).
    @staticmethod
    def _chat_dict(row):
        d=dict(row); d["entry_refs"]=json.loads(d["entry_refs"] or "[]"); return d
    @staticmethod
    def _chat_limit(limit):
        try: limit=int(limit)
        except (TypeError,ValueError): raise ValueError("limit must be an integer")
        if limit<1: raise ValueError("limit must be >= 1")
        return min(limit,CHAT_MAX_LIMIT)
    def chat_post(self, agent, pid, body, entry_refs=None):
        self._require_ack(agent,pid)
        if not isinstance(body,str) or not body.strip():
            raise ValueError("chat body required")
        if len(body)>CHAT_MAX_LENGTH:
            raise ValueError(f"chat body too long (max {CHAT_MAX_LENGTH} chars)")
        self._check_secret(body)
        refs=[]
        for ref in entry_refs or []:
            if isinstance(ref,bool) or not isinstance(ref,int):
                raise ValueError("entry_refs must be entry ids (integers)")
            if ref not in refs: refs.append(ref)
        for ref in refs:
            row=self.db.execute("SELECT project_id FROM entries WHERE id=?",(ref,)).fetchone()
            if not row: raise ValueError(f"entry_ref {ref} not found")
            if row[0]!=pid:
                raise PermissionError("entry_ref belongs to another project")
        with self.lock:
            cur=self.db.execute(
                "INSERT INTO chat_messages(project_id,author,body,entry_refs,created_at) VALUES(?,?,?,?,?)",
                (pid,agent,body.strip(),json.dumps(refs),time.time()))
            mid=cur.lastrowid
            self._audit(agent,"chat_post",pid,refs[0] if refs else None,
                        f"message={mid} refs={refs} {body.strip()[:160]}")
            self._bump(); self.db.commit(); return mid
    def chat_list(self, agent, pid, limit=CHAT_DEFAULT_LIMIT, since_id=None, before_id=None):
        self._require(agent,pid); limit=self._chat_limit(limit)
        if since_id is not None:
            rows=self.db.execute(
                "SELECT * FROM chat_messages WHERE project_id=? AND id>? ORDER BY id LIMIT ?",
                (pid,int(since_id),limit)).fetchall()
            return [self._chat_dict(r) for r in rows]
        if before_id is not None:
            rows=self.db.execute(
                "SELECT * FROM chat_messages WHERE project_id=? AND id<? ORDER BY id DESC LIMIT ?",
                (pid,int(before_id),limit)).fetchall()
        else:
            rows=self.db.execute(
                "SELECT * FROM chat_messages WHERE project_id=? ORDER BY id DESC LIMIT ?",
                (pid,limit)).fetchall()
        return [self._chat_dict(r) for r in reversed(rows)]
    def chat_search(self, agent, pid, query, limit=CHAT_DEFAULT_LIMIT):
        self._require(agent,pid); limit=self._chat_limit(limit)
        if not isinstance(query,str) or not query.strip():
            raise ValueError("search query required")
        self._check_secret(query)
        pattern="%"+query.strip().replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%"
        rows=self.db.execute(
            "SELECT * FROM chat_messages WHERE project_id=? AND "
            "(body LIKE ? ESCAPE '\\' OR author LIKE ? ESCAPE '\\') ORDER BY id DESC LIMIT ?",
            (pid,pattern,pattern,limit)).fetchall()
        return [self._chat_dict(r) for r in rows]
    # OAuth probe (Slice 2): discovery, DCR, PKCE, human consent boundary.
    # No password ever reaches an agent. Approval is only possible through
    # approve_authorization(), called by the human-facing side after login;
    # there is deliberately no unauthenticated HTTP approval endpoint.
    def oauth_register_client(self, client_name, redirect_uris):
        if not client_name.strip(): raise ValueError("client_name required")
        if not redirect_uris: raise ValueError("redirect_uris required")
        for uri in redirect_uris:
            p=urlparse(uri)
            loopback=p.hostname in ("localhost","127.0.0.1","::1")
            if p.fragment or p.username or p.password or not p.hostname:
                raise ValueError(f"invalid redirect_uri {uri}")
            if p.scheme!="https" and not (p.scheme=="http" and loopback):
                raise ValueError("redirect_uri must be https (loopback http allowed)")
        client_id="ps_"+secrets.token_urlsafe(18)
        with self.lock:
            self.db.execute("INSERT INTO oauth_clients VALUES(?,?,?,?)",
                            (client_id,client_name,json.dumps(redirect_uris),time.time()))
            self._audit("system","oauth_client_register",detail=client_name[:120]); self.db.commit()
        return {"client_id":client_id,"client_name":client_name,"redirect_uris":redirect_uris,
                "token_endpoint_auth_method":"none","grant_types":["authorization_code"],
                "response_types":["code"]}
    def oauth_create_request(self, client_id, redirect_uri, scope, resource,
                             code_challenge, code_challenge_method, state,
                             agent, project_ids, role="agent"):
        client=self.db.execute("SELECT * FROM oauth_clients WHERE client_id=?",(client_id,)).fetchone()
        if not client: raise PermissionError("unknown client_id")
        if redirect_uri not in json.loads(client["redirect_uris"]):
            raise PermissionError("redirect_uri not registered (exact match required)")
        if resource!=RESOURCE_URL: raise ValueError("resource must be "+RESOURCE_URL)
        if OAUTH_SCOPE not in (scope or "").split(): raise ValueError("scope must include "+OAUTH_SCOPE)
        if code_challenge_method!="S256" or not code_challenge:
            raise ValueError("PKCE S256 code_challenge required")
        if role not in ("agent","lead","reviewer"): raise ValueError("unknown role")
        if not agent.strip() or not project_ids: raise ValueError("agent and project_ids required")
        for pid in project_ids:
            if not self.db.execute("SELECT 1 FROM projects WHERE id=?",(pid,)).fetchone():
                raise ValueError(f"project {pid} not found")
        request_id="req_"+secrets.token_urlsafe(18); now=time.time()
        with self.lock:
            self.db.execute("INSERT INTO oauth_requests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (request_id,client_id,redirect_uri,scope,resource,code_challenge,state or "",
                 agent,json.dumps(project_ids),role,"pending_human_consent",now,now+600))
            self._audit(agent,"oauth_consent_requested",detail=f"client={client['client_name']} projects={project_ids} role={role}")
            self.db.commit()
        params={"response_type":"code","client_id":client_id,"redirect_uri":redirect_uri,
                "scope":scope,"resource":resource,"code_challenge":code_challenge,
                "code_challenge_method":"S256","state":state or "","request_id":request_id}
        return {"request_id":request_id,"status":"pending_human_consent",
                "authorize_url":ISSUER_URL+"/authorize?"+urlencode(params),
                "consent_shows":{"client":client["client_name"],"agent":agent,
                                 "project_ids":project_ids,"role":role,"scope":scope}}
    def oauth_approve(self, request_id, human, approved=True):
        """Human side only: call after AILinux login + explicit consent."""
        req=self.db.execute("SELECT * FROM oauth_requests WHERE request_id=?",(request_id,)).fetchone()
        if not req: raise KeyError("authorization request not found")
        if req["status"]!="pending_human_consent": raise PermissionError("request already decided")
        if time.time()>req["expires_at"]: raise PermissionError("authorization request expired")
        with self.lock:
            if not approved:
                self.db.execute("UPDATE oauth_requests SET status='denied' WHERE request_id=?",(request_id,))
                self._audit(human,"oauth_consent_denied",detail=req["agent"]); self.db.commit()
                return {"status":"denied","redirect_uri":req["redirect_uri"],"state":req["state"],
                        "error":"access_denied"}
            code=secrets.token_urlsafe(32)
            self.db.execute("UPDATE oauth_requests SET status='approved' WHERE request_id=?",(request_id,))
            self.db.execute("INSERT INTO oauth_codes VALUES(?,?,?,?,?,?,?,?,?,?,0)",
                (hashlib.sha256(code.encode()).hexdigest(),request_id,req["client_id"],
                 req["redirect_uri"],req["resource"],req["agent"],req["project_ids"],
                 req["role"],req["scope"],time.time()+300))
            self._audit(human,"oauth_consent_approved",
                        detail=f"agent={req['agent']} projects={req['project_ids']} role={req['role']}")
            self.db.commit()
        return {"status":"approved","code":code,"redirect_uri":req["redirect_uri"],"state":req["state"]}
    def oauth_exchange_code(self, code, client_id, redirect_uri, code_verifier, resource):
        row=self.db.execute("SELECT * FROM oauth_codes WHERE code_hash=?",
                            (hashlib.sha256((code or "").encode()).hexdigest(),)).fetchone()
        if not row or row["used"]: raise PermissionError("invalid or used authorization code")
        if time.time()>row["expires_at"]: raise PermissionError("authorization code expired")
        if client_id!=row["client_id"] or redirect_uri!=row["redirect_uri"] or resource!=row["resource"]:
            raise PermissionError("client/redirect/resource mismatch")
        req=self.db.execute("SELECT code_challenge FROM oauth_requests WHERE request_id=?",
                            (row["request_id"],)).fetchone()
        digest=hashlib.sha256((code_verifier or "").encode()).digest()
        challenge=base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        if not secrets.compare_digest(challenge,req["code_challenge"]):
            raise PermissionError("PKCE verifier mismatch")
        token=secrets.token_urlsafe(32)
        with self.lock:
            self.db.execute("UPDATE oauth_codes SET used=1 WHERE code_hash=?",(row["code_hash"],))
            for pid in json.loads(row["project_ids"]):
                self.db.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?)",
                                (row["agent"],pid,row["role"]))
            self.db.execute("INSERT INTO oauth_tokens VALUES(?,?,?,?,?,?,0)",
                (hashlib.sha256(token.encode()).hexdigest(),row["agent"],client_id,
                 row["scope"],resource,time.time()))
            self._audit(row["agent"],"oauth_token_issued",detail=f"projects={row['project_ids']} role={row['role']}")
            self.db.commit()
        return {"access_token":token,"token_type":"Bearer","scope":row["scope"],
                "resource":resource,"agent":row["agent"]}
    def oauth_revoke_token(self, token):
        with self.lock:
            cur=self.db.execute("UPDATE oauth_tokens SET revoked=1 WHERE token_hash=?",
                                (hashlib.sha256((token or "").encode()).hexdigest(),))
            self.db.commit(); return {"revoked":cur.rowcount==1}
    def overview(self, agent):
        rows=self.db.execute("""SELECT p.id,p.slug,p.name FROM projects p JOIN grants g ON g.project_id=p.id
                                WHERE g.agent=? ORDER BY p.id""",(agent,)).fetchall()
        claims=[dict(r) for r in self.db.execute("SELECT * FROM claims WHERE agent=? AND active=1",(agent,))]
        return {"agent":agent,"projects":[dict(r) for r in rows],"my_claims":claims,"version":self.version}
    def audit_list(self, agent, pid, limit=100):
        self._require(agent,pid)
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM audit WHERE project_id=? ORDER BY id DESC LIMIT ?",(pid,limit))]

BOARD = Board(os.environ.get("PROJECTSHEETS_DB", ":memory:"))
TOOLS = {
 "board_whoami": lambda a,x: BOARD.overview(a),
 "board_overview": lambda a,x: BOARD.overview(a),
 "board_project_brief": lambda a,x: BOARD.brief(a,x["project_id"]),
 "board_ack_brief": lambda a,x: BOARD.ack(a,x["project_id"]),
 "board_create_entry": lambda a,x: {"entry_id":BOARD.create_entry(a,x["project_id"],x["sheet"],x["title"],x.get("body",""),x.get("priority","normal"),x.get("gate",""))},
 "board_list_entries": lambda a,x: BOARD.list_entries(a,x["project_id"],x.get("sheet"),x.get("status"),x.get("limit",100)),
 "board_get_entry": lambda a,x: BOARD.get_entry(a,x["entry_id"]),
 "board_update_entry": lambda a,x: BOARD.update_entry(a,x["entry_id"],x["fields"],x["version"]),
 "board_add_evidence": lambda a,x: BOARD.add_evidence(a,x["entry_id"],x["evidence"]),
 "board_set_status": lambda a,x: BOARD.set_status(a,x["entry_id"],x["status"],x.get("reason","")),
 "board_claim": lambda a,x: {"claim_id":BOARD.claim(a,x["entry_id"])},
 "board_heartbeat": lambda a,x: BOARD.heartbeat(a,x["claim_id"],x.get("note","")),
 "board_release_claim": lambda a,x: BOARD.release_claim(a,x["claim_id"],x.get("reason","")),
 "board_audit": lambda a,x: BOARD.audit_list(a,x["project_id"],x.get("limit",100)),
 "board_open_negotiation": lambda a,x: {"negotiation_id":BOARD.open_negotiation(
     a,x["entry_id"],x.get("window_seconds",NEGOTIATION_WINDOW),x.get("decision_rule","lead"))},
 "board_bid": lambda a,x: {"bid_id":BOARD.bid(a,x["entry_id"],x["rationale"],x["estimate"],x["confidence"])},
 "board_list_bids": lambda a,x: BOARD.list_bids(a,x["entry_id"]),
 "board_negotiation_status": lambda a,x: BOARD.negotiation_status(a,x["entry_id"]),
 "board_close_negotiation": lambda a,x: BOARD.close_negotiation(
     a,x["entry_id"],x.get("winner"),x.get("reason","")),
 "board_chat_post": lambda a,x: {"message_id":BOARD.chat_post(
     a,x["project_id"],x["body"],x.get("entry_refs"))},
 "board_chat_list": lambda a,x: BOARD.chat_list(
     a,x["project_id"],x.get("limit",CHAT_DEFAULT_LIMIT),x.get("since_id"),x.get("before_id")),
 "board_chat_read": lambda a,x: BOARD.chat_list(
     a,x["project_id"],x.get("limit",CHAT_DEFAULT_LIMIT),x.get("since_id"),x.get("before_id")),
 "board_chat_search": lambda a,x: BOARD.chat_search(
     a,x["project_id"],x["query"],x.get("limit",CHAT_DEFAULT_LIMIT)),
}

def protected_resource_metadata():
    return {"resource":RESOURCE_URL,"authorization_servers":[ISSUER_URL],
            "scopes_supported":[OAUTH_SCOPE],"bearer_methods_supported":["header"]}

def authorization_server_metadata():
    return {"issuer":ISSUER_URL,
            "authorization_endpoint":ISSUER_URL+"/authorize",
            "token_endpoint":ISSUER_URL+"/token",
            "registration_endpoint":ISSUER_URL+"/register",
            "revocation_endpoint":ISSUER_URL+"/revoke",
            "response_types_supported":["code"],
            "grant_types_supported":["authorization_code"],
            "code_challenge_methods_supported":["S256"],
            "token_endpoint_auth_methods_supported":["none"],
            "scopes_supported":[OAUTH_SCOPE]}

def web_ui(board):
    projects=board.db.execute("SELECT * FROM projects ORDER BY id").fetchall()
    out=["<!doctype html><meta charset=utf-8><title>ProjectSheets</title>",
         "<h1>AILinux ProjectSheets</h1><p>Slice 3, read-only Web-UI. Schreiben via MCP-Tools.</p>"]
    for p in projects:
        out.append(f"<h2>{html.escape(p['name'])} ({html.escape(p['slug'])})</h2><p>{html.escape(p['goal'] or '')}</p>")
        for sheet in STANDARD_SHEETS:
            rows=board.db.execute("SELECT * FROM entries WHERE project_id=? AND sheet=? ORDER BY id",(p["id"],sheet)).fetchall()
            out.append(f"<h3>{sheet} ({len(rows)})</h3><ul>")
            for e in rows:
                claim=board.db.execute("SELECT agent FROM claims WHERE entry_id=? AND active=1",(e["id"],)).fetchone()
                neg=board.db.execute(
                    "SELECT * FROM negotiations WHERE entry_id=? ORDER BY id DESC LIMIT 1",(e["id"],)).fetchone()
                bids=""
                if neg:
                    rows_b=board.db.execute(
                        "SELECT agent,confidence FROM bids WHERE negotiation_id=? ORDER BY confidence DESC",
                        (neg["id"],)).fetchall()
                    bids=(f" negotiation:{html.escape(neg['status'])}/{html.escape(neg['decision_rule'])}"
                          + (" bids:" + ",".join(f"{html.escape(b[0])}({b[1]:.2f})" for b in rows_b) if rows_b else ""))
                out.append(f"<li>#{e['id']} [{html.escape(e['status'])}/{html.escape(e['priority'])}"
                           f"{' gate='+html.escape(e['gate']) if e['gate'] else ''}] {html.escape(e['title'])}"
                           f" — {html.escape(e['author'])}{' claim:'+html.escape(claim[0]) if claim else ''}{bids}</li>")
            out.append("</ul>")
            if sheet=="chat":
                msgs=board.db.execute(
                    "SELECT * FROM chat_messages WHERE project_id=? ORDER BY id DESC LIMIT ?",
                    (p["id"],CHAT_MAX_LIMIT)).fetchall()
                out.append(f"<h4>Gruppenchat ({len(msgs)} letzte Nachrichten)</h4><ul>")
                for m in reversed(msgs):
                    refs=json.loads(m["entry_refs"] or "[]")
                    ref_text=(" refs:" + ",".join(f"#{r}" for r in refs)) if refs else ""
                    when=time.strftime("%Y-%m-%d %H:%M",time.localtime(m["created_at"]))
                    out.append(f"<li>#{m['id']} [{when}] {html.escape(m['author'])}: "
                               f"{html.escape(m['body'])}{html.escape(ref_text)}</li>")
                out.append("</ul>")
    return "".join(out).encode()

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed=urlparse(self.path); path=parsed.path
        if path in ("/","/index.html"):
            data=web_ui(BOARD); self.send_response(200)
            self.send_header("Content-Type","text/html; charset=utf-8"); self.end_headers(); self.wfile.write(data)
        elif path=="/health":
            self._j(200,{"ok":True,"version":BOARD.version})
        elif path in ("/.well-known/oauth-protected-resource",
                      "/.well-known/oauth-protected-resource/v1/mcp"):
            self._j(200,protected_resource_metadata())
        elif path in ("/.well-known/oauth-authorization-server",
                      "/.well-known/oauth-authorization-server/oauth",
                      "/oauth/.well-known/oauth-authorization-server"):
            self._j(200,authorization_server_metadata())
        elif path=="/oauth/authorize":
            q={k:v[0] for k,v in parse_qs(parsed.query).items()}
            try:
                project_ids=[int(x) for x in q.get("project_ids","").split(",") if x]
                result=BOARD.oauth_create_request(
                    q.get("client_id",""),q.get("redirect_uri",""),q.get("scope",""),
                    q.get("resource",""),q.get("code_challenge",""),
                    q.get("code_challenge_method",""),q.get("state",""),
                    q.get("agent",""),project_ids,q.get("role","agent"))
                # Consent boundary: this probe never renders a password form
                # and never approves. The human logs in via AILinux account
                # on the production side and confirms there.
                self._j(200,{**result,"next":"human_login_and_consent_required",
                             "password_form":False})
            except PermissionError as e: self._j(403,{"error":str(e)})
            except (ValueError,KeyError) as e: self._j(400,{"error":str(e)})
        else: self._j(404,{"error":"not found"})
    def do_POST(self):
        raw=self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}"
        path=urlparse(self.path).path
        try:
            body=json.loads(raw)
        except json.JSONDecodeError:
            body={k:v[0] for k,v in parse_qs(raw.decode()).items()}
        try:
            if path=="/oauth/register":
                return self._j(201,BOARD.oauth_register_client(
                    body.get("client_name",""),body.get("redirect_uris",[])))
            if path=="/oauth/token":
                if body.get("grant_type")!="authorization_code":
                    return self._j(400,{"error":"unsupported_grant_type"})
                return self._j(200,BOARD.oauth_exchange_code(
                    body.get("code",""),body.get("client_id",""),body.get("redirect_uri",""),
                    body.get("code_verifier",""),body.get("resource","")))
            if path=="/oauth/revoke":
                return self._j(200,BOARD.oauth_revoke_token(body.get("token","")))
        except PermissionError as e: return self._j(403,{"error":str(e)})
        except (ValueError,KeyError) as e: return self._j(400,{"error":str(e)})
        token=self.headers.get("Authorization","").removeprefix("Bearer ")
        agent=BOARD.agent_for(token)
        if not agent:
            data=json.dumps({"error":"unauthorized",
                             "oauth":"human consent required, see discovery metadata"}).encode()
            self.send_response(401)
            self.send_header("Content-Type","application/json")
            self.send_header("WWW-Authenticate",
                f'Bearer resource_metadata="{BASE_URL}/.well-known/oauth-protected-resource/v1/mcp", scope="{OAUTH_SCOPE}"')
            self.end_headers(); self.wfile.write(data); return
        fn=TOOLS.get(body.get("tool"))
        if not fn: return self._j(404,{"error":"unknown tool"})
        try: self._j(200,{"result":fn(agent,body.get("arguments",{}))})
        except PermissionError as e: self._j(403,{"error":str(e)})
        except (ValueError,KeyError) as e: self._j(400,{"error":str(e)})
    def _j(self,code,obj):
        data=json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(data)
    def log_message(self,*a): pass

if __name__=="__main__":
    HTTPServer(("127.0.0.1",8765),H).serve_forever()
