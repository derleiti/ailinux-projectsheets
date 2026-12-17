#!/usr/bin/env python3
"""AILinux ProjectSheets Slice 1 Board-MVP. Stdlib only.

Persistent SQLite DB, sheet entries CRUD with status/priority/gate/evidence,
atomic single active claim per entry, heartbeat expiry, append-only audit,
minimal web UI, MCP-style tools over HTTP POST.
OAuth remains a documented stub: human consent out-of-band, agents never
see passwords. Probe tokens are opaque, not production credentials.
"""
import html, json, os, re, secrets, sqlite3, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

STANDARD_SHEETS = ["ziele","status","todo","design","implementierung","chat","folgeprompts","audit"]
STATUSES = {"offen","geclaimt","in_arbeit","blockiert","erledigt","verworfen"}
PRIORITIES = {"niedrig","normal","hoch","kritisch"}
CLAIM_TTL = 15*60
SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|password\s*[:=]\s*\S+)", re.I)

class Board:
    def __init__(self, db_path=":memory:"):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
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
        row = self.db.execute("SELECT agent FROM tokens WHERE token=?",(token,)).fetchone()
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
        return {"project":p[0],"name":p[1],"goal":p[2],"sheets":sheets,"version":self.version,
                "entry_counts":counts,"open_gates":gates}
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
        d=dict(e)
        d["claim"]=[dict(r) for r in self.db.execute("SELECT * FROM claims WHERE entry_id=? AND active=1",(eid,))]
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
        self.expire_claims()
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
}

def web_ui(board):
    projects=board.db.execute("SELECT * FROM projects ORDER BY id").fetchall()
    out=["<!doctype html><meta charset=utf-8><title>ProjectSheets</title>",
         "<h1>AILinux ProjectSheets</h1><p>Slice 1 Board-MVP, read-only Web-UI. Schreiben via MCP-Tools.</p>"]
    for p in projects:
        out.append(f"<h2>{html.escape(p['name'])} ({html.escape(p['slug'])})</h2><p>{html.escape(p['goal'] or '')}</p>")
        for sheet in STANDARD_SHEETS:
            rows=board.db.execute("SELECT * FROM entries WHERE project_id=? AND sheet=? ORDER BY id",(p["id"],sheet)).fetchall()
            out.append(f"<h3>{sheet} ({len(rows)})</h3><ul>")
            for e in rows:
                claim=board.db.execute("SELECT agent FROM claims WHERE entry_id=? AND active=1",(e["id"],)).fetchone()
                out.append(f"<li>#{e['id']} [{html.escape(e['status'])}/{html.escape(e['priority'])}"
                           f"{' gate='+html.escape(e['gate']) if e['gate'] else ''}] {html.escape(e['title'])}"
                           f" — {html.escape(e['author'])}{' claim:'+html.escape(claim[0]) if claim else ''}</li>")
            out.append("</ul>")
    return "".join(out).encode()

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if urlparse(self.path).path in ("/","/index.html"):
            data=web_ui(BOARD); self.send_response(200)
            self.send_header("Content-Type","text/html; charset=utf-8"); self.end_headers(); self.wfile.write(data)
        elif urlparse(self.path).path=="/health":
            self._j(200,{"ok":True,"version":BOARD.version})
        else: self._j(404,{"error":"not found"})
    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        token=self.headers.get("Authorization","").removeprefix("Bearer ")
        agent=BOARD.agent_for(token)
        if not agent: return self._j(401,{"error":"unauthorized","oauth":"consent required, see README"})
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
