#!/usr/bin/env python3
"""ProjectSheets Slice 0 probe: project creation, sheets, isolation, brief/ack.
Stdlib only. OAuth is a documented stub: consent is granted by the human
owner out-of-band; agents never see passwords. Tokens here are opaque
in-memory probe tokens, not production credentials."""
import json, secrets, sqlite3, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

STANDARD_SHEETS = ["ziele","status","todo","design","implementierung","chat","folgeprompts","audit"]

class Board:
    def __init__(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript("""
        CREATE TABLE projects(id INTEGER PRIMARY KEY, slug TEXT UNIQUE, name TEXT, goal TEXT, owner TEXT);
        CREATE TABLE sheets(project_id INT, name TEXT, UNIQUE(project_id,name));
        CREATE TABLE grants(agent TEXT, project_id INT, role TEXT, UNIQUE(agent,project_id));
        CREATE TABLE tokens(token TEXT PRIMARY KEY, agent TEXT);
        CREATE TABLE acks(agent TEXT, project_id INT, version INT, PRIMARY KEY(agent,project_id));
        CREATE TABLE entries(id INTEGER PRIMARY KEY, project_id INT, sheet TEXT, title TEXT, body TEXT, author TEXT);
        """)
        self.version = 0
    def create_project(self, slug, name, goal, owner):
        with self.lock:
            cur = self.db.execute("INSERT INTO projects(slug,name,goal,owner) VALUES(?,?,?,?)",(slug,name,goal,owner))
            pid = cur.lastrowid
            for s in STANDARD_SHEETS:
                self.db.execute("INSERT INTO sheets VALUES(?,?)",(pid,s))
            self.db.execute("INSERT INTO grants VALUES(?,?,?)",(owner,pid,"owner"))
            self.db.commit(); self.version += 1
            return pid
    def grant(self, agent, pid, role="agent"):
        # Consent stub: only called by owner after human consent screen.
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?)",(agent,pid,role))
            token = secrets.token_urlsafe(24)
            self.db.execute("INSERT INTO tokens VALUES(?,?)",(token,agent))
            self.db.commit(); return token
    def agent_for(self, token):
        row = self.db.execute("SELECT agent FROM tokens WHERE token=?",(token,)).fetchone()
        return row[0] if row else None
    def can_read(self, agent, pid):
        return self.db.execute("SELECT 1 FROM grants WHERE agent=? AND project_id=?",(agent,pid)).fetchone() is not None
    def brief(self, agent, pid):
        if not self.can_read(agent,pid): raise PermissionError("project isolation: no grant")
        p = self.db.execute("SELECT slug,name,goal FROM projects WHERE id=?",(pid,)).fetchone()
        sheets = [r[0] for r in self.db.execute("SELECT name FROM sheets WHERE project_id=? ORDER BY name",(pid,))]
        return {"project":p[0],"name":p[1],"goal":p[2],"sheets":sheets,"version":self.version}
    def ack(self, agent, pid):
        if not self.can_read(agent,pid): raise PermissionError("project isolation: no grant")
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO acks VALUES(?,?,?)",(agent,pid,self.version)); self.db.commit()
        return {"acked_version":self.version}
    def write_entry(self, agent, pid, sheet, title, body):
        if not self.can_read(agent,pid): raise PermissionError("project isolation: no grant")
        ack = self.db.execute("SELECT version FROM acks WHERE agent=? AND project_id=?",(agent,pid)).fetchone()
        if not ack or ack[0] < self.version: raise PermissionError("brief not acked: read board_project_brief first")
        with self.lock:
            cur=self.db.execute("INSERT INTO entries(project_id,sheet,title,body,author) VALUES(?,?,?,?,?)",(pid,sheet,title,body,agent))
            self.db.commit(); return cur.lastrowid

BOARD = Board()
TOOLS = {
 "board_whoami": lambda a,args: {"agent":a},
 "board_project_brief": lambda a,args: BOARD.brief(a,args["project_id"]),
 "board_ack_brief": lambda a,args: BOARD.ack(a,args["project_id"]),
}

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        token=self.headers.get("Authorization","").removeprefix("Bearer ")
        agent=BOARD.agent_for(token)
        if not agent: return self._j(401,{"error":"unauthorized","oauth":"consent required, see README"})
        fn=TOOLS.get(body.get("tool"))
        if not fn: return self._j(404,{"error":"unknown tool"})
        try: self._j(200,fn(agent,body.get("arguments",{})))
        except PermissionError as e: self._j(403,{"error":str(e)})
    def _j(self,code,obj):
        data=json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(data)
    def log_message(self,*a): pass

if __name__=="__main__":
    HTTPServer(("127.0.0.1",8765),H).serve_forever()
