#!/usr/bin/env python3
"""Stage 5.1 isolated task ledger. Does not execute commands, network, jobs or agents."""
import argparse
import contextlib
try:
    import fcntl
except ImportError:
    fcntl=None
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
import uuid

SCHEMA = "stage51.task/v1"
APP_ID = 0x42535131
MAX_JSON = 32768
MAX_ARTIFACT = 8 * 1024 * 1024
MAX_TASKS = 256
MAX_STORED_BYTES = 32 * 1024 * 1024
MAX_EVENTS = 512
MAX_CHECKPOINTS = 40
IDS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,87}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
MODES = {"LIVE", "OFFLINE", "MOCK"}
EXECUTORS = {"mac_agent","samedi_agent","codex","local_model","comfyui","blender"}
CODES = {"NETWORK_TIMEOUT", "HOST_OFFLINE", "NO_OBSERVATION", "REMOTE_ACTIVE", "TERMINAL_NO_RESULT",
         "EXECUTOR_EXITED", "REGISTRY_REPLAY", "ACCESS_DENIED", "QUOTA", "ARTIFACT_MISSING"}
CARD_KEYS = {"schema","task_id","parent_task_id","project","spec","idempotency_key","executor","execution_host",
             "inference_host","workspace","session_id","model","resource_requirements","verification_policy"}
TERMINAL = {"VERIFIED","REPLACED"}
INSTALL = """
CREATE TABLE tasks(
 task_id TEXT PRIMARY KEY, parent_task_id TEXT, project TEXT NOT NULL, spec TEXT NOT NULL,
 idem TEXT NOT NULL, card TEXT NOT NULL, card_sha TEXT NOT NULL,
 status TEXT NOT NULL, next_action TEXT NOT NULL, error_code TEXT,
 dispatch_id TEXT UNIQUE, execution_id TEXT, inactivity_sha TEXT,
 replacement_id TEXT, updated REAL NOT NULL, UNIQUE(project,spec,idem));
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, kind TEXT NOT NULL,
 event_key TEXT NOT NULL, payload TEXT NOT NULL, at REAL NOT NULL, UNIQUE(task_id,event_key),
 FOREIGN KEY(task_id) REFERENCES tasks(task_id));
CREATE TABLE checkpoints(task_id TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL, record TEXT NOT NULL,
 PRIMARY KEY(task_id,revision), UNIQUE(task_id,digest), FOREIGN KEY(task_id) REFERENCES tasks(task_id));
CREATE TABLE verified_results(task_id TEXT PRIMARY KEY, receipt TEXT NOT NULL, receipt_sha TEXT NOT NULL,
 digest TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, body BLOB NOT NULL,
 FOREIGN KEY(task_id) REFERENCES tasks(task_id));
CREATE TABLE memory(project TEXT NOT NULL, spec TEXT NOT NULL, task_id TEXT NOT NULL, kind TEXT NOT NULL,
 digest TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(project,spec,task_id,kind,digest),
 FOREIGN KEY(task_id) REFERENCES tasks(task_id));
"""
class Denied(ValueError):
    pass
def need(test,code):
    if not test: raise Denied(code)
def is_id(value):
    return type(value) is str and IDS.fullmatch(value) is not None and value not in {".",".."}
def sha256(value):
    return hashlib.sha256(value).hexdigest()
def is_sha(value):
    return type(value) is str and SHA.fullmatch(value) is not None
def task_id(value):
    if type(value) is not str:return False
    try:u=uuid.UUID(value)
    except ValueError:return False
    return str(u)==value and u.int!=0
def choice(v,s):
    return type(v) is str and v in s
def integer(v,lo=0,hi=2**53):
    return type(v) is int and lo<=v<=hi
def exact(o,keys,optional=()):
    return type(o) is dict and set(keys)<=o.keys()<=set(keys)|set(optional)
def pack(x):
    return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(x):
    return sha256(pack(x).encode("ascii"))
def decode(data):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"DUPLICATE_JSON_KEY")
            d[k]=v
        return d
    return json.loads(data,object_pairs_hook=pairs,parse_constant=lambda _:need(False,"NONFINITE_NUMBER"))
def secure_read(path,maximum):
    if os.name=="nt":
        from win_security import safe_read
        return safe_read(path,maximum,private=True)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        m=os.fstat(f.fileno())
        need(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_size<=maximum,"UNSAFE_OR_OVERSIZE_FILE")
        data=f.read(maximum+1)
        n=os.fstat(f.fileno())
        need(len(data)==m.st_size and (n.st_size,n.st_mtime_ns,n.st_ctime_ns)==(m.st_size,m.st_mtime_ns,m.st_ctime_ns),
             "FILE_CHANGED_DURING_READ")
        return data
def card_checked(o):
    need(exact(o,CARD_KEYS) and o["schema"]==SCHEMA,"INVALID_TASK_CARD")
    need(task_id(o["task_id"]) and (o["parent_task_id"] is None or
         task_id(o["parent_task_id"]) and o["parent_task_id"]!=o["task_id"]),"INVALID_TASK_UUID")
    need(all(is_id(o[x]) for x in ("project","spec","idempotency_key","workspace")),"INVALID_SCOPE")
    need(choice(o["executor"],EXECUTORS) and choice(o["execution_host"],{"mac","samedi","cloud"}) and
         choice(o["inference_host"],{"mac","samedi","cloud","none"}),"INVALID_EXECUTOR_ROUTE")
    e,h,i=o["executor"],o["execution_host"],o["inference_host"]
    need((e,h) not in {("mac_agent","samedi"),("mac_agent","cloud"),("samedi_agent","mac"),("samedi_agent","cloud")} and
         (e!="codex" or (h,i)==("mac","cloud")) and (e!="blender" or i=="none"),"EXECUTOR_HOST_MISMATCH")
    need(o["session_id"] is None or o["session_id"]=="new-test" or task_id(o["session_id"]),"INVALID_SESSION_ID")
    need(o["model"] is None or (type(o["model"]) is str and len(o["model"])<=100 and not set("\r\n\x00")&set(o["model"]) and
         re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/+-]*",o["model"]) and "://" not in o["model"] and
         ".." not in o["model"]),"INVALID_MODEL_LABEL")
    r=o["resource_requirements"]
    need(exact(r,{"gpu"},{"profile","vram_mib","min_free_vram_mib","ram_mib","disk_mib","gpu_mib","measured_vram_mib"})
         and type(r["gpu"]) is bool and all((is_id(v) if k=="profile" else integer(v,0,2**40))
         for k,v in r.items() if k!="gpu"),"INVALID_RESOURCE_CARD")
    p=o["verification_policy"]
    need(exact(p,{"required","mode","artifact"}) and p["required"] is True and choice(p["mode"],MODES),"INVALID_VERIFICATION_POLICY")
    a=p["artifact"]
    need(exact(a,{"name","sha256","bytes"}) and is_id(a["name"]) and is_sha(a["sha256"]) and integer(a["bytes"],1,MAX_ARTIFACT),
         "INVALID_EXPECTED_ARTIFACT")
    return o

def combined_bytes(project,spec,parent,children):
    need(is_id(project) and is_id(spec) and task_id(parent) and type(children) is list and len(children)==2,
         "AGGREGATE_REQUIRES_TWO_CHILDREN")
    for x in children:
        need(exact(x,{"task_id","executor","sha256","bytes"}) and task_id(x["task_id"]) and x["task_id"]!=parent and
             choice(x["executor"],{"samedi_agent","codex"}) and is_sha(x["sha256"]) and integer(x["bytes"],1,MAX_ARTIFACT),
             "INVALID_AGGREGATE_CHILD")
    need({x["executor"] for x in children}=={"samedi_agent","codex"} and len({x["task_id"] for x in children})==2,
         "AGGREGATE_CHILD_SCOPE_MISMATCH")
    summary={"check":"stage51-pilot-two-verified-artifacts","result":"PASS_ASSISTED",
             "source_tasks":{x["executor"]:x["task_id"] for x in children},
             "sha256":{x["executor"]:x["sha256"] for x in children},
             "mac":"coordination-and-verification"}
    return (json.dumps(summary,ensure_ascii=False,indent=2,sort_keys=True)+"\n").encode("utf-8")

class Registry:
    def __init__(self, base):
        need(fcntl is not None,"WINDOWS_LEGACY_REGISTRY_LOCK_UNVERIFIED")
        supplied=Path(base).absolute()
        self.base=supplied.parent.resolve(strict=True)/supplied.name
        need(not self.base.is_symlink(),"UNSAFE_REGISTRY_DIRECTORY")
        if not self.base.exists():self.base.mkdir(mode=0o700,exist_ok=True)
        need(self.base.is_dir() and self.base.resolve()==self.base and self.base.stat().st_uid==os.getuid() and
             not self.base.stat().st_mode & 0o022,"UNSAFE_REGISTRY_DIRECTORY")
        self.db=self.base/"stage51-registry.sqlite"
        if not self.db.exists():
            need(all(p.name=="registry-init.lock" for p in self.base.iterdir()),"STATE_DIRECTORY_NOT_ISOLATED")
        f=self.base/"registry-init.lock"
        with os.fdopen(os.open(f,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600),"rb") as fh:
            st=os.fstat(fh.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1,"UNSAFE_REGISTRY_LOCK")
            fcntl.flock(fh,fcntl.LOCK_EX)
            new=not self.db.exists()
            if new:
                fd=os.open(self.db,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
            with os.fdopen(os.open(self.db,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as dbf:
                st=os.fstat(dbf.fileno())
                need(not self.db.is_symlink() and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid()
                     and not st.st_mode & 0o077,"UNSAFE_REGISTRY_DATABASE")
            with self.conn(bootstrap=new) as db:
                if new:
                    db.executescript("BEGIN IMMEDIATE;"+INSTALL)
                    for t in ("events","checkpoints","verified_results","memory"):
                        for op in ("UPDATE","DELETE"):
                            db.execute("CREATE TRIGGER forbid_%s_%s BEFORE %s ON %s BEGIN SELECT RAISE(ABORT,'IMMUTABLE_LEDGER'); END" %
                                       (op.lower(),t,op,t))
                    db.execute("PRAGMA application_id=%d"%APP_ID)
                    db.execute("PRAGMA user_version=1")
                    db.commit()
    @contextlib.contextmanager
    def conn(self,write=False,bootstrap=False):
        db=sqlite3.connect(self.db,timeout=3)
        db.row_factory=sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            if not bootstrap:
                need(db.execute("PRAGMA application_id").fetchone()[0]==APP_ID and
                     db.execute("PRAGMA user_version").fetchone()[0]==1,"NOT_STAGE51_REGISTRY")
                if not write:db.execute("PRAGMA query_only=ON")
            if write:db.execute("BEGIN IMMEDIATE")
            with db:yield db
        finally:db.close()
    @staticmethod
    def find(db,tid):
        need(task_id(tid),"INVALID_TASK_UUID")
        r=db.execute("SELECT * FROM tasks WHERE task_id=?",(tid,)).fetchone()
        need(r is not None,"UNKNOWN_TASK")
        return r
    @staticmethod
    def add_event(db,tid,kind,payload):
        key=digest([kind,payload])
        if db.execute("SELECT 1 FROM events WHERE task_id=? AND event_key=?",(tid,key)).fetchone():return key
        need(db.execute("SELECT count(*) FROM events WHERE task_id=?",(tid,)).fetchone()[0]<MAX_EVENTS,"EVENT_CAP_REACHED")
        db.execute("INSERT INTO events(task_id,kind,event_key,payload,at) VALUES (?,?,?,?,?)",
                   (tid,kind,key,pack(payload),time.time()))
        return key
    @staticmethod
    def mem(db,r,kind,payload):
        db.execute("INSERT OR IGNORE INTO memory VALUES (?,?,?,?,?,?)",
                   (r["project"],r["spec"],r["task_id"],kind,digest(payload),pack(payload)))
    def register_in(self,db,o):
        o=card_checked(o); k=o["task_id"]; ph=digest(o)
        old=db.execute("SELECT * FROM tasks WHERE task_id=? OR (project=? AND spec=? AND idem=?)",
                       (k,o["project"],o["spec"],o["idempotency_key"])).fetchall()
        if old:
            need(len(old)==1 and old[0]["task_id"]==k and old[0]["card_sha"]==ph,"IDEMPOTENCY_CONFLICT")
            return False
        if o["parent_task_id"] is not None:
            parent=db.execute("SELECT project,spec FROM tasks WHERE task_id=?",(o["parent_task_id"],)).fetchone()
            need(parent is None or (parent["project"],parent["spec"])==(o["project"],o["spec"]),"PARENT_SCOPE_MISMATCH")
        need(db.execute("SELECT count(*) FROM tasks").fetchone()[0]<MAX_TASKS,"TASK_CAP_REACHED")
        db.execute("""INSERT INTO tasks(task_id,parent_task_id,project,spec,idem,card,card_sha,status,next_action,updated)
                  VALUES (?,?,?,?,?,?,?,'REGISTERED','PREPARE_FIRST_AUTHORIZED_DISPATCH',?)""",
                   (k,o["parent_task_id"],o["project"],o["spec"],o["idempotency_key"],pack(o),ph,time.time()))
        self.add_event(db,k,"registered",{"card_sha256":ph})
        self.mem(db,self.find(db,k),"task",{"task_id":k,"executor":o["executor"],"host":o["execution_host"],"state":"REGISTERED"})
        return True
    def register(self,o):
        with self.conn(write=True) as db:
            new=self.register_in(db,o)
        return {**self.status(o["task_id"]),"reused":not new}
    def dispatch(self,tid):
        with self.conn(write=True) as db:
            r=self.find(db,tid)
            if r["dispatch_id"] is not None:
                return {"task_id":tid,"dispatch_id":r["dispatch_id"],"status":r["status"],"may_issue_once":False,
                        "next_action":r["next_action"],"executed":False,"reused":True}
            need(r["status"]=="REGISTERED","TASK_CANNOT_BE_DISPATCHED")
            did=str(uuid.uuid4())
            db.execute("UPDATE tasks SET dispatch_id=?,status='DISPATCHED',next_action='RECONCILE_EXISTING_DISPATCH_NO_SEND',updated=? WHERE task_id=?",
                       (did,time.time(),tid))
            self.add_event(db,tid,"dispatch_committed",{"dispatch_id":did,"executed":False})
            return {"task_id":tid,"dispatch_id":did,"status":"DISPATCHED","may_issue_once":True,
                    "next_action":"HANDOFF_OR_RECONCILE_IF_INTERRUPTED","executed":False,"reused":False}
    @staticmethod
    def bound(r,o):
        c=decode(r["card"])
        need(o["task_id"]==r["task_id"] and task_id(o["dispatch_id"]) and o["dispatch_id"]==r["dispatch_id"] and
             all(o[k]==c[k] for k in ("executor","execution_host","workspace")) and o["mode"]==c["verification_policy"]["mode"],
             "TASK_DISPATCH_SCOPE_MISMATCH")
        return c
    def status(self,tid):
        with self.conn() as db:
            r=self.find(db,tid)
            c=db.execute("SELECT revision,digest,record FROM checkpoints WHERE task_id=? ORDER BY revision DESC LIMIT 1",(tid,)).fetchone()
            v=db.execute("SELECT digest,name,size,receipt_sha FROM verified_results WHERE task_id=?",(tid,)).fetchone()
            return {"task_id":r["task_id"],"parent_task_id":r["parent_task_id"],"project":r["project"],"spec":r["spec"],
                    "card_sha256":r["card_sha"],"status":r["status"],"dispatch_id":r["dispatch_id"],
                    "next_action":r["next_action"],"error_code":r["error_code"],"execution_id":r["execution_id"],
                    "inactivity_sha256":r["inactivity_sha"],"replacement_id":r["replacement_id"],
                    "checkpoint":({**dict(c),"record":decode(c["record"])} if c else None),
                    "artifact":dict(v) if v else None,"mode":decode(r["card"])["verification_policy"]["mode"]}
    def checkpoint(self,tid,o):
        need(exact(o,{"schema","task_id","dispatch_id","done","next_step","evidence_ref","artifact_sha256"}) and
             o["schema"]=="stage51.checkpoint/v1" and o["task_id"]==tid and is_id(o["next_step"]) and
             is_id(o["evidence_ref"]) and is_sha(o["artifact_sha256"]) and type(o["done"]) is list and
             len(o["done"])<=12 and all(is_id(k) for k in o["done"]) and len(set(o["done"]))==len(o["done"]) and
             o["next_step"] not in o["done"],"INVALID_CHECKPOINT")
        with self.conn(write=True) as db:
            r=self.find(db,tid); c=decode(r["card"])
            need(o["dispatch_id"]==r["dispatch_id"] and o["artifact_sha256"]==c["verification_policy"]["artifact"]["sha256"],
                 "CHECKPOINT_TASK_MISMATCH")
            d=digest(o)
            old=db.execute("SELECT revision FROM checkpoints WHERE task_id=? AND digest=?",(tid,d)).fetchone()
            if old:return {"task_id":tid,"revision":old[0],"digest":d,"reused":True}
            n=db.execute("SELECT COALESCE(max(revision),0)+1 FROM checkpoints WHERE task_id=?",(tid,)).fetchone()[0]
            need(n<=MAX_CHECKPOINTS,"CHECKPOINT_CAP_REACHED")
            db.execute("INSERT INTO checkpoints VALUES (?,?,?,?)",(tid,n,d,pack(o)))
            self.add_event(db,tid,"checkpoint",{"revision":n,"digest":d})
            self.mem(db,r,"checkpoint",{"revision":n,"digest":d,"next_step":o["next_step"]})
            return {"task_id":tid,"revision":n,"digest":d,"reused":False}
    def reconcile(self,tid,o):
        req={"schema","task_id","dispatch_id","executor","execution_host","workspace","mode","finding","code",
             "source","evidence_ref","observed_at","execution_id","result_missing"}
        need(exact(o,req) and o["schema"]=="stage51.observation/v1" and
             choice(o["finding"],{"UNKNOWN","ACTIVE","INACTIVE_CONFIRMED"}) and choice(o["code"],CODES)
             and choice(o["source"],{"operator_readonly_probe","native_executor_status_verified","fixture"})
             and is_id(o["evidence_ref"]) and integer(o["observed_at"]) and 0<=time.time()-o["observed_at"]<=300 and
             (o["execution_id"] is None or task_id(o["execution_id"])) and type(o["result_missing"]) is bool,
             "INVALID_OR_STALE_OBSERVATION")
        with self.conn(write=True) as db:
            r=self.find(db,tid);self.bound(r,o)
            need(r["status"] not in TERMINAL and r["dispatch_id"] is not None,"TASK_NOT_RECONCILABLE")
            need(o["mode"]!="LIVE" or o["source"]!="fixture","LIVE_REJECTS_FIXTURE")
            last=db.execute("SELECT payload FROM events WHERE task_id=? AND kind='observation' ORDER BY seq DESC LIMIT 1",(tid,)).fetchone()
            if last:
                prev=decode(last[0]);need(o==prev or o["observed_at"]>prev["observed_at"],"STALE_OR_CONFLICTING_OBSERVATION")
            eid=r["execution_id"]; proof=None
            find=o["finding"];status="DISPATCHED";next_action="RECONCILE_EXISTING_DISPATCH_NO_SEND"
            if find=="ACTIVE":
                need(o["source"]=="native_executor_status_verified" and task_id(o["execution_id"]) and
                     (eid is None or eid==o["execution_id"]) and not o["result_missing"],"ACTIVE_NATIVE_ID_REQUIRED")
                eid=o["execution_id"]; next_action="POLL_SAME_EXECUTION_NO_SEND"
            if find=="INACTIVE_CONFIRMED":
                need(o["source"]=="native_executor_status_verified" and task_id(eid) and eid==o["execution_id"] and
                     o["result_missing"] and o["code"] in {"TERMINAL_NO_RESULT","EXECUTOR_EXITED"},"PREVIOUS_INACTIVITY_UNPROVEN")
                status="INACTIVE_CONFIRMED"; next_action="MANUAL_REPLACEMENT_APPROVAL_REQUIRED"; proof=digest(o)
            key=self.add_event(db,tid,"observation",o)
            db.execute("UPDATE tasks SET status=?,next_action=?,error_code=?,execution_id=?,inactivity_sha=?,updated=? WHERE task_id=?",
                       (status,next_action,o["code"],eid,proof,time.time(),tid))
            self.mem(db,r,"observation",{"event_key":key,"finding":find,"code":o["code"],"next_action":next_action})
        return self.status(tid)
    def replace(self,tid,auth,new):
        need(exact(auth,{"schema","source_task_id","inactivity_sha256","approval_ref","new_task_id","new_executor","decision"}) and
             auth["schema"]=="stage51.replacement/v1" and auth["source_task_id"]==tid and
             auth["decision"]=="OWNER_APPROVED_ONE_REPLACEMENT" and is_id(auth["approval_ref"]) and
             is_sha(auth["inactivity_sha256"]),"REPLACEMENT_EXPLICIT_APPROVAL_REQUIRED")
        new=card_checked(new)
        with self.conn(write=True) as db:
            src=self.find(db,tid); c=decode(src["card"])
            need(src["status"]=="INACTIVE_CONFIRMED" and src["inactivity_sha"]==auth["inactivity_sha256"] and
                 task_id(src["execution_id"]) and src["replacement_id"] is None,"PREVIOUS_INACTIVITY_UNPROVEN")
            need(new["task_id"]==auth["new_task_id"] and new["parent_task_id"]==tid and new["executor"]==auth["new_executor"]
                 and new["executor"]!=c["executor"] and new["project"]==c["project"] and new["spec"]==c["spec"] and
                 new["verification_policy"]==c["verification_policy"] and new["session_id"] in (None,"new-test"),
                 "REPLACEMENT_SCOPE_MISMATCH")
            evidence=db.execute("SELECT payload,at FROM events WHERE task_id=? AND kind='observation' ORDER BY seq DESC LIMIT 1",(tid,)).fetchone()
            need(evidence is not None and digest(decode(evidence["payload"]))==src["inactivity_sha"] and
                 0<=time.time()-decode(evidence["payload"])["observed_at"]<=300,"PREVIOUS_INACTIVITY_STALE")
            need(self.register_in(db,new),"REPLACEMENT_ALREADY_EXISTS")
            self.add_event(db,tid,"manual_replacement_authorized",auth)
            self.mem(db,src,"replacement",{"task_id":new["task_id"],"approval_ref":auth["approval_ref"],"dispatched":False})
            db.execute("UPDATE tasks SET status='REPLACED',next_action='DO_NOT_DISPATCH_OLD_TASK',replacement_id=?,updated=? WHERE task_id=?",
                       (new["task_id"],time.time(),tid))
        return {"source":self.status(tid),"replacement":self.status(new["task_id"]),"executed":False}
    @staticmethod
    def verify_import(c,o,data):
        art=c["verification_policy"]["artifact"]
        need(len(data)==art["bytes"] and sha256(data)==art["sha256"],"ARTIFACT_BYTES_OR_SHA_MISMATCH")
        p=o["proof"]; mode=o["mode"]; executor=c["executor"]
        if mode in {"MOCK","OFFLINE"} and exact(p,{"kind","sha256","bytes"}) and p["kind"]=="fixture":
            need(p["sha256"]==art["sha256"] and type(p["bytes"]) is int and p["bytes"]==art["bytes"],"FIXTURE_HASH_MISMATCH")
            return {"proof_kind":"fixture","evidence_mode":mode,"execution_id":None}
        if executor=="samedi_agent":
            need(exact(p,{"kind","session_id","tool_call_id","terminal","ssh"},{"assisted"}) and p["kind"]=="windows_native_ssh"
                 and task_id(p["session_id"]) and is_id(p["tool_call_id"]) and p["terminal"] is True and
                 type(p.get("assisted",False)) is bool,"WINDOWS_NATIVE_PROOF_REQUIRED")
            q=p["ssh"]
            need(exact(q,{"mode","host","artifact","bytes","sha256","single_workspace_entry"},{"observed_utc"}) and
                 q["mode"]=="WINDOWS_SSH_INDEPENDENT_VERIFICATION_ONLY" and q["host"]=="SAMEDI" and
                 q["single_workspace_entry"] is True and q["artifact"]==art["name"] and q["sha256"]==art["sha256"] and
                 type(q["bytes"]) is int and q["bytes"]==art["bytes"],"WINDOWS_SSH_PROOF_MISMATCH")
            if "observed_utc" in q:
                need(type(q["observed_utc"]) is str and
                     re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",q["observed_utc"]),
                     "INVALID_PROOF_CLOCK")
            return {"proof_kind":"windows_native_ssh","evidence_mode":mode,"execution_id":p["session_id"],
                    "assisted":p.get("assisted",False)}
        if executor=="codex":
            need(exact(p,{"kind","receipt","thread_id"},{"thread_proof"}) and p["kind"]=="stage4_verify" and task_id(p["thread_id"]),
                 "STAGE4_PROOF_REQUIRED")
            q=p["receipt"]
            need(type(q) is dict,"STAGE4_RECEIPT_INVALID")
            if q.get("status")=="OK" and q.get("verification")=="PASS":
                task=q.get("task"); a=q.get("artifact")
                need(type(task) is dict and task.get("task_status")=="PASS" and task_id(task.get("task_id")) and
                     type(a) is dict and a.get("evidence")=="LIVE" and a.get("name")==art["name"],
                     "STAGE4_GATEWAY_PROOF_INVALID")
                origin=task["task_id"]
                # Gateway proof alone does not include Thread ID. Its independent companion is required.
                t=p.get("thread_proof")
                need(exact(t,{"task_id","thread_id","turn_completed","exit_code","artifact_sha256"}) and
                     t["task_id"]==origin and t["thread_id"]==p["thread_id"] and t["turn_completed"] is True and
                     type(t["exit_code"]) is int and t["exit_code"]==0 and t["artifact_sha256"]==art["sha256"],
                     "STAGE4_GATEWAY_REQUIRES_THREAD_COMPANION")
            elif q.get("status")=="PASS":
                v=q.get("result")
                a=q.get("reverified")
                need(type(v) is dict and type(a) is dict and v.get("verification")==a and
                     task_id(q.get("id")) and v.get("task_id")==q["id"] and
                     v.get("codex_thread_id")==p["thread_id"] and type(v.get("executor_exit_code")) is int and
                     v["executor_exit_code"]==0 and v.get("turn_completed") is True and not v.get("reason") and
                     v.get("spec_expected_sha256")==art["sha256"],"STAGE4_HARNESS_PROOF_INVALID")
                origin=q["id"]
            else:raise Denied("STAGE4_PROOF_NOT_PASS")
            need(a.get("sha256")==art["sha256"] and type(a.get("bytes")) is int and a["bytes"]==art["bytes"],"STAGE4_HASH_MISMATCH")
            return {"proof_kind":"stage4_verify","evidence_mode":mode,"execution_id":p["thread_id"],
                    "source_task_id":origin}
        raise Denied("LIVE_PROOF_NOT_SUPPORTED_FOR_EXECUTOR")
    def ingest(self,tid,o,data):
        req={"schema","task_id","dispatch_id","executor","execution_host","workspace","mode","evidence_ref","proof"}
        need(exact(o,req) and o["schema"]=="stage51.result/v1" and choice(o["mode"],MODES) and is_id(o["evidence_ref"])
             and type(data) is bytes and 0<len(data)<=MAX_ARTIFACT,"INVALID_RESULT_IMPORT")
        with self.conn(write=True) as db:
            r=self.find(db,tid); c=self.bound(r,o)
            check=self.verify_import(c,o,data)
            eid=check["execution_id"]
            need(r["execution_id"] is None or r["execution_id"]==eid,"NATIVE_EXECUTION_ID_MISMATCH")
            if task_id(c["session_id"]):
                need(eid==c["session_id"],"APPROVED_SESSION_ID_MISMATCH")
            art=c["verification_policy"]["artifact"]
            # Keep only verified/typed derived facts and digest, not raw receipts with absolute paths/private data.
            out={"scope":{k:c[k] for k in ("project","spec","task_id","parent_task_id","executor","execution_host","inference_host","workspace")},
                 "verification":check,"evidence_ref":o["evidence_ref"],"import_sha256":digest(o),
                 "dispatch_id":o["dispatch_id"],"artifact":art,"status":"VERIFIED","dispatched_by_registry":False}
            d=digest(out)
            if r["status"]=="VERIFIED":
                prev=db.execute("SELECT receipt_sha,digest FROM verified_results WHERE task_id=?",(tid,)).fetchone()
                need(prev is not None and prev["receipt_sha"]==d and prev["digest"]==art["sha256"],"IMMUTABLE_RESULT_CONFLICT")
                return {**out,"reused":True,"receipt_sha256":d}
            need(r["status"] in {"DISPATCHED","INACTIVE_CONFIRMED"},"TASK_NOT_ACCEPTING_RESULT")
            need(db.execute("SELECT COALESCE(sum(size),0) FROM verified_results").fetchone()[0]+len(data)<=MAX_STORED_BYTES,
                 "ARTIFACT_STORE_CAP_REACHED")
            if eid is not None:
                need(not db.execute("SELECT 1 FROM tasks WHERE execution_id=? AND task_id<>? AND status='VERIFIED'",(eid,tid)).fetchone(),
                     "NATIVE_EXECUTION_ALREADY_VERIFIED_FOR_ANOTHER_TASK")
            db.execute("INSERT INTO verified_results VALUES (?,?,?,?,?,?,?)",
                       (tid,pack(out),d,art["sha256"],art["name"],art["bytes"],data))
            db.execute("UPDATE tasks SET status='VERIFIED',next_action='REUSE_VERIFIED_RESULT_NO_SEND',execution_id=?,updated=? WHERE task_id=?",
                       (eid,time.time(),tid))
            self.add_event(db,tid,"artifact_verified",{"receipt_sha256":d,"sha256":art["sha256"],"mode":o["mode"]})
            self.mem(db,r,"success",{"receipt_sha256":d,"source":check["proof_kind"],"mode":o["mode"]})
            self.mem(db,r,"artifact",art)
            return {**out,"reused":False,"receipt_sha256":d}
    def finalize(self,tid,o):
        need(exact(o,{"schema","task_id","dispatch_id","children"}) and o["schema"]=="stage51.aggregate/v1" and
             o["task_id"]==tid and task_id(o["dispatch_id"]),"INVALID_AGGREGATE_RECORD")
        with self.conn(write=True) as db:
            r=self.find(db,tid); c=decode(r["card"]);expect=c["verification_policy"]
            need((c["executor"],c["execution_host"],c["inference_host"])==("mac_agent","mac","none") and
                 r["dispatch_id"]==o["dispatch_id"] and r["status"] in {"DISPATCHED","VERIFIED"},"AGGREGATE_PARENT_NOT_ADMITTED")
            data=combined_bytes(c["project"],c["spec"],tid,o["children"])
            report=decode(data); art=expect["artifact"]; children=sorted(o["children"],key=lambda x:x["executor"])
            need(len(data)==art["bytes"] and sha256(data)==art["sha256"],"AGGREGATE_PARENT_HASH_MISMATCH")
            actual=db.execute("SELECT * FROM tasks WHERE parent_task_id=? LIMIT 3",(tid,)).fetchall()
            need(len(actual)==2 and {x["task_id"] for x in actual}=={x["task_id"] for x in children},
                 "AGGREGATE_EXACT_CHILDREN_MISMATCH")
            links=[]
            for x in children:
                child=self.find(db,x["task_id"]); card=decode(child["card"]); cp=card["verification_policy"]
                v=db.execute("SELECT * FROM verified_results WHERE task_id=?",(x["task_id"],)).fetchone()
                need(child["status"]=="VERIFIED" and child["parent_task_id"]==tid and
                     (child["project"],child["spec"])==(r["project"],r["spec"]) and card["executor"]==x["executor"] and
                     cp["mode"]==expect["mode"] and v is not None and
                     (v["digest"],v["size"],v["name"])==(x["sha256"],x["bytes"],cp["artifact"]["name"]) and
                     (v["digest"],v["size"])==(cp["artifact"]["sha256"],cp["artifact"]["bytes"]) and len(v["body"])==v["size"] and
                     sha256(v["body"])==v["digest"] and sha256(v["receipt"].encode("ascii"))==v["receipt_sha"],
                     "AGGREGATE_CHILD_NOT_INDEPENDENTLY_VERIFIED")
                if expect["mode"]=="LIVE":
                    p=decode(v["receipt"]).get("verification",{})
                    kind={"samedi_agent":"windows_native_ssh","codex":"stage4_verify"}[x["executor"]]
                    need(p.get("proof_kind")==kind and p.get("evidence_mode")=="LIVE","AGGREGATE_REQUIRES_LIVE_CHILD_PROOF")
                links.append({"task_id":x["task_id"],"receipt_sha256":v["receipt_sha"]})
            out={"scope":{k:c[k] for k in ("project","spec","task_id","parent_task_id","executor","execution_host","inference_host","workspace")},
                 "verification":{"proof_kind":"deterministic_local_aggregate","evidence_mode":expect["mode"],
                                 "children":links,"mac_model_invoked":False},
                 "dispatch_id":o["dispatch_id"],"artifact":art,"status":"VERIFIED","dispatched_by_registry":False}
            d=digest(out)
            if r["status"]=="VERIFIED":
                prev=db.execute("SELECT receipt_sha,digest FROM verified_results WHERE task_id=?",(tid,)).fetchone()
                need(prev is not None and prev["receipt_sha"]==d and prev["digest"]==art["sha256"],"IMMUTABLE_RESULT_CONFLICT")
                return {**out,"report":report,"reused":True,"receipt_sha256":d}
            need(db.execute("SELECT COALESCE(sum(size),0) FROM verified_results").fetchone()[0]+len(data)<=MAX_STORED_BYTES,
                 "ARTIFACT_STORE_CAP_REACHED")
            db.execute("INSERT INTO verified_results VALUES (?,?,?,?,?,?,?)",(tid,pack(out),d,art["sha256"],art["name"],art["bytes"],data))
            db.execute("UPDATE tasks SET status='VERIFIED',next_action='REUSE_VERIFIED_RESULT_NO_SEND',updated=? WHERE task_id=?",
                       (time.time(),tid))
            self.add_event(db,tid,"aggregate_verified",{"receipt_sha256":d,"children":links,"mode":expect["mode"]})
            self.mem(db,r,"success",{"receipt_sha256":d,"source":"deterministic_local_aggregate","mode":expect["mode"]})
            self.mem(db,r,"artifact",art)
            return {**out,"report":report,"reused":False,"receipt_sha256":d}
    def verify(self,tid):
        with self.conn() as db:
            r=self.find(db,tid)
            need(r["status"]=="VERIFIED","NO_VERIFIED_ARTIFACT")
            v=db.execute("SELECT * FROM verified_results WHERE task_id=?",(tid,)).fetchone()
            expect=decode(r["card"])["verification_policy"]
            need(v is not None and len(v["body"])==v["size"]==expect["artifact"]["bytes"] and
                 sha256(v["body"])==v["digest"]==expect["artifact"]["sha256"] and
                 v["name"]==expect["artifact"]["name"] and sha256(v["receipt"].encode("ascii"))==v["receipt_sha"],
                 "STORED_ARTIFACT_VERIFICATION_FAILED")
            return {"task_id":tid,"status":"VERIFIED","mode":expect["mode"],"name":v["name"],
                    "bytes":v["size"],"sha256":v["digest"],"receipt_sha256":v["receipt_sha"],"executed":False}
    def memory(self,project,spec,limit=20):
        need(is_id(project) and is_id(spec) and integer(limit,1,50),"INVALID_MEMORY_SCOPE")
        with self.conn() as db:
            rows=db.execute("""SELECT task_id,kind,digest,body FROM memory WHERE project=? AND spec=? ORDER BY rowid DESC LIMIT ?""",
                            (project,spec,limit)).fetchall()
            need(all(sha256(r["body"].encode("ascii"))==r["digest"] for r in rows),"MEMORY_INTEGRITY_ERROR")
            return {"project":project,"spec":spec,"records":[{**dict(r),"body":decode(r["body"])} for r in rows]}

def main(argv=None):
    cmd=argparse.ArgumentParser(description=__doc__)
    cmd.add_argument("--state",required=True,type=Path,help="new private isolated local Stage 5.1 state directory")
    sub=cmd.add_subparsers(dest="action",required=True)
    s=sub.add_parser("register");s.add_argument("card",type=Path)
    for act in ("status","dispatch","verify","checkpoint","reconcile","ingest","replace","finalize"):
        s=sub.add_parser(act);s.add_argument("task_id")
        if act in ("checkpoint","reconcile","ingest","replace","finalize"):s.add_argument("record",type=Path)
        if act=="ingest":s.add_argument("artifact",type=Path)
        if act=="replace":s.add_argument("new_card",type=Path)
    s=sub.add_parser("memory");s.add_argument("project");s.add_argument("spec");s.add_argument("--limit",type=int,default=20)
    a=cmd.parse_args(argv)
    try:
        # Validate/limit all imported files before touching the ledger.
        record=decode(secure_read(a.card,MAX_JSON)) if a.action=="register" else (
               decode(secure_read(a.record,MAX_JSON)) if hasattr(a,"record") else None)
        second=secure_read(a.artifact,MAX_ARTIFACT) if a.action=="ingest" else (
               decode(secure_read(a.new_card,MAX_JSON)) if a.action=="replace" else None)
        r=Registry(a.state)
        if a.action=="memory":result=r.memory(a.project,a.spec,a.limit)
        elif a.action=="register":result=r.register(record)
        elif a.action in {"ingest","replace"}:result=getattr(r,a.action)(a.task_id,record,second)
        elif hasattr(a,"record"):result=getattr(r,a.action)(a.task_id,record)
        else:result=getattr(r,a.action)(a.task_id)
        err=0
    except (Denied,sqlite3.Error,OSError,ValueError,TypeError,KeyError,RecursionError) as e:
        result={"status":"BLOCKED","reason":str(e) if type(e) is Denied else "INVALID_OR_UNAVAILABLE_LOCAL_EVIDENCE",
                "executed":False}
        err=2
    print(json.dumps(result,sort_keys=True,indent=2,allow_nan=False))
    return err
if __name__=="__main__":
    sys.exit(main())
