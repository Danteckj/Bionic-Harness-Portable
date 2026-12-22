#!/usr/bin/env python3
"""Stage 5.1 typed dispatch plans + the accepted shared SAMEDI GPU lease.

Routing alone does not run a task, change a model, transfer data, or invoke a shell.
The local coordinator owns approval, the task registry, and all dispatch decisions.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from uuid import UUID

from stage4_resources import Denied, ResourceManager, Snapshot, collect_snapshot, owner_hash

ROOT = Path(__file__).resolve().parent
# Permanent Stage6 ledger is dedicated; earlier ledgers stay archived, never active in parallel.
SHARED_LEDGER = ROOT / "state" / "resources.sqlite"
LANE = "samedi-rtx5080"
BASE = {"execution_host", "inference_host", "executor", "model", "workspace",
        "session_id", "task_id", "parent_task_id", "resource_requirements", "verification_policy"}
REGISTRY = {"schema", "project", "spec", "idempotency_key"}
SERVICES = {
    "mac_agent": {("mac", "mac"), ("mac", "samedi"), ("mac", "none")},
    "samedi_agent": {("samedi", "mac"), ("samedi", "samedi")},
    "codex": {("mac", "cloud")},
    "local_model": {("mac", "mac"), ("samedi", "samedi")},
    "comfyui": {("samedi", "none"), ("samedi", "samedi")},
    "blender": {("samedi", "none"), ("mac", "none")},
}
HANDOFF = {
    "mac_agent": "existing_bionic_mac_session",
    "samedi_agent": "standalone_bionic_windows_session",
    "codex": "existing_typed_codex_adapter",
    "local_model": "existing_local_provider",
    "comfyui": "existing_typed_workflow",
    "blender": "existing_isolated_blender_runner",
}
BLOCKING_STATES = {"QUEUED", "LEASED", "RUNNING", "AWAIT_RECONCILE", "CANCEL_REQUESTED", "OOM_PENDING"}
TERMINAL_STATES = {"CANCELLED", "EXECUTOR_EXITED", "OOM"}
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\Z")
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9/_.:+@-]{0,190}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
ARTIFACT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\Z")
REG_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,120}\Z")
MODES = {"LIVE", "OFFLINE", "MOCK"}
SECRET = re.compile(r"(?i)sk-[a-zA-Z0-9_-]{8,}|gh[pousr]_[a-zA-Z0-9]{8,}|github_pat_|xox[baprs]-")


def _match(pattern, value):
    return type(value) is str and bool(pattern.fullmatch(value)) and not SECRET.search(value)


def _uuid(value):
    try:
        return type(value) is str and UUID(value).int != 0 and str(UUID(value)) == value
    except ValueError:
        return False


def _digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()


def _blocked(reason, task_id=None):
    return {"status":"BLOCKED", "reason":reason, "task_id":task_id,
            "dispatch_allowed":False, "manual_barrier":True}


def route_task(task: dict) -> dict:
    """Validate an explicit task card. Returns only a deterministic handoff proposal."""
    if type(task) is not dict:
        return _blocked("INVALID_TASK_TYPE")
    ident=task.get("task_id")
    if not _uuid(ident):
        return _blocked("INVALID_TASK_ID")
    if not BASE.issubset(task) or not set(task)<=BASE|REGISTRY:
        return _blocked("TASK_SCHEMA",ident)
    extra=set(task)&REGISTRY
    if extra and (extra!=REGISTRY or task["schema"]!="stage51.task/v1" or not
                  all(_match(REG_ID,task[k]) for k in ("project","spec","idempotency_key"))):
        return _blocked("REGISTRY_SCOPE_SCHEMA",ident)
    parent=task["parent_task_id"]
    session=task["session_id"]
    if (parent is not None and (not _uuid(parent) or parent==ident)) or (session is not None and not _uuid(session)):
        return _blocked("INVALID_SESSION_OR_PARENT",ident)
    if not _match(ID,task["workspace"]):
        return _blocked("INVALID_WORKSPACE_ID",ident)
    executor,execution,inference=task["executor"],task["execution_host"],task["inference_host"]
    if not (all(type(v) is str for v in (executor,execution,inference)) and executor in SERVICES and
            (execution,inference) in SERVICES[executor]):
        return _blocked("UNSUPPORTED_HOST_COMBINATION",ident)
    model=task["model"]
    coordinator=executor=="mac_agent" and inference=="none"
    if coordinator and (parent is not None or model is not None or session is not None):
        return _blocked("MAC_COORDINATOR_PARENT_ONLY",ident)
    if model is not None and (not _match(MODEL,model) or ".." in model.split("/") or "//" in model or "://" in model):
        return _blocked("INVALID_MODEL_ID",ident)
    if (inference!="none" and model is None) or (executor=="blender" and model is not None):
        return _blocked("MODEL_HOST_MISMATCH",ident)
    r=task["resource_requirements"]
    if not (type(r) is dict and "gpu" in r and set(r)<={"gpu","profile","vram_mib","ram_mib"} and
            type(r["gpu"]) is bool):
        return _blocked("INVALID_RESOURCE_REQUIREMENTS",ident)
    if ("profile" in r and not _match(ID,r["profile"])) or any(
        type(r[k]) is not int or not 0<r[k]<=1048576 for k in ("vram_mib","ram_mib") if k in r
    ):
        return _blocked("INVALID_RESOURCE_REQUIREMENTS",ident)
    need_gpu=(inference=="samedi" or (execution=="samedi" and executor in {"comfyui","blender"}))
    if need_gpu and (not r["gpu"] or "profile" not in r):
        return _blocked("SAMEDI_GPU_PROFILE_REQUIRED",ident)
    if not need_gpu and (r["gpu"] or "vram_mib" in r):
        return _blocked("UNSUPPORTED_GPU_SCOPE",ident)
    p=task["verification_policy"]
    if not (type(p) is dict and set(p)=={"required","mode","artifact"} and
            p["required"] is True and type(p["mode"]) is str and p["mode"] in MODES):
        return _blocked("INVALID_VERIFICATION_POLICY",ident)
    a=p["artifact"]
    if not (type(a) is dict and set(a)=={"name","sha256","bytes"} and _match(ARTIFACT,a["name"]) and
            _match(HASH,a["sha256"]) and type(a["bytes"]) is int and 0<a["bytes"]<=67108864):
        return _blocked("INVALID_ARTIFACT_CONTRACT",ident)
    out={**task,"resource_requirements":dict(r),"verification_policy":{**p,"artifact":dict(a)}}
    return {"status":"MANUAL_REQUIRED","reason":"EXPLICIT_DISPATCH_BARRIER","task_id":ident,
            "route":out,"route_sha256":_digest(out),"registerable":bool(extra),
            "handoff":"local_mac_coordinator" if coordinator else HANDOFF[executor],"manual_barrier":True,"dispatch_allowed":False,
            "gpu_gate":{"required":need_gpu,"lane":LANE if need_gpu else None,
                        "lease_key":ident if need_gpu else None,"profile":r["profile"] if need_gpu else None}}


class SharedGpuLease:
    """Bridge to the ONE accepted resource manager; owns no executor or model lifecycle.

    approved_task_id+approved_route_sha256 are supplied by the coordinator after
    explicit operator consent; they are not taken from task/model fields. The
    returned RUNNING only binds a supervisor; it never creates a remote task.
    """
    def __init__(self,task:dict,manager:ResourceManager):
        decision=route_task(task)
        if decision["status"]!="MANUAL_REQUIRED" or not decision["gpu_gate"]["required"]:
            raise Denied("NO_GPU_ROUTE")
        if type(manager) is not ResourceManager:
            raise Denied("TRUSTED_RESOURCE_MANAGER_REQUIRED")
        self.decision=decision
        self.manager=manager
        self.key=decision["task_id"]
        self.profile=decision["gpu_gate"]["profile"]
        if manager.source=="LIVE":
            if Path(manager.path).resolve()!=SHARED_LEDGER or not secure_path(SHARED_LEDGER):
                raise Denied("NOT_SHARED_LIVE_LEDGER")
            if not decision["registerable"] or decision["route"]["verification_policy"]["mode"]!="LIVE":
                raise Denied("LIVE_TASK_POLICY_REQUIRED")
        elif decision["route"]["verification_policy"]["mode"]=="LIVE":
            raise Denied("CANNOT_BIND_LIVE_TASK_TO_OFFLINE_LEASE")

    def _approve(self,approved_task_id,approved_route_sha256):
        if approved_task_id!=self.key or approved_route_sha256!=self.decision["route_sha256"]:
            raise Denied("MANUAL_ROUTE_APPROVAL_REQUIRED")

    def _binding(self,owner,*,create=False):
        receipt=(self.decision["route_sha256"],owner_hash(owner))
        with self.manager.tx() as c:
            if create:
                c.execute('CREATE TABLE IF NOT EXISTS stage51_route_bindings('
                          'task_id TEXT PRIMARY KEY, route_hash TEXT NOT NULL, owner_hash TEXT NOT NULL)')
            row=c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stage51_route_bindings'").fetchone()
            if row is None:raise Denied("NO_GPU_ROUTE_BINDING")
            prior=c.execute("SELECT route_hash,owner_hash FROM stage51_route_bindings WHERE task_id=?",(self.key,)).fetchone()
            if prior is not None:
                if prior!=receipt:raise Denied("GPU_ROUTE_BINDING_CONFLICT")
                return
            if not create:raise Denied("NO_GPU_ROUTE_BINDING")
            if c.execute("SELECT 1 FROM queue WHERE k=?",(self.key,)).fetchone():
                raise Denied("UNBOUND_EXISTING_GPU_TASK")
            c.execute("INSERT INTO stage51_route_bindings VALUES(?,?,?)",(self.key,*receipt))

    def acquire(self,owner,*,approved_task_id=None,approved_route_sha256=None,snapshot=None):
        self._approve(approved_task_id,approved_route_sha256)
        if (self.manager.source=="LIVE" and snapshot is not None) or (
            self.manager.source=="OFFLINE" and (type(snapshot) is not Snapshot or snapshot.source!="OFFLINE")
        ):
            raise Denied("INVALID_GUARD_OBSERVATION")
        self._binding(owner,create=True)
        self.manager.enqueue(self.key,self.profile,owner)
        result=self.manager.acquire(self.key,owner,snapshot)
        return {**result,"task_id":self.key,"lane":LANE,"dispatch_allowed":False}

    def start(self,owner,supervisor_pid,*,approved_task_id=None,approved_route_sha256=None,snapshot=None):
        self._approve(approved_task_id,approved_route_sha256)
        self._binding(owner)
        state=self.manager.start(self.key,owner,supervisor_pid,snapshot)
        return {"state":state,"task_id":self.key,"lane":LANE,
                "dispatch_allowed":False,"remote_task_started":False}

    def finish(self,owner,*,snapshot=None):
        self._binding(owner)
        return {**self.manager.reconcile(self.key,owner,snapshot),"task_id":self.key,"lane":LANE,
                "artifact_verified":False,"dispatch_allowed":False}

    def cancel(self,owner):
        self._binding(owner)
        return {"state":self.manager.cancel(self.key,owner),"task_id":self.key,"dispatch_allowed":False}


def secure_path(path):
    try:
        s=path.lstat()
        return (stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and
                not s.st_mode&0o022 and path.absolute()==path.resolve(strict=True))
    except OSError:
        return False


def _read_lane(path,mode,key):
    if not secure_path(path):
        return "MISSING_OR_UNSAFE_QUEUE"
    conn=None
    try:
        with path.open("rb") as f:header=f.read(20)
        # No SQLite-created shared-memory/WAL file as a side effect of observation.
        if header[:16]!=b"SQLite format 3\0" or header[18:20]!=b"\x01\x01":
            return "UNSUPPORTED_READONLY_JOURNAL"
        conn=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=0)
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("BEGIN")
        if conn.execute("SELECT v FROM meta WHERE k='source'").fetchone()!=(mode,):
            return "QUEUE_SCOPE_MISMATCH"
        states={row[0] for row in conn.execute("SELECT DISTINCT state FROM queue")}
        if not states<=BLOCKING_STATES|TERMINAL_STATES:return "UNRECOGNIZED_QUEUE_STATE"
        if conn.execute("SELECT 1 FROM queue WHERE k=?",(key,)).fetchone():
            return "TASK_ALREADY_REGISTERED_IN_GPU_QUEUE"
        if states&BLOCKING_STATES:
            return "SHARED_GPU_QUEUE_BUSY"
        return "QUEUE_OBSERVED_EMPTY_NOT_A_LEASE"
    except (OSError,ValueError,sqlite3.Error):
        return "QUEUE_OBSERVATION_UNAVAILABLE"
    finally:
        if conn is not None:conn.close()


def inspect_shared_gpu(task,*,mode="LIVE",snapshot=None,ledger=None):
    """Read-only preflight. Unknown or absent state never yields a dispatch receipt."""
    d=route_task(task)
    if d["status"]=="BLOCKED":
        return d
    if not d["gpu_gate"]["required"]:
        return {"status":"NOT_REQUIRED","task_id":d["task_id"],"dispatch_allowed":False}
    valid=(mode=="LIVE" and snapshot is None and ledger is None) or (
        mode=="OFFLINE" and type(snapshot) is Snapshot and snapshot.source=="OFFLINE" and
        ledger is not None and Path(ledger).resolve()!=SHARED_LEDGER)
    if not valid:
        return _blocked("INVALID_PREFLIGHT_SOURCE",d["task_id"])
    path=SHARED_LEDGER if mode=="LIVE" else Path(ledger).absolute()
    s=collect_snapshot() if mode=="LIVE" else snapshot
    blockers=s.blockers()
    if s.source!=mode:blockers.append("SNAPSHOT_SOURCE_MISMATCH")
    q=_read_lane(path,mode,d["task_id"])
    return {"status":"BLOCKED" if blockers or q!="QUEUE_OBSERVED_EMPTY_NOT_A_LEASE" else "OBSERVED_ONLY",
            "mode":mode,"task_id":d["task_id"],"lane":LANE,"reason":q,
            "resource_blockers":blockers,"observation_sha256":s.evidence(),
            "worker_observed":s.host=="SAMEDI" and not s.problem and (s.source!="LIVE" or (s.profile_sha is not None and s.device==s.expected_gpu_uuid and s.gpu_name==s.expected_gpu_name)),"vram_free_mib":s.vram_free_mib,
            "comfy_running":s.comfy_running,"comfy_pending":s.comfy_pending,"model_mutation_allowed":False,
            "dispatch_allowed":False,"manual_barrier":True}


def load_card(path):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d:raise ValueError("duplicate key")
            d[k]=v
        return d
    fd=os.open(path,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY)
    with os.fdopen(fd,"rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):raise ValueError("not a file")
        data=f.read(16385)
    if len(data)>16384:raise ValueError("card too large")
    return json.loads(data,object_pairs_hook=pairs)


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("operation",choices=["route","gpu-preflight"])
    ap.add_argument("card",type=Path)
    args=ap.parse_args(argv)
    try:
        task=load_card(args.card)
        out=route_task(task) if args.operation=="route" else inspect_shared_gpu(task)
    except (OSError,ValueError,TypeError):
        out=_blocked("TASK_CARD_UNREADABLE")
    print(json.dumps(out,ensure_ascii=False,sort_keys=True))
    return 2 if out["status"]=="BLOCKED" else 0


if __name__=="__main__":
    raise SystemExit(main())
