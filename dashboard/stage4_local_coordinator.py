#!/usr/bin/env python3
"""Verify one already completed, owned Stage 4 pilot; never submit or dispatch."""
import contextlib
import fcntl
import json
import math
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import stat
import sys
import time
from types import SimpleNamespace

from gateway import PILOT_HASH, Stage4, Denied as GatewayDenied, decode, fixture, safe_record
from harness import atom, valid_id
from stage4_memory import ProjectMemory, Scope
from stage4_recovery import stable_digest
from stage4_router import Executor, Snapshot, TaskSpec, route

ROOT=Path(__file__).resolve().parent
PROJECT="bionic-stage4"
SPEC="stage4-mcp-synthetic-v1"
TASK="11111111-1111-4111-8111-111111111102"
CAPABILITY="verify_completed_pilot"
CARD={"action":CAPABILITY,"project":PROJECT,"spec":SPEC,"task_id":TASK}
SCOPE=Scope(PROJECT,SPEC,TASK)
ADMISSION="mac-local-verifier"
POLICY={"goal":"Reverify the completed Stage 4 synthetic MCP task",
        "summary":"Exactly one owned task and one immutable pilot specification",
        "constraints":"Local read-only task and artifact; no dispatch, cloud export, model load or GPU reservation"}
REFERENCE="stage4-mcp:"+TASK
READ_BUDGET=1024*1024
MIN_DISK=8*1024*1024
TRACE_FILE="verified-pilot.json"

class Stop(ValueError):
    pass
def require(test,reason):
    if not test:raise Stop(reason)
def card_value(card):
    require(type(card) is dict and card==CARD,"CARD_OUTSIDE_APPROVED_CAPABILITY")
    return SCOPE
def owned_directory(p):
    require(p.is_dir() and p.absolute()==p.resolve() and p.stat().st_uid==os.getuid() and
            not p.stat().st_mode & 0o022,"UNSAFE_LOCAL_DIRECTORY")
    return p
def owned_file(p):
    f=os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb")
    st=os.fstat(f.fileno())
    if not (stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid() and not st.st_mode & 0o022):
        f.close()
        raise Stop("UNSAFE_LOCAL_FILE")
    return f
def header_sqlite(p):
    with owned_file(p) as f:
        hdr=f.read(20)
    require(hdr[:16]==b"SQLite format 3\0" and hdr[18:20]==b"\x01\x01","REGISTRY_READ_ONLY_UNAVAILABLE")
def receipt(state,spec):
    owned_directory(state)
    p=state/"registry.sqlite"
    header_sqlite(p)
    db=sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=1,check_same_thread=True)
    try:
        db.execute("PRAGMA query_only=ON")
        row=db.execute("""SELECT id,key,status,updated, CASE WHEN length(result)<=32768 THEN result END
                          FROM jobs WHERE id=? AND key=? AND spec_hash=? LIMIT 1""",(TASK,SPEC,PILOT_HASH)).fetchone()
    finally:
        db.close()
    require(row is not None,"OWNED_RECEIPT_NOT_FOUND")
    require(row[2]=="PASS" and row[1]==spec["key"] and row[4] is not None and
            type(row[3]) in (int,float) and math.isfinite(row[3]) and 0<row[3]<=time.time()+1,"OWNED_RECEIPT_NOT_COMPLETED")
    out=decode(row[4])
    require(type(out) is dict and out.get("task_id")==TASK and valid_id(out.get("codex_thread_id")) and
            out.get("turn_completed") is True and type(out.get("executor_exit_code")) is int and
            out.get("executor_exit_code")==0,"OWNED_RECEIPT_UNVERIFIED")
    return dict(id=row[0],key=row[1],status=row[2],updated=row[3],result=out)
def local_route(store):
    require(platform.system()=="Darwin","CONTROLLER_MAC_UNAVAILABLE")
    free=shutil.disk_usage(store).free
    stamp=time.time()
    require(free>=MIN_DISK,"LOCAL_EVIDENCE_DISK_LOW")
    candidate=Executor(ADMISSION,"mac-checker","verifier","mac","local","ready",stamp,("verify",))
    task=TaskSpec(PROJECT,TASK,"verify","agent","synthetic","internal",producer_group="codex-producer")
    d=route(task,Snapshot((candidate,),stamp),now=time.time())
    require(d.status=="PLAN" and d.executor_id==ADMISSION and not d.needs_gpu_admission,"LOCAL_VERIFIER_NOT_ADMITTED")
    return {"executor":d.executor_id,"route_decision":d.status,"basis":list(d.reasons),"disk_free_bytes":free,
            "observed_at":stamp,"gpu_or_model_needed":False}
def memory_put_once(mem,scope,category,name,kind,payload,refs):
    try:
        old=mem.get(scope,category,name,kind)
    except ValueError as e:
        if str(e)!="unknown record":raise Stop("PROJECT_MEMORY_INTEGRITY_ERROR") from None
        returned=mem.put(scope,category,name,kind,payload,expected=0,refs=refs)
        old=mem.get(scope,category,name,kind)
        require(old["sha256"]==returned["sha256"],"PROJECT_MEMORY_REVISION_MISMATCH")
    require(old["payload"]==payload and old["refs"]==list(refs) and old["revision"]==1,
            "PROJECT_MEMORY_CONFLICT")
    return {"category":category,"name":name,"revision":old["revision"],"sha256":old["sha256"]}
@contextlib.contextmanager
def local_lock(store):
    p=store/"coordinator.lock"
    with os.fdopen(os.open(p,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600),"rb") as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and not s.st_mode & 0o022,
                "UNSAFE_COORDINATION_LOCK")
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Stop("COORDINATOR_ALREADY_RUNNING") from None
        yield

def run(card,state,store):
    scope=card_value(card)
    state=Path(state).absolute(); store=owned_directory(Path(store).absolute())
    spec=fixture()
    require(spec["key"]==SPEC,"FIXTURE_IDENTITY_CHANGED")
    admission=local_route(store)
    with local_lock(store):
        before=receipt(state,spec)
        job=owned_directory(state/TASK)
        owned_directory(job/"work")
        for p in (job/"launch-intent.json",job/"events.jsonl",job/"work"/spec["artifact"]):
            with owned_file(p) as f:
                require(os.fstat(f.fileno()).st_size<=READ_BUDGET,"LOCAL_PROOF_OVER_BUDGET")
        memory_base=store/"scoped-memory"
        memory_base.mkdir(mode=0o700,exist_ok=True)
        owned_directory(memory_base)
        memdb=memory_base/"project-memory.sqlite"
        if memdb.exists() or memdb.is_symlink():header_sqlite(memdb)
        mem=ProjectMemory(memory_base)
        # Enroll only the in-code allowlisted scope/synthetic fixture; never import global memory.
        policy=memory_put_once(mem,scope,"project","verification-policy","approved",POLICY,("compiled-local-policy-v1",))
        # EXACT shared implementation backing gateway.verify_task, but no Gateway Registry init/update.
        try:
            proof=Stage4(state,False)._verify(SimpleNamespace(base=state),before,spec)
        except GatewayDenied:
            raise Stop("GATEWAY_VERIFICATION_FAILED") from None
        require(proof.get("evidence")=="LIVE" and proof.get("sha256")==spec["sha256"] and
                proof.get("name")==spec["artifact"] and type(proof.get("bytes")) is int and 0<proof["bytes"]<=READ_BUDGET,
                "VERIFIED_ARTIFACT_RECEIPT_MISMATCH")
        require(receipt(state,spec)==before,"REGISTRY_CHANGED_RECHECK")
        evidence_file=store/TRACE_FILE
        old=None
        if evidence_file.exists() or evidence_file.is_symlink():
            with owned_file(evidence_file) as f:
                require(os.fstat(f.fileno()).st_size<=8192,"STORED_TRACE_OVER_BUDGET")
                old=decode(f.read(8193))
        receipts=[
            memory_put_once(mem,scope,"task","verified-task","fact",
                            {"status":"PASS","next_step":"reuse-verified-artifact","summary":"No new executor run"},(REFERENCE,)),
            memory_put_once(mem,scope,"success","local-independent-verification","fact",
                            {"method":"gateway-verify-task-local","result":"Verified saved LIVE artifact; did not dispatch"},(REFERENCE,)),
            memory_put_once(mem,scope,"artifact","verified-artifact","fact",
                            {"relative_path":proof["name"],"sha256":proof["sha256"],"format":"txt"},(REFERENCE,)),
        ]
        durable={"schema":"bionic.local-coordinator/v1","mode":"LIVE_CONTROLLED_LOCAL_REVERIFY",
                 "status":"PASS","card":CARD,"card_sha256":stable_digest(CARD),"spec_sha256":PILOT_HASH,
                 "registry_receipt":{"task_id":TASK,"status":before["status"],"completed_at":before["updated"],
                                     "thread_id":before["result"]["codex_thread_id"]},
                 "artifact":proof,"authority":policy,"records":receipts,
                 "trace":["validated capability and scope","admitted local verifier without model/GPU",
                          "read exact owned registry row","independently verified saved artifact with gateway",
                          "re-read exact owned registry row","persisted exact scoped memory and one trace"],
                 "submitted":False,"new_model_turns":0,"remote_calls":0,"verified_with":"gateway.Stage4._verify"}
        if old is not None:
            require(type(old) is dict and old==durable,"STORED_TRACE_CONFLICT")
        else:
            atom(evidence_file,durable)
            with owned_file(evidence_file) as f:
                require(decode(f.read(8193))==durable,"STORED_TRACE_INTEGRITY_ERROR")
        return {"result":durable,"reused":old is not None,"admission":admission}

def main(argv=None):
    if argv is None:argv=sys.argv[1:]
    try:
        require(not argv,"ARGV_NOT_ALLOWED_USE_JSON_STDIN")
        data=sys.stdin.buffer.read(2049)
        require(0<len(data)<=2048,"CARD_SIZE_INVALID")
        # Historical owner/task pin is removed from this portable distribution.
        # run() remains available for isolated contract tests, not a live CLI permit.
        card_value(decode(data))
        raise Stop("HISTORICAL_PIN_REDACTED")
    except (Stop,GatewayDenied,ValueError,TypeError,KeyError,OSError,RuntimeError,sqlite3.Error) as e:
        # Returned codes are static; parser, host path and provider errors are never copied.
        code=str(e) if type(e) is Stop else "LOCAL_EVIDENCE_INVALID_OR_UNAVAILABLE"
        plan={"status":"BLOCKED","reason":code,"submitted":False,"new_model_turns":0}
        status=2
    print(json.dumps(plan,ensure_ascii=False,indent=2,sort_keys=True,allow_nan=False))
    return status
if __name__=="__main__":
    sys.exit(main())
