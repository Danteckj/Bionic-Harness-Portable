#!/usr/bin/env python3
"""Stage 4.7 recovery policy; only reads trusted, bounded facts and offers typed handoffs."""
import argparse
import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import reconcile
from guards import ContextGuard, ToolGuard
from harness import recover_proof, valid_id
from resume_bionic_checkpoint import receipt as stage31_receipt

VERSION = "1.0.0"
HEX = re.compile(r"[0-9a-f]{64}")
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}")
WINDOWS = {"codex_cli_rollout.token_count", "codex_app_server.thread/tokenUsage/updated", "bionic.verified_working_window"}
CAUSES = {"CONTEXT_EXHAUSTED", "SHARED_CONTEXT_EXHAUSTED", "OVERSIZE_TOOL_OUTPUT", "NETWORK_TIMEOUT", "WINDOWS_OFFLINE",
          "PROVIDER_LIMIT", "TOOL_DENIED", "APP_RESTART", "EXECUTOR_EXITED", "STALE_TASK", "DUPLICATE_SUBMISSION",
          "NO_PROGRESS", "UNTYPED_TOOL_CALL", "INVALID_ARTIFACT", "MISSING_THREAD", "GPU_CONFLICT", "OFFLINE_ONLY", "CONTEXT_CHECK"}
SOURCE_STATE = {
    "NETWORK_TIMEOUT": ("provider.readiness_probe", "AVAILABLE"),
    "WINDOWS_OFFLINE": ("windows.readiness_probe", "AVAILABLE"),
    "PROVIDER_LIMIT": ("provider.quota_probe", "AVAILABLE"),
    "TOOL_DENIED": ("official.tool_registry", "AUTHORIZED"),
    "GPU_CONFLICT": ("gpu.lease_manager", "RELEASED"),
}
PATTERN = {
    "NETWORK_TIMEOUT":"POLL_EXISTING_STATUS_ONCE", "WINDOWS_OFFLINE":"POLL_EXISTING_STATUS_ONCE",
    "PROVIDER_LIMIT":"CHECK_EXISTING_PROVIDER_STATUS_ONCE", "TOOL_DENIED":"RECHECK_TYPED_TOOL_AUTHORIZATION_ONCE",
    "GPU_CONFLICT":"CHECK_EXISTING_RESOURCE_LEASE_ONCE",
}
WAIT = {
    "NETWORK_TIMEOUT":"WAIT_FOR_PROVIDER_HEALTH", "WINDOWS_OFFLINE":"WAIT_FOR_WINDOWS",
    "PROVIDER_LIMIT":"WAIT_FOR_QUOTA_NO_FALLBACK", "TOOL_DENIED":"REQUEST_SUPPORTED_PERMISSION_OR_ALTERNATIVE",
    "GPU_CONFLICT":"WAIT_FOR_EXISTING_GPU_LEASE",
}

def check(ok, code):
    if not ok:
        raise ValueError(code)
def is_digest(value):
    return isinstance(value,str) and HEX.fullmatch(value) is not None
def ref(value):
    return isinstance(value,str) and REF.fullmatch(value) is not None
def keys(o, required, optional=()):
    return type(o) is dict and set(required)<=o.keys()<=set(required)|set(optional)
def natural(v):
    return type(v) is int and 0<=v<2**53
def read_bounded(p, maximum):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        meta=os.fstat(f.fileno())
        check(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and meta.st_size<=maximum,"UNSAFE_INPUT")
        data=f.read(maximum+1)
    check(len(data)<=maximum,"OVERSIZE_INPUT")
    return data
def parse_json(blob):
    def pairs(xs):
        res={}
        for k,v in xs:
            check(k not in res,"DUPLICATE_JSON_KEY")
            res[k]=v
        return res
    return json.loads(blob,object_pairs_hook=pairs,parse_constant=lambda x:check(False,"NONFINITE_NUMBER"))
def job_checkpoint(o):
    req={"schema","project","task_id","task_key","spec_sha256","artifact_sha256","done","next_step"}
    check(keys(o,req) and o["schema"]=="bionic.checkpoint/v1","INVALID_CHECKPOINT_SCHEMA")
    check(all(ref(o[k]) for k in ("project","task_key","next_step")) and valid_id(o["task_id"]),"INVALID_CHECKPOINT_ID")
    check(is_digest(o["spec_sha256"]) and is_digest(o["artifact_sha256"]),"INVALID_CHECKPOINT_HASH")
    check(type(o["done"]) is list and len(o["done"])<=12 and all(ref(x) for x in o["done"])
          and len(set(o["done"]))==len(o["done"]) and o["next_step"] not in o["done"],"INVALID_CHECKPOINT_STEPS")
    return o
def stable_digest(o):
    return hashlib.sha256(json.dumps(o,separators=(",",":"),sort_keys=True,allow_nan=False).encode()).hexdigest()
def incident(o):
    check(keys(o,{"cause"},{"context","before","after","retry_receipt"}) and type(o["cause"]) is str
          and o["cause"] in CAUSES,"INVALID_INCIDENT")
    if "retry_receipt" in o:
        check(is_digest(o["retry_receipt"]),"INVALID_RETRY_RECEIPT")
    return o
def finite(v):
    return type(v) in (float,int) and math.isfinite(v)
def fresh(v,now):
    return natural(v) and 0<=now-v<=120
def trusted_context(o,now,cp):
    req={"source","task_id","observed_at","window","used","projected_output","projection_source"}
    if not keys(o,req,{"shared_busy"}) or o.get("source") not in WINDOWS or o.get("task_id")!=cp["task_id"]:
        return None
    if not (fresh(o["observed_at"],now) and natural(o["window"]) and o["window"]>=1024 and natural(o["used"])
            and natural(o["projected_output"]) and o["projection_source"]=="enforced_tool_output_cap"
            and type(o.get("shared_busy",False)) is bool):
        return None
    return ContextGuard(o["window"],shared_busy=o.get("shared_busy",False))
def same_observation(a,b,source,healthy,now):
    req={"source","state","fingerprint","observed_at"}
    if not keys(a,req) or not keys(b,req):return True
    if (a["source"]!=source or b["source"]!=source or a["state"] not in
        {"UNAVAILABLE","LIMITED","DENIED","BUSY","TIMEOUT"} or b["state"]!=healthy or
        not is_digest(a["fingerprint"]) or not is_digest(b["fingerprint"]) or
        not natural(a["observed_at"]) or not fresh(b["observed_at"],now) or a["observed_at"]>=b["observed_at"]):
        return True
    return a["fingerprint"]==b["fingerprint"]

def readonly_registry(cp, state, *, now=None):
    """Match exact task ID, key and spec hash; never initialize schema or open session SQLite."""
    state=Path(state).resolve(strict=True)
    db=state/"registry.sqlite"
    fd=os.open(db,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno());check(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"UNSAFE_REGISTRY")
        header=f.read(20)
    # WAL may need to create shared-memory files. Fail closed, never use immutable=1 on live state.
    check(header[:16]==b"SQLite format 3\0" and header[18:20]==b"\x01\x01","REGISTRY_MODE_UNSUPPORTED")
    now=int(time.time()) if now is None else now
    uri=db.as_uri()+"?mode=ro"
    def snapshot():
        conn=sqlite3.connect(uri,uri=True,timeout=1)
        try:
            conn.execute("PRAGMA query_only=ON")
            # Refuse arbitrary session/application tables.
            cols={r[1] for r in conn.execute("PRAGMA table_info(jobs)")}
            check({"id","key","spec_hash","updated","status","result"}<=cols,"NOT_HARNESS_REGISTRY")
            row=conn.execute("SELECT id,key,spec_hash,updated,status, CASE WHEN length(result)<=32768 THEN result END FROM jobs WHERE id=?",
                             (cp["task_id"],)).fetchone()
            active=conn.execute("SELECT count(*) FROM jobs WHERE status IN ('QUEUED','RUNNING') AND id<>?",
                                (cp["task_id"],)).fetchone()[0]
            check(row is not None and row[1]==cp["task_key"] and row[2]==cp["spec_sha256"],"REGISTRY_IDENTITY_MISMATCH")
            check(row[5] is not None and finite(row[3]) and 0<=row[3]<=now+1,"INVALID_REGISTRY_RECEIPT")
            return dict(zip(("id","key","spec_hash","updated","status","result"),row)),active
        finally:
            conn.close()
    r,active=snapshot()
    job=state/cp["task_id"]
    check(not job.is_symlink(),"UNSAFE_JOB_DIRECTORY")
    status=r["status"]; check(status in {"QUEUED","RUNNING","BLOCKED","FAIL","PASS"},"UNKNOWN_REGISTRY_STATUS")
    result={"source":"harness.registry.sqlite:ro", "task_id":r["id"], "updated_at":r["updated"], "status":status,
            "other_active":bool(active), "executor":"UNKNOWN"}
    if status=="PASS":
        try:
            terminal=parse_json(r["result"])
            check(type(terminal) is dict and terminal.get("spec_expected_sha256")==cp["artifact_sha256"]
                  and terminal.get("executor_exit_code")==0,"TERMINAL_HASH_MISMATCH")
            recover_proof(job,terminal,SimpleNamespace(base=state))
            result.update(verification="VERIFIED",thread_id=terminal["codex_thread_id"])
        except (ValueError,TypeError,AttributeError,KeyError,OSError,RecursionError):
            result["verification"]="UNVERIFIED"
    elif status in {"QUEUED","RUNNING"}:
        try:
            evidence=parse_json(read_bounded(job/"executor.json",8192))
            if keys(evidence,{"pid","pgid","boot","started"}) and all(type(evidence[k]) is int and evidence[k]>0 for k in ("pid","pgid")):
                result["executor"]=reconcile.probe(evidence)
        except (ValueError,TypeError,OSError,RecursionError):
            pass
    elif status in {"FAIL","BLOCKED"}:
        # A terminal row is not worker evidence. A caller still needs explicit recheck before any follow-on job.
        result["executor"]="TERMINAL_ROW_ONLY"
    check(snapshot()==(r,active),"REGISTRY_CHANGED_RECHECK")
    return result

def resolve(cp, event, registry, *, now):
    cp=job_checkpoint(cp); event=incident(event); cause=event["cause"]
    h={"schema":"bionic.recovery/v1","version":VERSION,"mode":"OFFLINE","cause":cause,
       "task_id":cp["task_id"],"checkpoint_sha256":stable_digest(cp),"dispatch_allowed":False,"submitted":False,
       "registry":registry}
    def out(action,status="BLOCKED",**props):
        return {**h,"action":action,"status":status,**props}
    if not registry or registry.get("task_id")!=cp["task_id"]:
        return out("VERIFY_AUTHORITATIVE_REGISTRY")
    status=registry["status"]
    if status=="PASS":
        if registry.get("verification")!="VERIFIED" or not valid_id(registry.get("thread_id")):
            return out("INDEPENDENTLY_REVERIFY_ARTIFACT")
        return out("REUSE_VERIFIED_ARTIFACT","VERIFIED",handoff=cp,
                   thread_id=registry["thread_id"],artifact_sha256=cp["artifact_sha256"])
    if status=="RUNNING" and cause in {"CONTEXT_CHECK","OVERSIZE_TOOL_OUTPUT","CONTEXT_EXHAUSTED","SHARED_CONTEXT_EXHAUSTED"}:
        # Prepare a portable handoff without interrupting or detaching the owner of the current attempt.
        facts=event.get("context"); guard=trusted_context(facts,now,cp)
        if guard is not None:
            err="local_model_shared_context_exhausted" if cause=="SHARED_CONTEXT_EXHAUSTED" else None
            decision=guard.check(facts["used"],facts["projected_output"],err)
            if decision in {"CHECKPOINT","ROTATE","RECONCILE_SHARED_AND_ROTATE"}:
                return out("PREPARE_CHECKPOINT_KEEP_EXECUTOR_NO_RESUBMIT","PLANNED",handoff=cp,
                           context={"guard_decision":decision,"checkpoint_at":guard.checkpoint_at,"rotate_at":guard.rotate_at,
                                    "used":facts["used"],"output_cap":facts["projected_output"],"source":facts["source"]})
    if status in {"RUNNING","QUEUED"}:
        if registry["executor"]=="ALIVE":
            return out("POLL_EXISTING_EXECUTOR_NO_RESUBMIT")
        if now-registry["updated_at"]<30:
            return out("WAIT_FOR_FRESH_REGISTRY_STATE")
        return out("RECONCILE_EXISTING_TASK_NO_RESUBMIT","PLANNED")
    if status not in {"FAIL","BLOCKED"}:
        return out("VERIFY_AUTHORITATIVE_REGISTRY")
    if cause in {"STALE_TASK","DUPLICATE_SUBMISSION","EXECUTOR_EXITED","APP_RESTART"}:
        return out("INSPECT_TERMINAL_RECORD_NO_RESUBMIT","PLANNED",handoff=cp)
    if cause=="OFFLINE_ONLY":return out("OFFLINE_EVIDENCE_CANNOT_PROMOTE")
    if cause=="MISSING_THREAD":return out("REQUIRE_SUPPORTED_THREAD_PROOF")
    if cause=="INVALID_ARTIFACT":return out("INDEPENDENTLY_REVERIFY_ARTIFACT")
    if cause=="NO_PROGRESS":return out("CHANGE_METHOD_AND_REVERIFY_INPUTS")
    if cause=="UNTYPED_TOOL_CALL":return out("REQUIRE_NATIVE_STRUCTURED_TOOL_CALL")
    if registry.get("other_active") and cause in {"CONTEXT_EXHAUSTED","OVERSIZE_TOOL_OUTPUT","SHARED_CONTEXT_EXHAUSTED","CONTEXT_CHECK","GPU_CONFLICT"}:
        return out("POLL_EXISTING_EXECUTOR_NO_RESUBMIT")
    if cause in {"CONTEXT_EXHAUSTED","OVERSIZE_TOOL_OUTPUT","SHARED_CONTEXT_EXHAUSTED","CONTEXT_CHECK"}:
        facts=event.get("context"); guard=trusted_context(facts,now,cp)
        if guard is None:return out("REQUIRE_FRESH_VERIFIED_CONTEXT_AND_TOOL_CAP")
        err="local_model_shared_context_exhausted" if cause=="SHARED_CONTEXT_EXHAUSTED" else None
        measured=guard.check(facts["used"],facts["projected_output"],err)
        sizes={"checkpoint_at":guard.checkpoint_at,"rotate_at":guard.rotate_at,"used":facts["used"],
               "output_cap":facts["projected_output"],"guard_decision":measured,"source":facts["source"]}
        if cause=="SHARED_CONTEXT_EXHAUSTED" or measured=="SHARED_MODEL_BUSY":
            return out("RECONCILE_SHARED_RUNTIME_BEFORE_ROTATION","PLANNED",context=sizes,handoff=cp)
        if measured in {"ROTATE","CHECKPOINT"}:
            act="OPEN_NEW_SUPPORTED_SESSION_MANUALLY" if measured=="ROTATE" or cause=="CONTEXT_EXHAUSTED" else "SAVE_CHECKPOINT_AND_SHRINK_TOOL_OUTPUT"
            return out(act,"PLANNED",context=sizes,handoff=cp)
        if cause=="OVERSIZE_TOOL_OUTPUT":
            return out("SHRINK_TOOL_OUTPUT_AND_RECHECK_BUDGET","PLANNED",context=sizes,handoff=cp)
        if cause=="CONTEXT_CHECK": return out("NO_RECOVERY_NEEDED","OBSERVED",context=sizes)
        return out("VERIFY_CONTEXT_FAILURE_ON_CURRENT_RUNTIME",context=sizes)
    # No active job is copied, sent or restarted; only a typed read-only follow-up recommendation.
    source,healthy=SOURCE_STATE[cause]
    before,after=event.get("before"),event.get("after")
    if same_observation(before,after,source,healthy,now):
        return out(WAIT[cause])
    tool=ToolGuard({PATTERN[cause]})
    tool.result(PATTERN[cause],cp["task_id"],before["fingerprint"],False)
    check(tool.before(PATTERN[cause],cp["task_id"],after["fingerprint"])=="ALLOW","UNCHANGED_CONDITIONS")
    retry_key=stable_digest([cp["task_id"],cp["spec_sha256"],cause,before["fingerprint"],after["fingerprint"]])
    if event.get("retry_receipt"):
        return out("FOLLOW_UP_ALREADY_USED_NO_LOOP",retry_key=retry_key)
    return out(PATTERN[cause],"PLANNED",retry_key=retry_key,evidence_sha256=after["fingerprint"],handoff=cp,
               precondition="FRESH_REGISTRY_RECHECK_AND_CONSUME_KEY_ONCE")

def archive_receipt(folder):
    """Existing Stage 3.1 acceptance facts, not an authoritative current queue."""
    from stage4_analyzer import adapt_stage31
    _,verified=adapt_stage31(folder)
    data=read_bounded(folder/"checkpoint.json",8192)
    cp=parse_json(data)
    cert=parse_json(read_bounded(folder/"live-verify.json",32768))
    result=stage31_receipt(cp,cert)
    check(result.get("sha256")==verified["artifact_sha256"],"CHECKPOINT_ARTIFACT_MISMATCH")
    return {"schema":"bionic.recovery/v1","version":VERSION,"mode":"OFFLINE","history":"ARCHIVED_LIVE_STAGE31",
            "status":"VERIFIED","action":"REUSE_ARCHIVED_VERIFIED_ARTIFACT","dispatch_allowed":False,"submitted":False,
            "task_id":verified["task_id"],"thread_id":verified["codex_thread_id"],"artifact_sha256":verified["artifact_sha256"],
            "archived_checkpoint_sha256":hashlib.sha256(data).hexdigest(),
            "observed_context":{"source":cp["source"],"used":cp["used"],"window":cp["window"],"test_budget":cp["budget"]},
            "live_recovery_performed":False}

def main(argv=None):
    cmd=argparse.ArgumentParser(description=__doc__);sub=cmd.add_subparsers(dest="action",required=True)
    p=sub.add_parser("plan");p.add_argument("--state",required=True,type=Path,help="trusted local Harness adapter registry directory")
    p.add_argument("--checkpoint",required=True,type=Path);p.add_argument("--incident",required=True,type=Path)
    p=sub.add_parser("stage31-archive");p.add_argument("folder",type=Path)
    ops={"UNSAFE_INPUT","OVERSIZE_INPUT","DUPLICATE_JSON_KEY","NONFINITE_NUMBER","INVALID_CHECKPOINT_SCHEMA",
         "INVALID_CHECKPOINT_ID","INVALID_CHECKPOINT_HASH","INVALID_CHECKPOINT_STEPS","INVALID_INCIDENT",
         "INVALID_RETRY_RECEIPT","UNSAFE_REGISTRY","REGISTRY_MODE_UNSUPPORTED","NOT_HARNESS_REGISTRY",
         "REGISTRY_IDENTITY_MISMATCH","INVALID_REGISTRY_RECEIPT","UNSAFE_JOB_DIRECTORY","UNKNOWN_REGISTRY_STATUS",
         "REGISTRY_CHANGED_RECHECK","CHECKPOINT_ARTIFACT_MISMATCH","HISTORICAL_PIN_REDACTED"}
    args=cmd.parse_args(argv)
    try:
        if args.action=="stage31-archive":
            # Historical owner/task pin is redacted in the portable distribution.
            # Pure archive_receipt remains testable with synthetic temporary inputs.
            raise ValueError("HISTORICAL_PIN_REDACTED")
        else:
            now=int(time.time())
            cp=job_checkpoint(parse_json(read_bounded(args.checkpoint,8192)))
            event=incident(parse_json(read_bounded(args.incident,8192)))
            output=resolve(cp,event,readonly_registry(cp,args.state,now=now),now=now)
        print(json.dumps(output,indent=2,sort_keys=True,allow_nan=False))
        return 2 if output["status"]=="BLOCKED" else 0
    except (ValueError,TypeError,AttributeError,KeyError,OSError,sqlite3.Error,RecursionError) as exc:
        # Do not echo paths, SQL row values, request text or raw provider errors.
        reason=str(exc) if isinstance(exc,ValueError) and str(exc) in ops else "INVALID_OR_UNAVAILABLE_EVIDENCE"
        print(json.dumps({"schema":"bionic.recovery/v1","version":VERSION,"mode":"OFFLINE",
                          "status":"BLOCKED","dispatch_allowed":False,"submitted":False,"reason":reason}))
        return 2

if __name__=="__main__":
    sys.exit(main())
