#!/usr/bin/env python3
"""Select the isolated harness profile only; never load a model or dispatch an action."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time
from uuid import UUID

from stage4_resources import Snapshot, collect_snapshot
from stage4_router import load_profile

ROOT=Path(__file__).resolve().parent
STATE=ROOT/"state"
POLICY=ROOT/"profiles"/"model-evidence.json"
PROFILES=("agent","creative")
STATE_NAME="profile-state.json"
SCHEMA="bionic.profile-selection/v1"
ALLOWED_JOB={"QUEUED","RUNNING","PASS","FAIL","BLOCKED"}
ALLOWED_GPU={"QUEUED","LEASED","RUNNING","AWAIT_RECONCILE","CANCEL_REQUESTED",
             "OOM_PENDING","OOM","CANCELLED","EXECUTOR_EXITED"}
TERMINAL_JOB={"PASS","FAIL","BLOCKED"}
TERMINAL_GPU={"OOM","CANCELLED","EXECUTOR_EXITED"}
HEX=re.compile(r"[0-9a-f]{64}")
MAX_STATE=8192


class Denied(ValueError):
    pass


class CommitUncertain(Denied):
    pass


def require(condition,reason):
    if not condition: raise Denied(reason)


def json_bytes(o):
    return json.dumps(o,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def digest(o):
    return hashlib.sha256(json_bytes(o)).hexdigest()


def verified_path(p, *, directory=False):
    """Refuse symlinks, alternate mount of a registry file and non-owner writes."""
    st=p.lstat()
    require(p.absolute()==p.resolve(strict=True),"UNSAFE_PATH")
    require((stat.S_ISDIR(st.st_mode) if directory else
             stat.S_ISREG(st.st_mode) and st.st_nlink==1) and
            st.st_uid==os.geteuid() and not (st.st_mode&0o022),"UNSAFE_PATH")
    return st


def _state_path(directory,mode):
    p=Path(directory).absolute()
    require(mode in ("LIVE","OFFLINE"),"INVALID_MODE")
    require((p==STATE) == (mode=="LIVE"),"STATE_SCOPE_MISMATCH")
    verified_path(p,directory=True)
    return p


def show_policy(profile):
    require(profile in PROFILES,"UNKNOWN_PROFILE")
    p=load_profile(profile)
    evidence=json.loads(POLICY.read_bytes())
    policy=evidence["runtime_policy"][profile]
    require(evidence["schema"]==1 and p["default_model"] is None and
            policy["status"]=="provisional-integration" and
            policy["auto_model_changes"] is False and
            policy["cloud_must_pass_task_policy"] is True and
            (policy["orchestrator"]=="gpt-oss-20b" if profile=="agent"
             else policy["orchestrator"] is None and
                  policy["local_tool_policy"]=="programmatic_no_model"),
            "INVALID_PROFILE_POLICY")
    return {"id":profile,"preferences":p["preferences"],**policy}


def read_state(p,mode):
    try:
        st=verified_path(p)
    except FileNotFoundError:
        return None
    require(0<st.st_size<=MAX_STATE and not (st.st_mode&0o077),"INVALID_STATE_FILE")
    fd=os.open(p,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY)
    with os.fdopen(fd,"rb") as f:
        opened=os.fstat(f.fileno())
        require((opened.st_dev,opened.st_ino)==(st.st_dev,st.st_ino),"STATE_RACE")
        data=f.read(MAX_STATE+1)
    require(len(data)<=MAX_STATE,"INVALID_STATE_FILE")
    o=json.loads(data)
    require(type(o) is dict and set(o)=={"payload","sha256"} and o["sha256"]==digest(o["payload"]),"BAD_STATE_DIGEST")
    v=o["payload"]
    require(type(v) is dict and set(v)=={"schema","mode","profile","revision","previous_profile","created_at",
            "policy_sha256","checkpoint","checkpoint_sha256"} and v["schema"]==SCHEMA and v["mode"]==mode and
            v["profile"] in PROFILES and v["previous_profile"] in (None,*PROFILES) and
            type(v["revision"]) is int and v["revision"]>0 and
            isinstance(v["policy_sha256"],str) and HEX.fullmatch(v["policy_sha256"]) and
            v["checkpoint_sha256"]==digest(v["checkpoint"]),"INVALID_STATE")
    return o


@contextmanager
def lock_existing(base, name):
    """Use the same SQLite write lock as existing job submissions / GPU reservations."""
    path=base/name
    try:
        start=verified_path(path)
    except FileNotFoundError as e:
        raise Denied("REGISTRY_MISSING") from e
    c=sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,timeout=0,isolation_level=None)
    try:
        c.execute("PRAGMA trusted_schema=OFF")
        c.execute("BEGIN IMMEDIATE")
        after=verified_path(path)
        require((start.st_dev,start.st_ino)==(after.st_dev,after.st_ino),"REGISTRY_RACE")
        yield c,(after.st_dev,after.st_ino)
    finally:
        if c.in_transaction:c.rollback()
        c.close()


def _checkpoint(jobs,resources,mode):
    gpu_mode=resources.execute("SELECT v FROM meta WHERE k='source'").fetchone()
    require(gpu_mode==(mode,),"RESOURCE_REGISTRY_SCOPE_MISMATCH")
    job_statuses={r[0] for r in jobs.execute("SELECT DISTINCT status FROM jobs")}
    gpu_statuses={r[0] for r in resources.execute("SELECT DISTINCT state FROM queue")}
    require(job_statuses<=ALLOWED_JOB and gpu_statuses<=ALLOWED_GPU,"UNKNOWN_REGISTRY_STATUS")
    require(job_statuses<=TERMINAL_JOB,"ACTIVE_HARNESS_TASK")
    require(gpu_statuses<=TERMINAL_GPU,"ACTIVE_GPU_QUEUE")
    recent=[]
    for ident,status,spec in jobs.execute("SELECT id,status,spec_hash FROM jobs ORDER BY updated DESC,id LIMIT 12"):
        try: valid_id=type(ident) is str and str(UUID(ident))==ident and UUID(ident).int!=0
        except ValueError: valid_id=False
        require(valid_id and type(spec) is str and HEX.fullmatch(spec),"INVALID_REGISTRY_RECEIPT")
        recent.append({"task_id":ident,"status":status,"spec_sha256":spec})
    return {"active_tasks":[],"recent_task_states":recent,
            "task_total":jobs.execute("SELECT COUNT(*) FROM jobs").fetchone()[0],
            "resource_total":resources.execute("SELECT COUNT(*) FROM queue").fetchone()[0]}


def _snapshot_verdict(s,mode,now):
    require(type(s) is Snapshot and s.source==mode,"UNTRUSTED_TELEMETRY")
    b=list(s.blockers(now=now))
    if type(s.vram_free_mib) is int and s.vram_free_mib<=0: b.append("NO_VRAM_HEADROOM")
    if type(s.ram_free_mib) is int and s.ram_free_mib<=0: b.append("NO_RAM_HEADROOM")
    if type(s.disk_free_bytes) is not int or s.disk_free_bytes<1:b.append("WINDOWS_DISK_UNKNOWN_OR_FULL")
    if s.instances is not None and any(x[3]!="idle" or type(x[4]) is not int or x[4]!=0 for x in s.instances):
        b.append("MODEL_ACTIVITY_UNCONFIRMED")
    return tuple(b)


def _replace(p,state, *, final_check):
    fd,temp=tempfile.mkstemp(prefix=".profile-state.",dir=p.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(json_bytes(state)+b"\n")
            f.flush();os.fsync(f.fileno())
        final_check()
        d=os.open(p.parent,os.O_DIRECTORY|os.O_RDONLY)
        try:
            os.replace(temp,p)
            try:os.fsync(d)
            except OSError as e:raise CommitUncertain("PROFILE_WRITE_RECHECK_REQUIRED") from e
        finally:os.close(d)
    finally:
        try:os.unlink(temp)
        except FileNotFoundError:pass


def change_profile(target,expected_revision, *, directory=STATE,mode="LIVE",
                   snapshot=None,dry_run=False,clock=None):
    """Guarded transaction. LIVE inputs cannot be supplied by an RPC/model caller."""
    try:
        require(type(expected_revision) is int and expected_revision>=0,"INVALID_REVISION")
        profile=show_policy(target)
        directory=_state_path(directory,mode)
        path=directory/STATE_NAME
        require(mode=="OFFLINE" or (snapshot is None and clock is None),"LIVE_PROBE_REQUIRED")
        clock=clock or time.time
        if mode=="LIVE":
            snapshot=collect_snapshot()
        blockers=_snapshot_verdict(snapshot,mode,clock())
        if blockers:return {"status":"BLOCKED","reasons":blockers,"runtime_changed":False}
        with ExitStack() as stack:
            # One order for all statements, nonblocking if another writer owns either.
            jobs,jid=stack.enter_context(lock_existing(directory,"registry.sqlite"))
            gpu,gid=stack.enter_context(lock_existing(directory,"resources.sqlite"))
            current=read_state(path,mode)
            revision=0 if current is None else current["payload"]["revision"]
            require(revision==expected_revision,"REVISION_RACE")
            compact=_checkpoint(jobs,gpu,mode)
            old=None if current is None else current["payload"]["profile"]
            policy_id=digest(profile)
            unchanged=old==target and current["payload"]["policy_sha256"]==policy_id
            compact["resource_observation_sha256"]=snapshot.evidence()
            compact["observed_at"]=snapshot.observed
            result={"status":"UNCHANGED" if unchanged else "READY" if dry_run else "SAVED",
                    "profile":target,"previous_profile":old,"revision":revision+(not unchanged and not dry_run),
                    "checkpoint_sha256":digest(compact),"runtime_changed":False,
                    "dispatch_allowed":False,"mode":mode}
            if dry_run or unchanged:return result
            payload={"schema":SCHEMA,"mode":mode,"profile":target,"previous_profile":old,
                     "revision":revision+1,"created_at":clock(),"policy_sha256":policy_id,
                     "checkpoint":compact,"checkpoint_sha256":result["checkpoint_sha256"]}
            def final_check():
                require(read_state(path,mode)==current,"STATE_RACE")
                require(not _snapshot_verdict(snapshot,mode,clock()),"TELEMETRY_CHANGED_OR_STALE")
                for name,expected in (("registry.sqlite",jid),("resources.sqlite",gid)):
                    r=verified_path(directory/name)
                    require((r.st_dev,r.st_ino)==expected,"REGISTRY_RACE")
            _replace(path,{"payload":payload,"sha256":digest(payload)},final_check=final_check)
            return result
    except CommitUncertain:
        return {"status":"UNKNOWN","reasons":["PROFILE_WRITE_RECHECK_REQUIRED"],"runtime_changed":False}
    except Denied as e:
        return {"status":"BLOCKED","reasons":[str(e)],"runtime_changed":False}
    except sqlite3.Error as e:
        sqlite_code=getattr(e,"sqlite_errorcode",0) & 0xFF
        return {"status":"BLOCKED","reasons":["REGISTRY_LOCKED" if sqlite_code in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED)
                                               else "REGISTRY_UNREADABLE"],"runtime_changed":False}
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,OverflowError):
        return {"status":"BLOCKED","reasons":["STATE_OR_TELEMETRY_UNAVAILABLE"],"runtime_changed":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="cmd",required=True)
    sub.add_parser("status")
    sub.add_parser("probe")
    for cmd in ("preview","select"):
        p=sub.add_parser(cmd)
        p.add_argument("profile",choices=PROFILES)
        p.add_argument("--expected-revision",required=True,type=int)
    args=parser.parse_args()
    try:
        if args.cmd=="probe":
            snapshot=collect_snapshot()
            reasons=_snapshot_verdict(snapshot,"LIVE",time.time())
            out={"scope":"LIVE read-only (no switch or dispatch)","status":"BLOCKED" if reasons else "READY",
                 "reasons":reasons,"observed_at":snapshot.observed,"observation_sha256":snapshot.evidence(),
                 "host":snapshot.host,"gpu_name":snapshot.gpu_name,"ram_total_mib":snapshot.ram_total_mib,
                 "vram_total_mib":snapshot.vram_total_mib,"vram_free_mib":snapshot.vram_free_mib,
                 "comfy_running":snapshot.comfy_running,"comfy_pending":snapshot.comfy_pending,
                 "runtime_changed":False,"dispatch_allowed":False}
        elif args.cmd=="status":
            state=read_state(_state_path(STATE,"LIVE")/STATE_NAME,"LIVE")
            policies={p:show_policy(p) for p in PROFILES}
            policy_current=(state is not None and
                            state["payload"]["policy_sha256"]==digest(policies[state["payload"]["profile"]]))
            out={"status":"NOT_SELECTED" if state is None else "SELECTED" if policy_current else "BLOCKED",
                 "stored_state":state,"policies":policies,"policy_current":policy_current,
                 "runtime_changed":False,"dispatch_allowed":False}
            if state is not None and not policy_current:out["reasons"]=["PROFILE_POLICY_CHANGED"]
        else:
            out=change_profile(args.profile,args.expected_revision,dry_run=args.cmd=="preview")
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,OverflowError):
        out={"status":"BLOCKED","reasons":["STATE_OR_TELEMETRY_UNAVAILABLE"],"runtime_changed":False}
    print(json.dumps(out,ensure_ascii=False,sort_keys=True))
    return 2 if out["status"] in ("BLOCKED","UNKNOWN") else 0


if __name__=="__main__":
    raise SystemExit(main())
