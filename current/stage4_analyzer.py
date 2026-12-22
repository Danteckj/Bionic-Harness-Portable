#!/usr/bin/env python3
"""Read-only, offline analyzer for sanitized event facts; no model or network."""
import argparse
import collections
import hashlib
import json
import math
import re
import sys
import uuid
from pathlib import Path

VERSION = "1.0.0"
MAX_BYTES, MAX_EVENTS = 2 * 1024 * 1024, 8000
# Fields are typed per event. No free text, argv, prompts, tool payloads or raw replies.
FIELDS = {
    "task.started": (), "task.finished": ("ok",),
    "tool.started": ("id",), "tool.result": ("id", "ok"),
    "artifact.created": ("id",), "artifact.claimed": ("id",),
    "artifact.verified": ("id", "ok"),
    "usage.turn": ("id", "input_tokens", "output_tokens"),
    "usage.complete": (),
    "recovery.started": ("id",), "recovery.finished": ("id", "ok"),
    "model.request": ("id",), "model.first_output": ("id",),
    "permission.started": ("id",), "permission.finished": ("id",),
    "idle.started": ("id",), "idle.finished": ("id",),
    "gpu.sample": ("device",),
    "context.sample": ("id", "reloaded_tokens", "loaded_tokens"),
    "turn.started": ("id",), "turn.finished": ("id",),
    "runner.error": ("code",), "progress.verified": (),
}
OPTIONAL = {"tool.started": {"fingerprint", "conditions"}, "gpu.sample": {"gpu_pct", "vram_mib"}}
BASE = {"seq", "type", "task"}
CLOCK = {"task.started", "artifact.created", "model.request", "model.first_output",
         "permission.started", "permission.finished", "idle.started", "idle.finished",
         "turn.started", "turn.finished"}
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
HEX = re.compile("[0-9a-f]{64}\\Z")
CODES = {"CLI_ERROR", "TIMEOUT", "REFUSED", "UNAVAILABLE", "INVALID", "OTHER"}
def check(cond, code):
    if not cond:
        raise ValueError(code)
def obj(pairs):
    out = {}
    for k, v in pairs:
        check(k not in out, "duplicate JSON key")
        out[k] = v
    return out
def load_json(s):
    try:
        return json.loads(s, object_pairs_hook=obj, parse_constant=lambda _: check(False, "nonfinite number"))
    except (RecursionError, UnicodeError, json.JSONDecodeError):
        raise ValueError("invalid JSON") from None
def bounded(path, limit=MAX_BYTES):
    check(not path.is_symlink() and path.is_file() and path.stat().st_size <= limit, "unsafe/large input")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    check(len(data) <= limit, "large input")
    return data
def lines(path):
    check(path.suffix == ".jsonl", "expected sanitized JSONL")
    raw = bounded(path).splitlines()
    check(0 < len(raw) <= MAX_EVENTS and all(0 < len(s) <= 8192 for s in raw), "invalid event stream size")
    return [load_json(s) for s in raw]
def positive_int(x):
    return type(x) is int and 0 <= x < 2**53
def validate(rows):
    check(type(rows) is list and 0 < len(rows) <= MAX_EVENTS, "invalid event count")
    clock, prev = {}, 0
    for r in rows:
        check(type(r) is dict and type(r.get("type")) is str and r["type"] in FIELDS, "unknown event type")
        t = r["type"]
        keys = BASE | set(FIELDS[t])
        check(keys <= r.keys() <= keys | {"ms"} | OPTIONAL.get(t, set()), "unknown or missing event field")
        check(positive_int(r["seq"]) and r["seq"] > prev, "nonmonotonic sequence")
        prev = r["seq"]
        for k in ("id", "task", "device"):
            if k in r:
                check(type(r[k]) is str and TOKEN.fullmatch(r[k]), "invalid opaque id")
        if "ms" in r:
            check(positive_int(r["ms"]) and r["ms"] >= clock.get(r["task"], 0), "invalid local clock")
            clock[r["task"]] = r["ms"]
        if t in CLOCK:
            check("ms" in r, "event needs observed clock")
        if "ok" in r:
            check(type(r["ok"]) is bool, "nonboolean result")
        if t == "tool.started":
            check(("fingerprint" in r) == ("conditions" in r), "partial duplicate key")
            for k in ("fingerprint", "conditions"):
                if k in r:
                    check(type(r[k]) is str and HEX.fullmatch(r[k]), "invalid digest")
        if t == "gpu.sample":
            check("gpu_pct" in r or "vram_mib" in r, "empty sample")
            for k, hi in (("gpu_pct", 100), ("vram_mib", 2**32)):
                if k in r:
                    check(type(r[k]) in (int, float) and math.isfinite(r[k]) and 0 <= r[k] <= hi, "invalid GPU sample")
        for k in ("input_tokens", "output_tokens", "reloaded_tokens", "loaded_tokens"):
            if k in r:
                check(positive_int(r[k]), "invalid token count")
        if t == "context.sample":
            check(r["reloaded_tokens"] <= r["loaded_tokens"], "invalid reread count")
        if t == "runner.error":
            check(r["code"] in CODES, "unknown error category")
    return rows

def analyze(rows, source, proof=None):
    rows = validate(rows)
    check(source in {"MOCK", "OFFLINE", "LIVE_ARCHIVE_REPLAY"}, "invalid provenance")
    by = collections.defaultdict(list)
    for r in rows:
        by[r["type"]].append(r)
    metrics, coverage = {}, {}
    def idx(t):
        result = {}
        for r in by[t]:
            k = (r["task"], r.get("id", ""))
            check(k not in result, "duplicate event identity")
            result[k] = r
        return result
    def pairs(one, two):
        a,b = idx(one),idx(two)
        check(all(k in a and a[k]["seq"] < v["seq"] for k,v in b.items()), "orphan or reversed event")
        return a,b
    def metric(name, unit, numerator, denominator, evs, method="ratio"):
        value = None
        if numerator is not None and denominator:
            value = numerator if method == "observed" else round(numerator/denominator, 6)
        evidence = sorted({r["seq"] for r in evs})
        metrics[name] = dict(value=value, unit=unit, numerator=numerator, denominator=denominator,
                             evidence=evidence, aggregation=method)
    def duration(one, two):
        a,b = pairs(one,two)
        return a,b,[b[k]["ms"] - a[k]["ms"] for k in b]
    a,b = pairs("task.started","task.finished")
    # No success claims for missing receipts. Rate denominator = observed task starts.
    for r in rows:
        check((r["task"], "") in a and r["seq"] >= a[(r["task"], "")]["seq"], "missing task origin")
    metric("task_completion_rate", "fraction", sum(r["ok"] for r in b.values()),len(a),[*a.values(),*b.values()])
    c,v = pairs("artifact.claimed","artifact.verified")
    verified = {k:e for k,e in v.items() if e["ok"]}
    metric("verification_rate","fraction",len(verified),len(c),[*c.values(),*v.values()])
    created=idx("artifact.created")
    check(all(k in c and c[k]["seq"] >= e["seq"] for k,e in created.items()), "unclaimed creation")
    first = {}
    # Do not silently substitute the first later timestamp if another verified artifact lacks one.
    unknowable = {t for t,i in verified if (t,i) not in created}
    for k in verified:
        t=k[0]
        if t not in unknowable and (t not in first or created[k]["ms"] < created[first[t]]["ms"]):
            first[t]=k
    metric("time_to_first_artifact_ms","ms",sum(created[k]["ms"]-a[(t,"")]["ms"] for t,k in first.items()) if first else None,
           len(first),[e for t,k in first.items() for e in (a[(t,"")],created[k],verified[k])])
    x,y = pairs("tool.started","tool.result")
    metric("tool_success_rate","fraction",sum(e["ok"] for e in y.values()) if y else None,len(y),[*x.values(),*y.values()])
    coverage["tool_calls_requested"]=len(x);coverage["tool_calls_terminal"]=len(y)
    counted,dup,seen=[],[],{}
    for r in rows:
        t=r["task"]
        if r["type"] in {"artifact.verified","progress.verified"} and r.get("ok",True):
            seen.pop(t,None)
        elif r["type"]=="tool.started":
            if "fingerprint" not in r:
                seen.pop(t,None)
                continue
            key=(r["fingerprint"],r["conditions"])
            if key in seen.setdefault(t,set()):
                dup.append(r)
            seen[t].add(key);counted.append(r)
    metric("duplicate_calls","calls",len(dup) if counted else None,len(counted),counted, "observed")
    rec,done=pairs("recovery.started","recovery.finished")
    metric("recovery_count","recoveries",sum(r["ok"] for r in done.values()) if done else None,len(done),
           [*rec.values(),*done.values()], "observed")
    contexts=idx("context.sample").values()
    metric("context_waste","fraction",sum(r["reloaded_tokens"] for r in contexts) if contexts else None,
           sum(r["loaded_tokens"] for r in contexts),contexts)
    usage=idx("usage.turn")
    marked=idx("usage.complete")
    # A usage.complete marker means the trusted producer covered ALL turns in that task, not context occupancy.
    check(all((t,"") not in marked or r["seq"] < marked[t,""]["seq"] for (t,_),r in usage.items()),
          "usage after coverage marker")
    # Include the tokens of failed tasks too; they cost money despite producing no artifact.
    covered=set(marked)==set(a) and all(any(k[0]==t for k in usage) for (t,_) in a)
    metric("tokens_per_artifact","tokens/artifact",
           sum(r["input_tokens"]+r["output_tokens"] for r in usage.values()) if covered else None,
           len(verified),[*usage.values(),*verified.values(),*marked.values()])
    for name,prefix,kind in [("model_latency_ms","model","mean"),("turn_wall_ms","turn","mean"),
                             ("permission_wait_ms","permission","union"),("idle_time_ms","idle","union")]:
        start,end={"model":("request","first_output")}.get(prefix,("started","finished"))
        st,en,ds=duration(prefix+"."+start,prefix+"."+end)
        coverage[name+"_open"]=len(st)-len(en)
        if kind=="mean":
            metric(name,"ms",sum(ds) if ds else None,len(ds),[*st.values(),*en.values()])
        else:
            segments=collections.defaultdict(list)
            for k in en:segments[k[0]].append((st[k]["ms"],en[k]["ms"]))
            acc=0
            for times in segments.values():
                last=0
                for l,h in sorted(times):
                    acc+=max(0,h-max(l,last));last=max(last,h)
            metric(name,"ms",acc if ds and len(st)==len(en) else None,len(ds),[*st.values(),*en.values()],"observed")
    for key,field,unit,method in [("gpu_usage_pct","gpu_pct","percent","mean"),("vram_peak_mib","vram_mib","MiB","observed")]:
        samples=[r for r in by["gpu.sample"] if field in r]
        vals=[r[field] for r in samples]
        metric(key,unit,(sum(vals) if method=="mean" else max(vals)) if vals else None,len(vals),samples,
               "ratio" if method=="mean" else "observed")
    proposals=[]
    def proposal(key,k,reason):
        proposals.append(dict(id=key,version=VERSION,mode="PROPOSAL_ONLY",metric=k,
                              evidence=metrics[k]["evidence"],reason=reason))
    if dup: proposal("track-unchanged-retry","duplicate_calls","Inspect repeated calls under unchanged conditions before changing retry rules.")
    if y and metrics["tool_success_rate"]["value"] < 1:
        proposal("review-tool-failure","tool_success_rate","Review failed structured tool results; test any proposed fix separately.")
    if not first and verified:
        proposal("instrument-first-artifact","verification_rate","Record monotonic artifact creation time; a verification receipt is not a creation timestamp.")
    return dict(schema="bionic.session-analyzer/v1",analyzer_version=VERSION,source=source,
                provenance=proof or {},event_count=len(rows),coverage=coverage,metrics=metrics,
                error_counts=dict(collections.Counter(r["code"] for r in by["runner.error"])),
                recommendations=proposals)

def adapt_stage31(folder):
    """Fixed archive reader. Never dereference a path found inside a receipt."""
    path=folder/"live-events.jsonl"
    raw=lines(path)
    receipt=load_json(bounded(folder/"live-verify.json",32768))
    artifact=bounded(folder/"live-artifact.txt",65536)
    try:
        result=receipt["result"]
        task=receipt["id"]
        thread=result["codex_thread_id"]
        check(str(uuid.UUID(task))==task and str(uuid.UUID(thread))==thread, "invalid receipt ids")
        check(receipt["status"]=="PASS" and result["task_id"]==task and result["executor_exit_code"]==0 and
              result["turn_completed"] is True and result["events"]==len(raw), "unconfirmed LIVE receipt")
        digest=hashlib.sha256(artifact).hexdigest()
        vp=dict(bytes=len(artifact),sha256=digest)
        check(result["verification"]==vp==receipt["reverified"] and digest==result["spec_expected_sha256"],
              "artifact/verification mismatch")
    except (KeyError,AttributeError,TypeError):
        raise ValueError("invalid verification receipt") from None
    clock,turn_in,turn_out,started,finished,usage_ticks=0,0,0,0,0,0
    events, refs=[],{}
    def emit(source,t,**kwargs):
        seq=len(events)+1
        events.append(dict(seq=seq,type=t,task="task1",**kwargs))
        refs[str(seq)]=source
    emit("live-events.jsonl:elapsed_ms origin", "task.started", ms=0)
    for i,r in enumerate(raw,1):
        check(type(r) is dict and {"seq","type","elapsed_ms"}<=r.keys() and r["seq"]==i and positive_int(r["elapsed_ms"])
              and r["elapsed_ms"]>=clock, "invalid archive event sequence/clock")
        tp=r["type"]
        allow={"thread.started":{"thread_id"},"turn.started":set(),"turn.completed":{"usage_not_context_window"},
               "item.started":{"item_type"},"item.completed":{"item_type","exit_code","error_reason"}}
        check(tp in allow and r.keys()<={"seq","type","elapsed_ms"}|allow[tp],"unrecognized archive field")
        clock=r["elapsed_ms"]; src="live-events.jsonl:"+str(i)
        if tp=="thread.started":
            check(i==1 and r.get("thread_id")==thread,"thread mismatch")
        if tp=="turn.started":
            check(i>1 and turn_in==turn_out,"overlapping turn")
            turn_in+=1;emit(src,"turn.started",id="turn"+str(turn_in),ms=clock)
        if tp=="turn.completed":
            check(turn_in==turn_out+1,"missing turn start")
            turn_out+=1;emit(src,"turn.finished",id="turn"+str(turn_out),ms=clock)
            u=r.get("usage_not_context_window")
            if u is not None:
                check(type(u) is dict and {"input_tokens","output_tokens"}<=u.keys()<={"input_tokens","output_tokens","cached_input_tokens"}
                      and all(positive_int(v) for v in u.values()),"invalid observed usage")
                usage_ticks+=1;emit(src,"usage.turn",id="turn"+str(turn_out),ms=clock,input_tokens=u["input_tokens"],output_tokens=u["output_tokens"])
        if tp.startswith("item."):
            check(turn_in==turn_out+1,"item outside turn")
            check(r.get("item_type") in {"command_execution","agent_message","error"},"unknown archive item")
            if r["item_type"]=="command_execution":
                if tp=="item.started":
                    check(started==finished,"ambiguous overlapping command IDs")
                    started+=1;emit(src,"tool.started",id="cmd"+str(started),ms=clock)
                else:
                    check(started==finished+1 and type(r.get("exit_code")) is int,"unconfirmed command result")
                    finished+=1;emit(src,"tool.result",id="cmd"+str(finished),ms=clock,ok=r["exit_code"]==0)
            if r["item_type"]=="error":
                code=r.get("error_reason")
                emit(src,"runner.error",ms=clock,code=code if code in CODES else "OTHER")
    check(raw[0]["type"]=="thread.started" and raw[-1]["type"]=="turn.completed" and turn_out==turn_in>0,"turn not confirmed")
    if usage_ticks==turn_out:emit("live-events.jsonl:all turn.completed records","usage.complete")
    emit("live-verify.json:PASS","task.finished",ok=True)
    emit("live-verify.json:result.verification","artifact.claimed",id="art1")
    emit("live-verify.json:reverified + live-artifact.txt:hash/size","artifact.verified",id="art1",ok=True)
    return events,dict(event_sources=refs,task_scope="one archived Harness task, Codex CLI command_execution only",
                       task_id=task,codex_thread_id=thread,artifact_sha256=digest,
                       input_files_sha256={n:hashlib.sha256(bounded(folder/n)).hexdigest() for n in
                                           ("live-events.jsonl","live-verify.json","live-artifact.txt")},
                       tokens_source="Codex turn.completed usage: input + output; cached input is a subset")
def main(argv=None):
    cmd=argparse.ArgumentParser(description=__doc__);subs=cmd.add_subparsers(dest="cmd",required=True)
    e=subs.add_parser("events");e.add_argument("file",type=Path);e.add_argument("--mode",choices=("MOCK","OFFLINE"),required=True)
    h=subs.add_parser("stage31");h.add_argument("folder",type=Path)
    args=cmd.parse_args(argv)
    try:
        if args.cmd=="stage31":
            rows,proof=adapt_stage31(args.folder);source="LIVE_ARCHIVE_REPLAY"
        else:
            rows=lines(args.file);source=args.mode
            proof={"event_sources":"seq in the supplied sanitized stream",
                   "input_sha256":hashlib.sha256(bounded(args.file)).hexdigest()}
        print(json.dumps(analyze(rows,source,proof),sort_keys=True,indent=2,allow_nan=False))
    except (ValueError,TypeError,OSError) as exc:
        # Never echo an input payload or arbitrary filename.
        print("Rejected analyzer input: "+(str(exc) if type(exc) is ValueError and str(exc) in
              {"artifact/verification mismatch","thread mismatch","unconfirmed LIVE receipt","unknown or missing event field"}
              else type(exc).__name__),file=sys.stderr)
        return 2
    return 0
if __name__=="__main__":
    sys.exit(main())
