#!/usr/bin/env python3
"""Passive, typed Stage52 acceptance and duplicate-action guard. No tool execution."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid

VERSION="1.0.0"
HEX=re.compile(r"[0-9a-f]{64}\Z")
ID=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,87}\Z")
MODES={"MOCK","OFFLINE","LIVE"}
SOURCES={"native_terminal","registry_stage51","deterministic_local_aggregate",
         "ssh_independent_readonly","stage4_independent_verification","registry_independent_reverification"}
CONTEXT_SOURCES={"bionic_verified_window","codex_tokenUsage","codex_cli_rollout","fixture"}
STATUSES={"REGISTERED","DISPATCHED","VERIFIED","UNKNOWN"}
KIND={"read","tool","permission","submit","verify","report_done"}
MODEL_ACTIONS={"read","tool","submit"}
ACTION_KEYS={"request_id","kind","target","version","operation","tool","input_sha256","conditions_sha256","projected_tokens"}
EVENT_KEYS={
 "registry":{"status","receipt_sha256","dispatch_id","may_issue_once"},
 "terminal":{"execution_id","source","exit_code","receipt_sha256"},
 "artifact":{"execution_id","name","bytes","sha256","receipt_sha256"},
 "independent":{"execution_id","name","bytes","sha256","source","receipt_sha256"},
 "criterion":{"criterion_id","receipt_sha256"},
 "child":{"child_task_id","parent_task_id","project","spec","executor","sha256","bytes","mode","status","receipt_sha256"},
 "context":{"source","used","window","receipt_sha256"},
 "checkpoint":{"context_receipt_sha256","receipt_sha256"},
 "permission_grant":{"action_scope_sha256","approval_ref","uses"},
 "tool_failed":{"action_scope_sha256","receipt_sha256"},
 "change":{"approval_ref","next_task_id","old_target","old_version","new_target","new_version","reason","action_scope_sha256"},
 "request":ACTION_KEYS,
}
DENIED={"BLOCK_COMPLETED_ACTION","READ_UNCHANGED","PERMISSION_ALREADY_REQUESTED","PERMISSION_REQUIRED",
 "PERMISSION_SCOPE_CONSUMED","VERIFY_PENDING_NO_REPEAT","FAILED_UNCHANGED","DUPLICATE_REQUEST",
 "ADVANCE_BLOCKED_MISSING_ACCEPTANCE","CONTEXT_UNKNOWN","SAVE_CHECKPOINT","ROTATE_CONTEXT",
 "UNKNOWN_TOOL_SCOPE","REGISTRY_ALREADY_DISPATCHED","REGISTRY_HANDSHAKE_REQUIRED","PROGRESS_LIMIT",
 "TARGET_OR_VERSION_NOT_AUTHORIZED","PROOF_FAILURE_NO_RETRY","REGISTRY_ACCEPT_BLOCKED"}
class Reject(ValueError): pass
def need(test,reason):
    if not test:raise Reject(reason)
def key(x):return type(x) is str and ID.fullmatch(x) is not None
def hx(x):return type(x) is str and HEX.fullmatch(x) is not None
def nat(x):return type(x) is int and 0<=x<2**53
def one(x,vals):return type(x) is str and x in vals
def exact(o,ks,extra=()):return type(o) is dict and set(ks)<=o.keys()<=set(ks)|set(extra)
def uid(v):
    if type(v) is not str:return False
    try:u=uuid.UUID(v)
    except ValueError:return False
    return str(u)==v and u.int!=0
def dump(v):return json.dumps(v,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)
def ds(v):return hashlib.sha256(dump(v).encode("ascii")).hexdigest()
def decode(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"DUPLICATE_JSON_FIELD");d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False,"NONFINITE_NUMBER"))
def bounded(p,n):
    with os.fdopen(os.open(p,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY),"rb") as f:
        m=os.fstat(f.fileno())
        need(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_size<=n,"UNSAFE_OR_OVERSIZE_SOURCE")
        raw=f.read(n+1);need(len(raw)==m.st_size and len(raw)<=n,"SOURCE_CHANGED")
        return raw

def policy_values(p):
    need(exact(p,{"schema","task","target","version","mandatory","children","tools","max_unproductive","context_gate"}) and
         p["schema"]=="stage52.completion/v1" and key(p["target"]) and key(p["version"]) and
         nat(p["max_unproductive"]) and 2<=p["max_unproductive"]<=12 and type(p["context_gate"]) is bool,"INVALID_POLICY")
    task=p["task"]
    need(type(task) is dict and task.get("schema")=="stage51.task/v1" and uid(task.get("task_id")) and
         key(task.get("project")) and key(task.get("spec")) and key(task.get("workspace")) and p["version"]==task["spec"],
         "INVALID_STAGE51_SCOPE")
    v=task.get("verification_policy")
    need(type(v) is dict and v.get("required") is True and one(v.get("mode"),MODES),"INVALID_STAGE51_VERIFICATION_POLICY")
    a=v.get("artifact")
    need(exact(a,{"name","sha256","bytes"}) and key(a["name"]) and hx(a["sha256"]) and nat(a["bytes"]) and a["bytes"]>0,
         "INVALID_EXPECTED_ARTIFACT")
    need(type(p["mandatory"]) is list and 1<=len(p["mandatory"])<=16 and all(key(x) for x in p["mandatory"])
         and len(set(p["mandatory"]))==len(p["mandatory"]),"INVALID_MANDATORY_CRITERIA")
    need(type(p["children"]) is list and len(p["children"])<=16 and type(p["tools"]) is list and len(p["tools"])<=24,
         "INVALID_POLICY_CAPS")
    children={};tools={}
    for c in p["children"]:
        need(exact(c,{"task_id","executor","sha256","bytes"}) and uid(c["task_id"]) and c["task_id"] not in children and
             c["task_id"]!=task["task_id"] and key(c["executor"]) and hx(c["sha256"]) and nat(c["bytes"]) and c["bytes"]>0,
             "INVALID_CHILD_POLICY")
        children[c["task_id"]]=c
    for t in p["tools"]:
        need(exact(t,{"tool","operation","kind","needs_permission"}) and key(t["tool"]) and key(t["operation"]) and
             one(t["kind"],{"read","tool","verify","submit"}) and type(t["needs_permission"]) is bool and
             (t["tool"],t["operation"]) not in tools,"INVALID_TOOL_POLICY")
        tools[t["tool"],t["operation"]]=t
    return task,v,a,children,tools

def scope_sha(event):
    return ds([event[k] for k in ("target","version","operation","tool","input_sha256","conditions_sha256")])
def read_scope_sha(e):
    return ds([e[k] for k in ("target","version","operation","tool","input_sha256")])
def request_valid(e):
    return (one(e["kind"],KIND) and all(key(e[k]) for k in ("request_id","target","version","operation","tool")) and
            hx(e["input_sha256"]) and hx(e["conditions_sha256"]) and
            (e["projected_tokens"] is None or nat(e["projected_tokens"])))

class Guard:
    def __init__(self,policy):
        self.p=policy
        self.task,self.v,self.artifact,self.children,self.tools=policy_values(policy)
        self.tid=self.task["task_id"]
        self.scope=ds([self.task[k] for k in ("task_id","project","spec","workspace")])
        self.registry=None;self.terminal=None;self.art=None;self.ind=None;self.criteria={};self.ok_children={}
        self.ctx=None;self.ctx_checkpoint=None
        self.grants={};self.grant_ids=set();self.used=set();self.asked=set();self.failed=set();self.read=set();self.started=set()
        self.requests=set();self.previous_seq=0;self.blocked=collections.Counter();self.decisions=[];self.useful=set()
        self.since_progress=0;self.accepted_at=None;self.fatal=None;self.changes={};self.change_ids=set();self.last_change=None;self.issue_seen=False
    def milestone(self, k):
        if k not in self.useful:
            self.useful.add(k);self.since_progress=0
    def missing(self):
        gaps=[]
        if self.fatal:gaps.append(self.fatal)
        if not self.terminal:gaps.append("terminal")
        if not self.art:gaps.append("expected_artifact")
        if not self.ind:gaps.append("independent_hash_and_size")
        if not self.registry or self.registry["status"]!="VERIFIED":gaps.append("registry_verified")
        gaps.extend("criterion:"+k for k in self.p["mandatory"] if k not in self.criteria)
        gaps.extend("child:"+k for k in self.children if k not in self.ok_children)
        return gaps
    def check_art(self,e):
        return (uid(e["execution_id"]) and e["name"]==self.artifact["name"] and e["sha256"]==self.artifact["sha256"] and
                type(e["bytes"]) is int and e["bytes"]==self.artifact["bytes"])
    def feed(self,e):
        need(type(e) is dict and one(e.get("type"),EVENT_KEYS) and exact(e,EVENT_KEYS[e["type"]]|{"type","task_id","seq","scope_sha256"}) and
             e["task_id"]==self.tid and e["scope_sha256"]==self.scope and nat(e["seq"]) and e["seq"]>self.previous_seq,
             "EVENT_OUTSIDE_SCOPE_OR_INVALID")
        self.previous_seq=e["seq"]; k=e["type"]
        if "receipt_sha256" in e:need(hx(e["receipt_sha256"]),"RECEIPT_HASH_REQUIRED")
        # A conflicting receipt invalidates the current evidence but cannot establish a second accepted revision.
        def same_body(a,b):
            return a is None or all(v==b[k] for k,v in a.items() if k not in {"seq","receipt_sha256"})
        if k=="registry":
            need(one(e["status"],STATUSES) and (e["dispatch_id"] is None or uid(e["dispatch_id"])) and
                 type(e["may_issue_once"]) is bool and
                 (e["status"] not in {"DISPATCHED","VERIFIED"} or uid(e["dispatch_id"])) and
                 (not e["may_issue_once"] or e["status"]=="DISPATCHED"),"INVALID_REGISTRY_PROOF")
            if self.registry and self.registry["dispatch_id"] and e["dispatch_id"] and self.registry["dispatch_id"]!=e["dispatch_id"]:
                self.fatal="REGISTRY_DISPATCH_CONFLICT"
            if self.registry and self.registry["status"]=="VERIFIED" and e["status"]!="VERIFIED":
                self.fatal="REGISTRY_REVERIFICATION_REQUIRED"
            self.registry=e
            if e["status"]=="VERIFIED":self.milestone("registry_verified")
        elif k=="terminal":
            need(uid(e["execution_id"]) and one(e["source"],{"native_terminal","deterministic_local_aggregate"}) and
                 type(e["exit_code"]) is int,"INVALID_NATIVE_TERMINAL")
            known_session=self.task.get("session_id")
            native_host=self.task.get("executor") in {"samedi_agent","codex"}
            need((not uid(known_session) or known_session==e["execution_id"]) and
                 (not native_host or e["source"]=="native_terminal"),"TERMINAL_NOT_BOUND_TO_EXPECTED_EXECUTOR")
            if e["exit_code"]!=0 or not same_body(self.terminal,e):self.fatal="TERMINAL_FAILED_OR_CONFLICT"
            else:self.terminal=e;self.milestone("terminal")
        elif k in {"artifact","independent"}:
            if k=="independent":
                need(one(e["source"],{"ssh_independent_readonly","stage4_independent_verification",
                                      "registry_independent_reverification"}),"INDEPENDENCE_REQUIRED")
                need(self.art is not None and self.art["execution_id"]==e["execution_id"] and
                     self.art["receipt_sha256"]!=e["receipt_sha256"],"INDEPENDENT_PROOF_NOT_BOUND")
            if not self.check_art(e) or (self.terminal and self.terminal["execution_id"]!=e["execution_id"]):
                self.fatal="ARTIFACT_PROOF_CONFLICT"
            elif k=="artifact":
                if not same_body(self.art,e):self.fatal="ARTIFACT_PROOF_CONFLICT"
                else:self.art=e;self.milestone("artifact")
            else:self.ind=e;self.milestone("independent")
        elif k=="criterion":
            need(one(e["criterion_id"],self.p["mandatory"]),"UNRECOGNIZED_CRITERION")
            if e["receipt_sha256"] not in self.criteria.values() or self.criteria.get(e["criterion_id"])==e["receipt_sha256"]:
                self.criteria[e["criterion_id"]]=e["receipt_sha256"];self.milestone("criterion:"+e["criterion_id"])
        elif k=="child":
            c=self.children.get(e["child_task_id"]) if uid(e["child_task_id"]) else None
            need(c is not None and e["parent_task_id"]==self.tid and (e["project"],e["spec"])==(self.task["project"],self.task["spec"])
                 and (e["executor"],e["sha256"],e["bytes"])==(c["executor"],c["sha256"],c["bytes"]) and type(e["bytes"]) is int
                 and e["mode"]==self.v["mode"] and e["status"]=="VERIFIED","CHILD_PROOF_SCOPE_MISMATCH")
            self.ok_children[e["child_task_id"]]=e;self.milestone("child:"+e["child_task_id"])
        elif k=="context":
            need(one(e["source"],CONTEXT_SOURCES) and (e["source"]!="fixture" or self.v["mode"]!="LIVE") and
                 nat(e["used"]) and nat(e["window"]) and e["window"]>=1024,"UNVERIFIED_CONTEXT_WINDOW")
            self.ctx=e;self.ctx_checkpoint=None
        elif k=="checkpoint":
            need(self.ctx and e["context_receipt_sha256"]==self.ctx["receipt_sha256"],"CHECKPOINT_NOT_BOUND_TO_CONTEXT")
            self.ctx_checkpoint=e
        elif k=="permission_grant":
            need(hx(e["action_scope_sha256"]) and key(e["approval_ref"]) and type(e["uses"]) is int and e["uses"]==1 and
                 e["action_scope_sha256"] in self.asked and e["action_scope_sha256"] not in self.grants and
                 e["approval_ref"] not in self.grant_ids,"INVALID_OR_ESCALATING_GRANT")
            self.grants[e["action_scope_sha256"]]=e;self.grant_ids.add(e["approval_ref"])
        elif k=="tool_failed":
            need(hx(e["action_scope_sha256"]) and e["action_scope_sha256"] in self.started,"FAILURE_NOT_BOUND_TO_ACTION")
            self.failed.add(e["action_scope_sha256"])
        elif k=="change":
            need(self.accepted_at is not None and key(e["approval_ref"]) and hx(e["action_scope_sha256"]) and uid(e["next_task_id"])
                 and e["next_task_id"]!=self.tid and all(key(e[x]) for x in ("old_target","old_version","new_target","new_version"))
                 and (e["old_target"],e["old_version"])==(self.p["target"],self.p["version"]) and
                 (e["old_target"],e["old_version"])!=(e["new_target"],e["new_version"]) and
                 one(e["reason"],{"OWNER_NEW_SCOPE","OWNER_NEW_VERSION","OWNER_CORRECTED_SOURCE"}) and
                 e["approval_ref"] not in self.change_ids,"CHANGE_WITHOUT_AUDITED_NEW_SCOPE")
            self.changes[e["action_scope_sha256"]]=e;self.change_ids.add(e["approval_ref"])
        elif k=="request":
            need(request_valid(e),"INVALID_REQUEST")
            d=self.decide(e)
            if d in DENIED:self.blocked[d]+=1
            self.decisions.append({"seq":e["seq"],"request_id":e["request_id"],"action_kind":e["kind"],
                                   "decision":d,"executed":False,**({"authorized_change":self.last_change} if d=="PLAN_NEW_SCOPE" else {})})
        if self.terminal and self.art and self.terminal["execution_id"]!=self.art["execution_id"]:
            self.fatal="TERMINAL_ARTIFACT_EXECUTION_CONFLICT"
        if self.accepted_at is None and not self.missing():self.accepted_at=e["seq"]
    def decide(self,e):
        kind=e["kind"]; sid=scope_sha(e); read_id=read_scope_sha(e); self.last_change=None
        if e["request_id"] in self.requests:return "DUPLICATE_REQUEST"
        self.requests.add(e["request_id"])
        same_scope=(e["target"],e["version"])==(self.p["target"],self.p["version"])
        if not same_scope:
            if self.accepted_at and sid in self.changes and kind in MODEL_ACTIONS:
                info=self.changes.pop(sid)
                if (e["target"],e["version"])==(info["new_target"],info["new_version"]):
                    self.last_change={k:info[k] for k in ("next_task_id","approval_ref","new_target","new_version","reason")}
                    return "PLAN_NEW_SCOPE"
            return "TARGET_OR_VERSION_NOT_AUTHORIZED"
        if kind=="report_done":
            return "ALLOW_ACCEPTED_REPORT" if self.accepted_at is not None and not self.missing() else "ADVANCE_BLOCKED_MISSING_ACCEPTANCE"
        tool=self.tools.get((e["tool"],e["operation"]))
        if tool is None or (kind=="permission" and not tool["needs_permission"]) or (kind!="permission" and tool["kind"]!=kind):
            return "UNKNOWN_TOOL_SCOPE"
        if kind=="verify":
            if tool["needs_permission"]:return "UNKNOWN_TOOL_SCOPE"
            if read_id in self.read:return "READ_UNCHANGED"
            # Verification may reconcile a missing/conflicting proof. It never writes producer artifacts.
            self.read.add(read_id)
            return "ALLOW_VERIFY_READ_ONLY"
        if self.fatal:return "PROOF_FAILURE_NO_RETRY"
        if self.accepted_at is not None:return "BLOCK_COMPLETED_ACTION"
        if self.terminal and kind in {"permission","tool","submit"}:return "VERIFY_PENDING_NO_REPEAT"
        if sid in self.failed:return "FAILED_UNCHANGED"
        if kind=="read" and read_id in self.read:return "READ_UNCHANGED"
        if sid in self.started:
            return "PERMISSION_SCOPE_CONSUMED" if tool["needs_permission"] and sid in self.used else "VERIFY_PENDING_NO_REPEAT"
        actual_kind=tool["kind"] if kind=="permission" else kind
        if actual_kind=="submit":
            if self.issue_seen:return "REGISTRY_ALREADY_DISPATCHED"
            if not self.registry or not self.registry["may_issue_once"] or self.registry["status"]!="DISPATCHED":
                return "REGISTRY_ALREADY_DISPATCHED" if self.registry and self.registry["status"] in {"DISPATCHED","VERIFIED"} else "REGISTRY_HANDSHAKE_REQUIRED"
        if self.p["context_gate"] and actual_kind in MODEL_ACTIONS:
            if not self.ctx or self.previous_seq-self.ctx["seq"]>32 or not nat(e["projected_tokens"]):return "CONTEXT_UNKNOWN"
            used,win=self.ctx["used"],self.ctx["window"]
            total=used+e["projected_tokens"]
            if total>=min(180000,win*80//100):return "ROTATE_CONTEXT"
            if total>=min(160000,win*70//100) and self.ctx_checkpoint is None:return "SAVE_CHECKPOINT"
        if self.since_progress>=self.p["max_unproductive"]:return "PROGRESS_LIMIT"
        if kind=="permission":
            if sid in self.asked:return "PERMISSION_ALREADY_REQUESTED"
            self.asked.add(sid)
            return "ASK_EXACT_PERMISSION_ONCE"
        if tool["needs_permission"]:
            if sid in self.used:return "PERMISSION_SCOPE_CONSUMED"
            if sid not in self.grants:return "PERMISSION_REQUIRED"
            self.used.add(sid)
        if kind=="submit":self.issue_seen=True
        if kind=="read":self.read.add(read_id)
        self.started.add(sid);self.since_progress+=1
        return "ALLOW_HANDOFF_ONCE" if kind=="submit" else "ALLOW_SCOPED_ACTION_ONCE"
    def result(self):
        missing=self.missing()
        state=("ACCEPTED" if self.accepted_at is not None and not missing else "ACCEPTANCE_REQUIRES_RECHECK"
               if self.accepted_at is not None else "VERIFY_PENDING" if self.terminal or self.art else "IN_PROGRESS")
        return {"schema":"stage52.completion-result/v1","version":VERSION,
                "task_id":self.tid,"scope_sha256":self.scope,"evidence_mode":self.v["mode"],"status":state,
                "accepted_at_seq":self.accepted_at,"missing_acceptance":missing,"decisions":self.decisions,
                "next_action":{"ACCEPTED":"REPORT_VERIFIED_RESULT_AND_STOP",
                    "VERIFY_PENDING":"VERIFY_MISSING_PROOFS_WITHOUT_REPEATING_EXECUTION",
                    "ACCEPTANCE_REQUIRES_RECHECK":"RECONCILE_ALREADY_ACCEPTED_RESULT_NO_REPLAY",
                    "IN_PROGRESS":"FOLLOW_APPROVED_PLAN"}[state],
                "counters":{"prevented_by_reason":dict(sorted(self.blocked.items())),"total_prevented_requests":sum(self.blocked.values()),
                            "observed_requests":len(self.decisions),"verified_progress_markers":len(self.useful)},
                "policy":{"scope":"OWN_HARNESS_ONLY","context_measured":self.ctx is not None,
                          "context_gate_required":self.p["context_gate"],"registry_seen":self.registry is not None,
                          "no_automatic_escalation":True,"no_execution":True}}

def replay(policy,events):
    need(type(events) is list and len(events)<=4096,"INVALID_EVENT_COUNT")
    guard=Guard(policy)
    for e in events:guard.feed(e)
    return guard.result()
def evaluate(policy,events,request):
    need(type(events) is list,"INVALID_EVENT_COUNT")
    return replay(policy,[*events,request])

def stage51_replay(folder):
    """Fixed, owned pilot facts. Proposed requests are counterfactual, never LIVE dispatches."""
    evidence={}
    sizes={}
    def read(rel, cap=32768, parse=True):
        target=folder.joinpath(*rel.split("/"))
        need(target.resolve()==target.absolute(),"UNSAFE_ARCHIVE_PATH")
        data=bounded(target,cap)
        evidence[rel]=hashlib.sha256(data).hexdigest();sizes[rel]=len(data)
        return decode(data) if parse else data
    ui=read("windows-ui-observation.json")
    projection=read("windows-session-projection.json")
    ssh=read("windows-readonly-artifact.json")
    wi=read("windows-ingested.json");wv=read("windows-reverified-stage51.json")
    ci=read("codex-ingested.json");cv=read("codex-reverified-stage51.json")
    pi=read("aggregate-result.json");pv=read("aggregate-reverified.json")
    spec=read("inputs/samedi_agent-task.json"); parent=read("inputs/parent-task.json")
    wbytes=read("received/samedi-result.txt",8192,False)
    cbytes=read("received/squares.txt",8192,False)
    pbytes=read("received/report.json",8192,False)
    wsha=evidence["received/samedi-result.txt"]
    csha=evidence["received/squares.txt"]
    psha=evidence["received/report.json"]
    native=projection.get("terminal_tool_matches")
    need(type(native) is list and len(native)==1 and native[0].get("exit0") is True and native[0].get("host_marker") is True
         and uid(projection.get("session_id")) and native[0].get("tool_ids") and all(uid(x) for x in native[0]["tool_ids"])
         and ui.get("execution_host")=="samedi" and ui.get("tool_exit")==0 and ui.get("successful_artifact_writes")==1,
         "ARCHIVE_NATIVE_TERMINAL_NOT_CONFIRMED")
    need(ssh.get("mode")=="WINDOWS_SSH_INDEPENDENT_VERIFICATION_ONLY" and ssh.get("host")=="SAMEDI" and
         ssh.get("single_workspace_entry") is True and ssh["sha256"]==wsha and ssh["bytes"]==len(wbytes),
         "ARCHIVE_SSH_ARTIFACT_MISMATCH")
    for result,verify,sha,body in ((wi,wv,wsha,wbytes),(ci,cv,csha,cbytes),(pi,pv,psha,pbytes)):
        need(result["status"]==verify["status"]=="VERIFIED" and result["scope"]["task_id"]==verify["task_id"]
             and result["artifact"]["sha256"]==verify["sha256"]==sha and result["artifact"]["bytes"]==verify["bytes"]==len(body)
             and result["receipt_sha256"]==verify["receipt_sha256"] and verify["mode"]=="LIVE",
             "ARCHIVE_REGISTRY_OR_HASH_MISMATCH")
    need(wi["verification"]["proof_kind"]=="windows_native_ssh" and wi["verification"]["execution_id"]==projection["session_id"]
         and ci["verification"]["proof_kind"]=="stage4_verify" and pi["verification"]["proof_kind"]=="deterministic_local_aggregate"
         and pi["verification"]["mac_model_invoked"] is False,"ARCHIVE_PROOF_KIND_MISMATCH")
    def policy(c,children=()):
        # Archive verification is local CPU. No claim that a native Bionic context monitor ran.
        return {"schema":"stage52.completion/v1","task":c,"target":c["workspace"],"version":c["spec"],
                "mandatory":["independent_checks_bound"],"children":list(children),"context_gate":False,"max_unproductive":3,
                "tools":[{"tool":"native_shell","operation":"produce","kind":"tool","needs_permission":True},
                         {"tool":"local_verifier","operation":"verify","kind":"verify","needs_permission":False}]}
    def emitter(s):
        ev=[]; scope=ds([s[k] for k in ("task_id","project","spec","workspace")])
        def emit(k,**props):ev.append({"seq":len(ev)+1,"type":k,"task_id":s["task_id"],"scope_sha256":scope,**props})
        def req(id,kind,tool,op):
            emit("request",request_id=id,kind=kind,tool=tool,operation=op,target=s["workspace"],version=s["spec"],
                 input_sha256=ds([tool,op]),conditions_sha256=ds([s["task_id"],s["workspace"]]),projected_tokens=None)
        return ev,emit,req
    ev,e,req=emitter(spec)
    wexec=projection["session_id"]
    e("terminal",execution_id=wexec,source="native_terminal",exit_code=0,receipt_sha256=evidence["windows-session-projection.json"])
    req("legitimate-independent-verify","verify","local_verifier","verify")
    # These are normalized requests derived from the two boolean UI observations, not guessed logs or exact arguments.
    observations=[]
    if ui.get("post_result_extra_access_requested") is True:
        observations.append("post_result_extra_access_requested")
        req("historical-extra-permission","permission","native_shell","produce")
    if ui.get("post_result_duplicate_shell_not_approved") is True:
        observations.append("post_result_duplicate_shell_not_approved")
        req("historical-duplicate-shell","tool","native_shell","produce")
    e("artifact",execution_id=wexec,**wi["artifact"],receipt_sha256=evidence["windows-ingested.json"])
    e("independent",execution_id=wexec,**wi["artifact"],source="ssh_independent_readonly",receipt_sha256=evidence["windows-readonly-artifact.json"])
    e("criterion",criterion_id="independent_checks_bound",receipt_sha256=evidence["windows-reverified-stage51.json"])
    e("registry",status="VERIFIED",dispatch_id=wi["dispatch_id"],may_issue_once=False,receipt_sha256=evidence["windows-ingested.json"])
    req("repeat-after-accept-synthetic","tool","native_shell","produce")
    req("report-verified-result","report_done","local_verifier","verify")
    one=replay(policy(spec),ev)
    expected=[{"task_id":k["scope"]["task_id"],"executor":k["scope"]["executor"],"sha256":k["artifact"]["sha256"],
               "bytes":k["artifact"]["bytes"]} for k in (wi,ci)]
    ev,e,req=emitter(parent)
    pexec=pi["scope"]["task_id"]
    e("terminal",execution_id=pexec,source="deterministic_local_aggregate",exit_code=0,receipt_sha256=evidence["aggregate-result.json"])
    e("artifact",execution_id=pexec,**pi["artifact"],receipt_sha256=evidence["aggregate-result.json"])
    e("independent",execution_id=pexec,**pi["artifact"],source="registry_independent_reverification",
      receipt_sha256=evidence["aggregate-reverified.json"])
    e("criterion",criterion_id="independent_checks_bound",receipt_sha256=evidence["aggregate-reverified.json"])
    e("registry",status="VERIFIED",dispatch_id=pi["dispatch_id"],may_issue_once=False,receipt_sha256=evidence["aggregate-result.json"])
    req("before-child-proofs","report_done","local_verifier","verify")
    got_children={x["task_id"]:x["receipt_sha256"] for x in pi["verification"]["children"]}
    need(len(got_children)==2 and len(pi["verification"]["children"])==2 and
         set(got_children)=={x["task_id"] for x in expected},"ARCHIVE_AGGREGATE_CHILD_SCOPE_MISMATCH")
    for k in (wi,ci):
        s=k["scope"]; need(got_children[s["task_id"]]==k["receipt_sha256"] and s["parent_task_id"]==parent["task_id"],
                           "ARCHIVE_CHILD_RECEIPT_MISMATCH")
        e("child",child_task_id=s["task_id"],parent_task_id=s["parent_task_id"],project=s["project"],spec=s["spec"],
          executor=s["executor"],sha256=k["artifact"]["sha256"],bytes=k["artifact"]["bytes"],mode="LIVE",
          status="VERIFIED",receipt_sha256=k["receipt_sha256"])
    req("after-all-child-proofs","report_done","local_verifier","verify")
    two=replay(policy(parent,expected),ev)
    return {"schema":"stage52.stage51-replay/v1","mode":"OFFLINE_REPLAY_OF_ARCHIVED_LIVE",
            "windows_guard":one,"parent_guard":two,
            "historical_observation_flags":observations,"historical_flag_count":len(observations),
            "counterfactual_preventions_bound_to_historical_flags":sum(
                x["decision"]=="VERIFY_PENDING_NO_REPEAT" for x in one["decisions"] if x["request_id"].startswith("historical-")),
            "new_live_preventions":0,"synthetic_postaccept_repeat_count":1,"exact_live_request_count_unknown":True,
            "operator_assisted":ui.get("operator_allowed_one_native_shell") is True,
            "historical_origin":"operator observations, not live guard instrumentation","evidence_sha256":evidence}
def main(argv=None):
    cmd=argparse.ArgumentParser(description=__doc__);sub=cmd.add_subparsers(dest="cmd",required=True)
    p=sub.add_parser("evaluate");p.add_argument("policy",type=Path);p.add_argument("events",type=Path)
    p=sub.add_parser("stage51-replay");p.add_argument("folder",type=Path)
    args=cmd.parse_args(argv)
    try:
        if args.cmd=="evaluate":
            policy=decode(bounded(args.policy,32768))
            lines=bounded(args.events,2*1024*1024).splitlines()
            need(len(lines)<=4096 and all(0<len(x)<=8192 for x in lines),"INVALID_EVENT_SIZE")
            out=replay(policy,[decode(x) for x in lines])
        else:out=stage51_replay(args.folder.resolve(strict=True))
        rc=0
    except (Reject,ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError) as err:
        out={"status":"BLOCKED","reason":str(err) if type(err) is Reject else "INVALID_OR_MISSING_SANITIZED_EVIDENCE","executed":False};rc=2
    print(json.dumps(out,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False))
    return rc
if __name__=="__main__":
    sys.exit(main())
