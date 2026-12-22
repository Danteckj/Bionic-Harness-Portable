"""Harness 3.2 Project Supervisor: local, passive, fail-closed guards.

Integration boundary: a trusted Dot/operator obtains immutable task constraints
from the existing registry, records verified observations and independently
reviews evidence. Never expose ``acceptance_guard`` to Bionic as an MCP tool;
``reviewer='dot'`` is an attestation, NOT authentication. No subprocesses,
server, session DB access, permissions change or production dispatch here.

``seal_goal(packet)`` -> immutable packet and digest. Persist the digest in the
existing registry, not alongside untrusted mutable data only. Call
``verify_goal(sealed, expected_sha256)`` on every continuation;
``checkpoint_goal`` returns separate revisioned mutable progress. Store its
revision using the registry's compare-and-swap, not by trusting Bionic input.

``startup_guard(started_at, events, baseline_engine_tokens, now, session_id)``
uses observed event times (Unix seconds), not request estimates. A tool event
is useful ONLY if an independent adapter matched its actual successful result
to current task; a code event denotes an observed successful targeted source
read/write. Engine token count on the code-start event and engine baseline
must refer to the SAME session/input accounting basis. Missing evidence is
UNKNOWN, not zero. The guard advises, never interrupts productive work.

``acceptance_guard(root, sealed, expected_sha256, review)`` checks every
required artifact, criterion and test against independent evidence. For tests,
a trusted Dot/operator must capture the machine-readable receipt (schema
``supervisor.test-receipt/v1``) from an observed execution, plus its hash. The
receipt must pin actual exit status, command, goal, session/execution and mode.
Hashing a file establishes identity only; Dot's semantic review is still
required. Returns OFFLINE_PASS/LIVE_PASS for verified partial stages only,
ACCEPTED only when all mandatory gates and scope pass, otherwise BLOCKED.
"""

import math
import re
import functools
import importlib.util
from pathlib import Path

from adaptive_runtime import digest, parse, safe_read, safe_rel, txt, json_text
from completion_guard import ds, exact, hx, key, nat, need, one, uid

VERSION = "3.2.0"
GOAL_SCHEMA = "supervisor.goal/v1"
CHECKPOINT_SCHEMA = "supervisor.checkpoint/v1"
REVIEW_SCHEMA = "supervisor.review/v1"
TEST_RECEIPT_SCHEMA = "supervisor.test-receipt/v1"
GATE_CONTRACT_SCHEMA = "supervisor.gate-contract/v1"
GATE_RECEIPT_SCHEMA = "supervisor.test-receipt/v2"
LIMIT_GATE_OUTPUT = 1024 * 1024
MODES = {"OFFLINE", "LIVE", "AUTHOR"}
TEST_MODES = {"OFFLINE", "LIVE"}
LIMIT_ARTIFACT = 64 * 1024 * 1024
LIMIT_RECEIPT = 64 * 1024


def _timestamp(value):
    return type(value) in (int, float) and 0 <= value < 2**53 and math.isfinite(value)


def _id(value):
    need(key(value), "INVALID_ID")
    return _text(value, 120)


def _hash(value):
    need(hx(value), "INVALID_SHA256")
    return value


def _text(value, cap):
    # adaptive_runtime.txt enforces printable and non-sensitive text, NFC and LF.
    return txt(value, cap)


def _unique(items, fields, cap, code):
    need(type(items) is list and len(items) <= cap, code)
    seen = set()
    for item in items:
        need(type(item) is dict and fields <= item.keys(), code)
        k = _id(item["id"])
        need(k not in seen, code)
        seen.add(k)
        yield item


def _gate_links(values, allowed, code):
    need(type(values) is list and len(values) <= 64 and
         all(type(x) is str and x in allowed for x in values) and len(set(values)) == len(values), code)
    return list(values)


def _seal_gate_contract(contract, criteria, artifacts, tests, constraints, spec_sha256):
    """Single optional immutable goal field, not a second completion ledger.
    Mechanical coverage is exact; Dot must still review whether English gates
    actually observe their linked requirements.
    """
    need(exact(contract, {"schema", "gates","spec_refs"}) and contract["schema"] == GATE_CONTRACT_SCHEMA,
         "INVALID_GATE_CONTRACT")
    refs=contract["spec_refs"];spec_refs=[];paths=set()
    need(type(refs)is list and 1<=len(refs)<=12,"GATE_SPEC_REFS_REQUIRED")
    for ref in refs:
        need(exact(ref,{"path","sha256"}),"INVALID_GATE_SPEC_REF")
        safe_rel(ref["path"]);_hash(ref["sha256"])
        need(ref["path"] not in paths,"DUPLICATE_GATE_SPEC_REF");paths.add(ref["path"]);spec_refs.append(dict(ref))
    from stage6_intake import sha as spec_digest
    need(spec_digest([(r["path"],r["sha256"]) for r in spec_refs])==spec_sha256,"GATE_SPEC_PIN_MISMATCH")
    cs={x["id"]:x for x in criteria}; arts={x["id"]:x for x in artifacts}; ts={x["id"]:x for x in tests}
    all_c,all_a,all_t,all_constraints,markers=set(),set(),set(),set(),set()
    result=[];input_count=0
    for g in _unique(contract["gates"], {"id"}, 64, "INVALID_GATES"):
        common={"id","kind","outcome","requirements","criteria","artifacts","tests","constraints"}
        need(type(g.get("kind")) is str and g["kind"] in {"manual","runnable"} and
             exact(g,common|({"oracle"} if g["kind"]=="runnable" else set()),{"needs"}), "INVALID_GATE")
        req=g["requirements"]
        need(type(req)is list and len(req)<=64 and all(key(x) for x in req) and len(set(req))==len(req),"INVALID_GATE_REQUIREMENT_LINKS")
        c=_gate_links(g["criteria"],cs,"INVALID_GATE_CRITERION_LINKS")
        a=_gate_links(g["artifacts"],arts,"INVALID_GATE_ARTIFACT_LINKS")
        t=_gate_links(g["tests"],ts,"INVALID_GATE_TEST_LINKS")
        k=g["constraints"]
        need(type(k) is list and len(k)<=len(constraints) and all(type(x) is int and 1<=x<=len(constraints) for x in k)
             and len(set(k))==len(k),"INVALID_GATE_CONSTRAINT_LINKS")
        need(bool(c),"GATE_CRITERION_REQUIRED")
        needs=g.get("needs",[])
        need(type(needs)is list and len(needs)<=64 and all(key(x) and x!=g["id"] for x in needs) and
             len(set(needs))==len(needs),"INVALID_GATE_DEPENDENCIES")
        out={"id":g["id"],"kind":g["kind"],"outcome":_text(g["outcome"],500),"requirements":list(req),"criteria":c,
             "artifacts":a,"tests":t,"constraints":list(k),"needs":list(needs)}
        if g["kind"]=="runnable":
            need(len(t)==1 and bool(a) and not (set(t)&all_t),"RUNNABLE_GATE_TEST_AND_ARTIFACT_REQUIRED")
            oracle=g["oracle"]
            need(exact(oracle,{"cwd","argv","command_sha256","expected_marker"},{"inputs"}),"INVALID_GATE_ORACLE")
            cwd=oracle["cwd"]
            if cwd!=".":safe_rel(cwd)
            argv=oracle["argv"]
            need(type(argv)is list and 1<=len(argv)<=32 and all(type(x)is str for x in argv) and bool(argv[0]),"INVALID_GATE_ARGV")
            argv=[_text(x,256) if x else "" for x in argv]
            need(ds(argv)==oracle["command_sha256"]==ts[t[0]]["command_sha256"],"GATE_COMMAND_PIN_MISMATCH")
            marker=oracle["expected_marker"]
            need(type(marker)is str and re.fullmatch(r"[A-Z][A-Z0-9_]{7,79}",marker) and
                 marker not in markers and marker not in {"TEST_PASS","ALL_PASS","ALL_PASSED","SUCCESSFUL","ALL_SUCCESS","CHECK_PASS","RESULT_OK"},
                 "UNDECISIVE_GATE_EXPECTATION")
            inputs=[];paths=set()
            for dep in _unique(oracle.get("inputs",[]),{"id"},32,"INVALID_GATE_INPUTS"):
                need(exact(dep,{"id","path","sha256"}),"INVALID_GATE_INPUT")
                safe_rel(dep["path"]);_hash(dep["sha256"])
                need(dep["path"] not in paths,"DUPLICATE_GATE_INPUT");paths.add(dep["path"]);inputs.append(dict(dep))
            input_count+=len(inputs);need(input_count<=64,"GATE_INPUT_CAP_REACHED")
            out["oracle"]={"cwd":cwd,"argv":argv,"command_sha256":oracle["command_sha256"],"expected_marker":marker,"inputs":inputs}
            markers.add(marker)
        else:
            need(not t,"MANUAL_GATE_CANNOT_CERTIFY_TEST")
        all_c.update(c);all_a.update(a);all_t.update(t);all_constraints.update(k);result.append(out)
    need(bool(result) and any(g["requirements"] for g in result) and all_c==set(cs) and all_a==set(arts) and all_t==set(ts) and
         all_constraints==set(range(1,len(constraints)+1)),"GATE_COVERAGE_INCOMPLETE")
    pending={g["id"]:set(g["needs"]) for g in result}
    need(all(v<=set(pending) for v in pending.values()),"UNKNOWN_GATE_DEPENDENCY")
    resolved=set()
    while pending:
        ready={k for k,v in pending.items() if v<=resolved}
        need(bool(ready),"GATE_DEPENDENCY_CYCLE")
        for k in ready:pending.pop(k)
        resolved.update(ready)
    return {"schema":GATE_CONTRACT_SCHEMA,"spec_refs":spec_refs,"gates":result}


def gate_check_refs(imm):
    """Curator's typed references, not executable shell text."""
    return ["gate:"+g["id"] for g in imm["gate_contract"]["gates"]]


def gate_task_checks(imm):
    """Compact mandatory TASK obligations generated only from pinned data."""
    out=[]
    for g in imm["gate_contract"]["gates"]:
        common=("gate:"+g["id"]+" | "+g["outcome"]+" | requirements:"+",".join(g["requirements"])+
                " | criteria:"+",".join(g["criteria"])+" | artifacts:"+",".join(g["artifacts"])+" | constraints:"+",".join(map(str,g["constraints"]))+
                " | needs:"+",".join(g["needs"]))
        if g["kind"]=="runnable":
            o=g["oracle"];common+=" | test:"+g["tests"][0]+" | cwd:"+o["cwd"]+" | argv:"+json_text(o["argv"])+" | EXPECT line:"+o["expected_marker"]+" | parent reverify"
        else:common+=" | manual evidence reviewed by Dot"
        out.append(_text(common,700))
    need(1<=len(out)<=12,"GATE_TASK_CHECKS_BOUND")
    return out


def gate_spec_current(root,imm):
    if "gate_contract" not in imm:return True
    try:
        for ref in imm["gate_contract"]["spec_refs"]:
            _verify_file(Path(root),ref["path"],ref["sha256"],2*1024*1024)
        return True
    except (ValueError,OSError,TypeError,KeyError):return False


def gate_oracle_current(root,imm):
    """Read-only pre-dispatch freshness check for all pinned runnable oracles."""
    if "gate_contract" not in imm:return True
    try:
        root=Path(root)
        need(root.is_absolute() and root.is_dir() and root.resolve()==root,"PROJECT_ROOT_UNAVAILABLE")
        for gate in imm["gate_contract"]["gates"]:
            oracle=gate.get("oracle")
            if oracle is None:continue
            rel=oracle["cwd"]
            if rel!=".":safe_rel(rel)
            cwd=root if rel=="." else root/rel
            need(cwd.is_dir() and cwd.resolve()==cwd,"GATE_CWD_UNVERIFIED")
            for dep in oracle["inputs"]:
                _verify_file(root,dep["path"],dep["sha256"],LIMIT_ARTIFACT)
        return True
    except (ValueError,OSError,TypeError,KeyError):return False


def seal_goal(packet):
    """Seal required scope. IDs are stable; criterion/test declarations exact.

    ``packet`` keys: task_id, project_id, goal, spec_sha256, constraints
    (string or non-empty list of strings), criteria [{id,description,mode}],
    artifacts [{id,path}], tests [{id,mode,command_sha256}]. Optional config
    sha256 pins already-approved model/route/permissions if registry has it.
    Artifact/test arrays are mandatory (explicit empty only for agreed no test
    gate; at least one artifact and one technical criterion/test required).
    Criteria are mandatory, not advice.
    Preserve script check command identity by hashing canonical argv with ds.
    """
    required = {"task_id", "project_id", "goal", "spec_sha256", "constraints",
                "criteria", "artifacts", "tests"}
    need(exact(packet, required, {"config_sha256","gate_contract"}), "INVALID_GOAL_FIELDS")
    constraints = packet["constraints"]
    if type(constraints) is str:
        constraints = [_text(constraints, 2000)]
    else:
        need(type(constraints) is list and 1 <= len(constraints) <= 16,
             "INVALID_CONSTRAINTS")
        constraints = [_text(x, 800) for x in constraints]
    criteria = []
    for c in _unique(packet["criteria"], {"id"}, 64, "INVALID_CRITERIA"):
        need(exact(c, {"id", "description", "mode"}) and one(c["mode"], MODES),
             "INVALID_CRITERION")
        criteria.append({"id": c["id"], "description": _text(c["description"], 1000),
                         "mode": c["mode"]})
    need(bool(criteria), "MANDATORY_CRITERIA_REQUIRED")
    artifacts, paths = [], set()
    for a in _unique(packet["artifacts"], {"id"}, 64, "INVALID_ARTIFACTS"):
        need(exact(a, {"id", "path"}), "INVALID_ARTIFACT")
        safe_rel(a["path"])
        need(a["path"] not in paths, "DUPLICATE_ARTIFACT")
        paths.add(a["path"])
        artifacts.append(dict(a))
    need(bool(artifacts), "EXPECTED_ARTIFACT_REQUIRED")
    tests = []
    for t in _unique(packet["tests"], {"id"}, 64, "INVALID_TESTS"):
        need(exact(t, {"id", "mode", "command_sha256"}) and one(t["mode"], TEST_MODES),
             "INVALID_TEST")
        _hash(t["command_sha256"])
        tests.append(dict(t))
    need(any(c["mode"] in TEST_MODES for c in criteria) or bool(tests), "TECHNICAL_ACCEPTANCE_REQUIRED")
    imm = {"schema": GOAL_SCHEMA, "task_id": _id(packet["task_id"]),
           "project_id": _id(packet["project_id"]), "goal": _text(packet["goal"], 2500),
           "spec_sha256": _hash(packet["spec_sha256"]), "constraints": constraints,
           "criteria": criteria, "artifacts": artifacts, "tests": tests}
    if "config_sha256" in packet:
        imm["config_sha256"] = _hash(packet["config_sha256"])
    if "gate_contract" in packet:
        imm["gate_contract"]=_seal_gate_contract(packet["gate_contract"],criteria,artifacts,tests,constraints,imm["spec_sha256"])
    return {"immutable": imm, "goal_sha256": ds(imm)}


def verify_goal(sealed, expected_sha256):
    """Verify integrity AND external registry pin; never accept a self-reseal."""
    need(exact(sealed, {"immutable", "goal_sha256"}) and hx(expected_sha256),
         "GOAL_PIN_REQUIRED")
    imm = sealed["immutable"]
    need(type(imm) is dict and imm.get("schema") == GOAL_SCHEMA and
         sealed["goal_sha256"] == expected_sha256 and ds(imm) == expected_sha256,
         "GOAL_INTEGRITY")
    packet = {k: v for k, v in imm.items() if k != "schema"}
    canonical = seal_goal(packet)
    need(canonical == sealed, "GOAL_INTEGRITY")
    return canonical["immutable"]


def checkpoint_goal(sealed, expected_sha256, previous_revision, checkpoint, gate_created_at=None):
    """Create mutable progress bound to immutable goal. Does not dispatch.

    Registry must atomically CAS previous_revision. ``checkpoint`` allows
    last_verified, next_action, phase, refs and optional blocker only. It cannot
    override goal, requirements, model/configuration or acceptance scope.
    Infrastructure recovery is auxiliary, not a new task.
    """
    imm = verify_goal(sealed, expected_sha256)
    need(nat(previous_revision), "INVALID_REVISION")
    need(exact(checkpoint, {"last_verified", "next_action", "phase", "refs"}, {"blocker"}),
         "INVALID_CHECKPOINT_FIELDS")
    phase = checkpoint["phase"]
    need(one(phase, {"production", "diagnostics", "recovery", "verification"}),
         "INVALID_PHASE")
    refs = checkpoint["refs"]
    need(type(refs) is list and len(refs) <= 16, "INVALID_REFS")
    for ref in refs:
        safe_rel(ref)
    need(len(set(refs)) == len(refs), "DUPLICATE_REF")
    blocker = checkpoint.get("blocker")
    blocker = None if blocker is None else _text(blocker, 700)
    out = {"schema": CHECKPOINT_SCHEMA, "task_id": imm["task_id"],
           "project_id": imm["project_id"], "goal_sha256": expected_sha256,
           "revision": previous_revision + 1, "phase": phase,
           "last_verified": _text(checkpoint["last_verified"], 1200),
           "next_action": _text(checkpoint["next_action"], 1200),
           "refs": list(refs), "blocker": blocker,
           "resume_intent": "RETURN_TO_ORIGINAL_GOAL" if phase != "production" else "CONTINUE"}
    if "gate_contract" in imm:
        need(_timestamp(gate_created_at) and gate_created_at>0,"GATE_CHECKPOINT_TIME_REQUIRED")
        out["gate_created_at"]=gate_created_at
    else:need(gate_created_at is None,"UNEXPECTED_GATE_CHECKPOINT_TIME")
    return {"checkpoint": out, "checkpoint_sha256": ds(out)}


def verify_checkpoint(sealed, expected_sha256, saved, expected_revision, expected_checkpoint_sha256):
    """Pin checkpoint and registry revision independently before resume."""
    imm = verify_goal(sealed, expected_sha256)
    need(exact(saved, {"checkpoint", "checkpoint_sha256"}) and hx(expected_checkpoint_sha256),
         "CHECKPOINT_PIN_REQUIRED")
    cp = saved["checkpoint"]
    need(type(cp) is dict and cp.get("schema") == CHECKPOINT_SCHEMA and
         cp.get("goal_sha256") == expected_sha256 and cp.get("task_id") == imm["task_id"] and
         cp.get("project_id") == imm["project_id"] and type(expected_revision) is int and
         expected_revision > 0 and cp.get("revision") == expected_revision and
         saved["checkpoint_sha256"] == expected_checkpoint_sha256 and
         ds(cp) == expected_checkpoint_sha256, "CHECKPOINT_INTEGRITY")
    fields = {k: cp.get(k) for k in ("last_verified", "next_action", "phase", "refs", "blocker")}
    need(checkpoint_goal(sealed, expected_sha256, expected_revision - 1, fields,cp.get("gate_created_at")) == saved,
         "CHECKPOINT_INTEGRITY")
    return dict(cp)


def _metric(value, limit, now_delta=None):
    if value is not None:
        return {"value": value, "target": limit, "state": "MET" if value <= limit else "EXCEEDED"}
    return {"value": None, "target": limit,
            "state": "AWAITING_EVIDENCE_AFTER_TARGET" if now_delta is not None and now_delta > limit else "UNKNOWN"}


def startup_guard(started_at, events, baseline_engine_tokens=None, now=None, session_id=None,
                  prepared_fingerprints=()):
    """Compute advisory startup metrics from trusted, session-bound observations.

    Events:
      {timestamp,type:'tool',source:'native_tool_result',outcome:'success'|
       'failure'|'unknown',useful:bool,receipt_sha256,session_id?,read_fingerprint?,request_timestamp?}
      {timestamp,type:'code',source:'native_code_observation',outcome:'success'|
       'failure'|'unknown',receipt_sha256,action:'read'|'write',session_id?,
       input_tokens?,token_source?:'engine'|'bionic_estimate'}
    Useful flag is set by trusted coordinator after successful result relevance
    check; raw model-request timestamps are not success evidence. Prepared
    fingerprints pin path/range/content, not filename alone. A code observation
    must be a successful targeted actual source action, not scanning files.
    No inferred timing from event ordering alone; no budget enforcement.
    """
    need(_timestamp(started_at) and (now is None or (_timestamp(now) and now >= started_at)),
         "INVALID_START_TIME")
    need(type(events) is list and len(events) <= 10000 and
         (session_id is None or key(session_id)), "INVALID_STARTUP_EVENTS")
    need(baseline_engine_tokens is None or nat(baseline_engine_tokens), "INVALID_ENGINE_BASELINE")
    need(type(prepared_fingerprints) in (list, tuple) and len(prepared_fingerprints) <= 256 and
         all(hx(x) for x in prepared_fingerprints), "INVALID_PREPARED_FINGERPRINTS")
    tool_time = tool_confirmed_time = code_time = write_time = extra = estimate = None
    seen = set(prepared_fingerprints)
    redundant_reads = 0
    latest = started_at
    for e in events:
        need(type(e) is dict and one(e.get("type"), {"tool", "code"}), "INVALID_STARTUP_EVENT")
        common = {"timestamp", "type", "source", "outcome", "receipt_sha256"}
        allowed = {"session_id", "request_timestamp"}
        req = {"useful"} if e["type"] == "tool" else {"action"}
        allowed |= {"read_fingerprint"} if e["type"] == "tool" else {"input_tokens", "token_source"}
        need(exact(e, common | req, allowed), "INVALID_STARTUP_EVENT")
        t = e["timestamp"]
        need(_timestamp(t) and t >= latest and (now is None or t <= now) and hx(e["receipt_sha256"]) and
             one(e["outcome"], {"success", "failure", "unknown"}) and
             (session_id is None or e.get("session_id") == session_id), "STARTUP_EVENT_SCOPE_OR_TIME")
        latest = t
        request_t = e.get("request_timestamp", t)
        need(_timestamp(request_t) and started_at <= request_t <= t, "INVALID_TOOL_REQUEST_TIME")
        if e["type"] == "tool":
            need(e["source"] == "native_tool_result" and type(e["useful"]) is bool and
                 (e.get("read_fingerprint") is None or hx(e["read_fingerprint"])),
                 "UNVERIFIED_TOOL_OBSERVATION")
            if e["outcome"] != "success":
                continue
            if e["useful"] and (tool_time is None or request_t - started_at < tool_time):
                tool_time = request_t - started_at
                tool_confirmed_time = t - started_at
            fp = e.get("read_fingerprint")
            if code_time is None and fp is not None:
                if fp in seen:
                    redundant_reads += 1
                seen.add(fp)
        else:
            need(e["source"] == "native_code_observation" and one(e["action"], {"read", "write"}) and
                 (("input_tokens" not in e and "token_source" not in e) or
                  (nat(e.get("input_tokens")) and one(e.get("token_source"), {"engine", "bionic_estimate"}))),
                 "UNVERIFIED_CODE_OBSERVATION")
            if e["outcome"] != "success":
                continue
            if e["action"] == "write" and write_time is None:
                write_time = t - started_at
            if code_time is None:
                code_time = t - started_at
                if e.get("token_source") == "engine" and baseline_engine_tokens is not None and e["input_tokens"] >= baseline_engine_tokens:
                    extra = e["input_tokens"] - baseline_engine_tokens
                elif e.get("token_source") == "bionic_estimate":
                    estimate = e["input_tokens"]
    delta = (now if now is not None else latest) - started_at
    metrics = {"startup_total_engine_tokens": _metric(baseline_engine_tokens, 15000),
               "first_useful_tool_seconds": _metric(tool_time, 60, delta),
               "first_code_action_seconds": _metric(code_time, 120, delta),
               "extra_preparation_engine_tokens": _metric(extra, 5000)}
    correction = redundant_reads > 0 or any(m["state"] in {"EXCEEDED", "AWAITING_EVIDENCE_AFTER_TARGET"} for m in metrics.values())
    unknown = any(m["state"] == "UNKNOWN" for m in metrics.values())
    return {"status": "ADJUST_NEXT_PACKAGE" if correction else ("INSUFFICIENT_EVIDENCE" if unknown else "WITHIN_TARGETS"),
            "metrics": metrics, "first_code_write_seconds": write_time,
            "first_useful_tool_confirmed_seconds": tool_confirmed_time,
            "preparation_token_source": "engine" if extra is not None else "unknown",
            "bionic_estimate_at_code_start": estimate,
            "redundant_prepared_or_identical_reads": redundant_reads,
            "session_id": session_id, "interrupt_work": False,
            "advice": "Investigate missing/stale context, task relevance and redundant reads; continue useful work." if correction else "Continue production; do not treat absent metrics as zero."}


def _verify_file(root, path, sha, cap):
    try:
        _hash(sha)
        raw = safe_read(root, path, cap)
        need(bool(raw) and digest(raw) == sha, "EVIDENCE_CHANGED_OR_EMPTY")
        return raw
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        raise ValueError("EVIDENCE_UNAVAILABLE_OR_CHANGED") from exc


def acceptance_guard(root, sealed, expected_sha256, review, checkpoint_revision=None, checkpoint_created_at=None, checkpoint_sha256=None):
    """Trusted Dot/operator only; this function is not an authentication layer.

    ``root`` MUST be resolved from the trusted, goal-scoped existing registry.
    Review fields: schema, reviewer='dot', task_id, project_id, goal_sha256,
    reviewed_at, artifacts [{id,path,sha256}], criteria [{id,mode,outcome,
    path,sha256,finding}], tests [{id,mode,receipt_path,receipt_sha256}],
    blocking_defects (list of safe defect IDs). Criterion outcome must be
    'verified'; missing, failed, stale, wrong mode or absent test -> not accepted.
    Test receipt JSON exact fields: schema, task_id, project_id, goal_sha256,
    test_id, execution_id, mode, command_sha256, exit_code, source; source is
    native_terminal for LIVE, or native_terminal/ deterministic_local_aggregate
    for OFFLINE. The trusted caller captures genuine receipt and review from
    independent observation, not from model claims. Review itself can be stored
    by existing registry, bound to goal; this function makes no writes.
    New gate-contract tasks require parent-run v2 receipts, exact review cycle
    and actual checkpoint revision supplied by SupervisorOperator, plus the
    bounded output evidence file containing the literal success-only marker.
    The guard reads/hashes those bytes; it never stores or returns raw output.
    No runner or automatic shell approval is included; trustworthy Dot capture
    of the observed argv/exit/mode/execution and output file remains required.
    """
    imm = verify_goal(sealed, expected_sha256)
    root = Path(root)
    need(root.is_absolute() and root.is_dir() and root.resolve() == root,
         "PROJECT_ROOT_UNAVAILABLE")
    required = {"schema", "reviewer", "task_id", "project_id", "goal_sha256", "reviewed_at", "artifacts",
                "criteria", "tests", "blocking_defects"}
    contract=imm.get("gate_contract")
    if contract:required.add("gate_review")
    need(exact(review, required) and review["schema"] == REVIEW_SCHEMA and review["reviewer"] == "dot" and
         (review["task_id"], review["project_id"], review["goal_sha256"]) ==
         (imm["task_id"], imm["project_id"], expected_sha256) and _timestamp(review["reviewed_at"]),
         "TRUSTED_DOT_REVIEW_REQUIRED")
    defects = review["blocking_defects"]
    need(type(defects) is list and len(defects) <= 64 and all(key(x) for x in defects) and
         len(set(defects)) == len(defects), "INVALID_DEFECTS")
    gaps, hard = [], []
    gates={};by_test={};abandoned={};cycle=None;gate_evidence={};execution_ids=set()
    if contract:
        gates={g["id"]:g for g in contract["gates"]}
        by_test={t:g for g in gates.values() for t in g["tests"]}
        gr=review["gate_review"]
        need(exact(gr,{"cycle","checkpoint_revision","checkpoint_sha256","abandoned"}) and key(gr["cycle"]) and
             type(checkpoint_revision) is int and checkpoint_revision>=0 and type(gr["checkpoint_revision"]) is int and
             gr["checkpoint_revision"]==checkpoint_revision and hx(checkpoint_sha256) and gr["checkpoint_sha256"]==checkpoint_sha256 and
             _timestamp(checkpoint_created_at) and 0<checkpoint_created_at<=review["reviewed_at"],
             "TRUSTED_GATE_REVIEW_REQUIRED")
        cycle=gr["cycle"]
        for item in _unique(gr["abandoned"],{"id"},64,"INVALID_GATE_ABANDONMENT"):
            need(exact(item,{"id","reason"}) and item["id"] in gates,"INVALID_GATE_ABANDONMENT")
            abandoned[item["id"]]=_text(item["reason"],1000)
            hard.append("gate_abandoned:"+item["id"])
    artifacts = {a["id"]: a for a in imm["artifacts"]}
    criteria = {c["id"]: c for c in imm["criteria"]}
    tests = {t["id"]: t for t in imm["tests"]}
    done_a, done_c, done_t = set(), set(), set()
    artifact_hashes={}
    def capture(path,sha):
        need(path not in gate_evidence or gate_evidence[path]==sha,"GATE_EVIDENCE_CONFLICT")
        gate_evidence[path]=sha
    if contract:
        if not gate_spec_current(root,imm):hard.append("gate_spec_changed")
        else:
            for ref in contract["spec_refs"]:capture(ref["path"],ref["sha256"])
    for a in _unique(review["artifacts"], {"id"}, 64, "INVALID_ARTIFACT_REVIEW"):
        expected = artifacts.get(a["id"])
        need(exact(a, {"id", "path", "sha256"}) and expected is not None and a["path"] == expected["path"],
             "ARTIFACT_OUTSIDE_TASK")
        try:
            _verify_file(root, a["path"], a["sha256"], LIMIT_ARTIFACT)
            done_a.add(a["id"]);artifact_hashes[a["id"]]=a["sha256"]
            if contract:capture(a["path"],a["sha256"])
        except ValueError:
            hard.append("artifact_invalid:" + a["id"])
    for c in _unique(review["criteria"], {"id"}, 64, "INVALID_CRITERION_REVIEW"):
        expected = criteria.get(c["id"])
        need(exact(c, {"id", "mode", "outcome", "path", "sha256", "finding"}) and expected is not None and
             one(c["outcome"], {"verified", "failed"}) and one(c["mode"], MODES), "CRITERION_OUTSIDE_TASK")
        _text(c["finding"], 1000)
        if c["outcome"] != "verified" or c["mode"] != expected["mode"]:
            hard.append("criterion_failed_or_wrong_mode:" + c["id"])
            continue
        try:
            _verify_file(root, c["path"], c["sha256"], LIMIT_ARTIFACT)
            done_c.add(c["id"])
            if contract:capture(c["path"],c["sha256"])
        except ValueError:
            hard.append("criterion_evidence_invalid:" + c["id"])
    for t in _unique(review["tests"], {"id"}, 64, "INVALID_TEST_REVIEW"):
        expected = tests.get(t["id"])
        need(exact(t, {"id", "mode", "receipt_path", "receipt_sha256"}) and expected is not None and
             one(t["mode"], TEST_MODES), "TEST_OUTSIDE_TASK")
        try:
            proof = parse(_verify_file(root, t["receipt_path"], t["receipt_sha256"], LIMIT_RECEIPT).decode("utf-8"))
            pfields = {"schema", "task_id", "project_id", "goal_sha256", "test_id", "execution_id",
                       "mode", "command_sha256", "exit_code", "source"}
            if contract:
                pfields|={"gate_id","gate_sha256","review_cycle","checkpoint_revision","checkpoint_sha256","parent_verified","expected_marker",
                          "expect_matched","output_path","output_sha256","output_bytes","started_at","finished_at","artifact_sha256s","cwd","argv"}
            need(exact(proof, pfields) and proof["schema"] == (GATE_RECEIPT_SCHEMA if contract else TEST_RECEIPT_SCHEMA) and
                 (proof["task_id"], proof["project_id"], proof["goal_sha256"]) ==
                 (imm["task_id"], imm["project_id"], expected_sha256) and proof["test_id"] == t["id"] and
                 key(proof["execution_id"]) and proof["mode"] == t["mode"] == expected["mode"] and
                 proof["command_sha256"] == expected["command_sha256"] and type(proof["exit_code"]) is int and
                 proof["exit_code"] == 0 and one(proof["source"], {"native_terminal"} if t["mode"] == "LIVE" else
                                                               {"native_terminal", "deterministic_local_aggregate"}),
                 "TEST_RECEIPT_UNVERIFIED")
            if contract:
                gate=by_test[t["id"]];oracle=gate["oracle"]
                need(proof["gate_id"]==gate["id"] and proof["gate_sha256"]==ds(gate) and
                     proof["review_cycle"]==cycle and type(proof["checkpoint_revision"]) is int and proof["checkpoint_revision"]==checkpoint_revision and proof["checkpoint_sha256"]==checkpoint_sha256 and
                     proof["parent_verified"] is True and proof["expected_marker"]==oracle["expected_marker"] and proof["expect_matched"] is True and
                     proof["cwd"]==oracle["cwd"] and proof["argv"]==oracle["argv"] and hx(proof["output_sha256"]) and type(proof["output_bytes"])is int and
                     len(oracle["expected_marker"].encode("utf-8"))<=proof["output_bytes"]<=LIMIT_GATE_OUTPUT and
                     _timestamp(proof["started_at"]) and _timestamp(proof["finished_at"]) and 0<checkpoint_created_at<=proof["started_at"]<=proof["finished_at"]<=review["reviewed_at"] and
                     proof["execution_id"] not in execution_ids and set(gate["artifacts"])<=artifact_hashes.keys() and
                     type(proof["artifact_sha256s"]) is dict and proof["artifact_sha256s"]=={k:artifact_hashes[k] for k in gate["artifacts"]},
                     "GATE_PARENT_RECEIPT_UNVERIFIED")
                # Dot captures the bounded actual parent-run output in project
                # evidence; we independently read and verify its literal line,
                # not the receipt's matched boolean or a model's summary.
                raw_output=_verify_file(root,proof["output_path"],proof["output_sha256"],LIMIT_GATE_OUTPUT)
                need(len(raw_output)==proof["output_bytes"] and
                     oracle["expected_marker"] in raw_output.decode("utf-8","strict").splitlines(),
                     "GATE_EXPECTATION_NOT_OBSERVED")
                capture(proof["output_path"],proof["output_sha256"])
                cwd=root if oracle["cwd"]=="." else root/oracle["cwd"]
                need(cwd.is_dir() and cwd.resolve()==cwd,"GATE_CWD_UNVERIFIED")
                for dep in oracle["inputs"]:
                    _verify_file(root,dep["path"],dep["sha256"],LIMIT_ARTIFACT)
                    capture(dep["path"],dep["sha256"])
                execution_ids.add(proof["execution_id"]);capture(t["receipt_path"],t["receipt_sha256"])
            done_t.add(t["id"])
        except (ValueError, TypeError, UnicodeError, KeyError):
            hard.append("test_failed_or_invalid_receipt:" + t["id"])
    gaps.extend("artifact_missing:" + x for x in artifacts if x not in done_a)
    gaps.extend("criterion_missing:" + x for x in criteria if x not in done_c)
    gaps.extend("test_missing:" + x for x in tests if x not in done_t)
    hard.extend("blocking_defect:" + x for x in defects)
    met_gates=set()
    if contract:
        candidates={gid:g for gid,g in gates.items() if gid not in abandoned and
                    set(g["criteria"])<=done_c and set(g["artifacts"])<=done_a and set(g["tests"])<=done_t}
        while candidates:
            ready={k for k,v in candidates.items() if set(v["needs"])<=met_gates}
            if not ready:break
            met_gates.update(ready)
            for k in ready:candidates.pop(k)
        gaps.extend("gate_missing:"+gid for gid in gates if gid not in met_gates)
    # A missing artifact means no stage output exists. Explicit failure, invalid
    # evidence or blocking defect never receives a successful stage label.
    if hard or set(artifacts) != done_a:
        stage = "BLOCKED"
    else:
        def mode_done(mode):
            c = {k for k, v in criteria.items() if v["mode"] == mode}
            t = {k for k, v in tests.items() if v["mode"] == mode}
            return bool(c or t) and c <= done_c and t <= done_t
        offline = mode_done("OFFLINE")
        live = mode_done("LIVE")
        offline_required = any(v["mode"] == "OFFLINE" for v in list(criteria.values()) + list(tests.values()))
        # Never claim LIVE_PASS if mandatory offline gates remain missing.
        stage = "LIVE_PASS" if live and (offline or not offline_required) else "OFFLINE_PASS" if offline else "BLOCKED"
    accepted = not hard and not gaps and stage != "BLOCKED"
    result={"status": "ACCEPTED" if accepted else ("BLOCKED" if contract else stage),
            "verification_status": stage, "accepted": accepted,
            "goal_sha256": expected_sha256, "task_id": imm["task_id"],
            "gaps": hard + gaps, "verified_artifacts": sorted(done_a),
            "verified_criteria": sorted(done_c), "verified_tests": sorted(done_t),
            "review_sha256": ds(review), "auto_dispatch": False}
    if contract:
        result.update(gate_review_cycle=cycle,gate_checkpoint_revision=checkpoint_revision,gate_checkpoint_sha256=checkpoint_sha256,
                      gate_checkpoint_at=checkpoint_created_at,gate_reviewed_at=review["reviewed_at"],verified_gates=sorted(met_gates),
                      abandoned_gates=[{"id":k,"reason":v} for k,v in abandoned.items()],
                      gate_cwds=sorted({g["oracle"]["cwd"] for g in gates.values() if g["kind"]=="runnable"}),
                      gate_evidence=[{"path":k,"sha256":v} for k,v in sorted(gate_evidence.items())])
    return current_gate_acceptance(root,result,checkpoint_revision,checkpoint_sha256) if contract else result


def current_gate_acceptance(root,result,checkpoint_revision,checkpoint_sha256=None):
    """Passive fail-closed reread for persisted new-policy acceptance only."""
    if type(result)is not dict or "gate_review_cycle" not in result or not result.get("accepted"):return result
    stale=(result.get("gate_checkpoint_revision")!=checkpoint_revision or
           (checkpoint_sha256 is not None and result.get("gate_checkpoint_sha256")!=checkpoint_sha256))
    try:
        for rel in result.get("gate_cwds",[]):
            if rel!=".":safe_rel(rel)
            cwd=Path(root) if rel=="." else Path(root)/rel
            need(cwd.is_dir() and cwd.resolve()==cwd,"GATE_CWD_UNVERIFIED")
        refs=result.get("gate_evidence")
        need(type(refs)is list and bool(refs),"GATE_EVIDENCE_MISSING")
        for ref in refs:
            need(exact(ref,{"path","sha256"}),"GATE_EVIDENCE_INVALID")
            _verify_file(Path(root),ref["path"],ref["sha256"],LIMIT_ARTIFACT)
    except (ValueError,OSError,TypeError,KeyError):stale=True
    if not stale:return result
    return {**result,"status":"BLOCKED","accepted":False,"verification_status":"BLOCKED",
            "gaps":[*result.get("gaps",[]),"gate_acceptance_stale"]}


@functools.lru_cache(maxsize=1)
def _session_analytics():
    """Reuse sibling RC1 analytics without polluting sys.path or copying it."""
    path = Path(__file__).resolve().parent.parent / "shared" / "session_analytics.py"
    spec = importlib.util.spec_from_file_location("harness3_shared_session_analytics", path)
    need(spec is not None and spec.loader is not None, "SESSION_ANALYTICS_UNAVAILABLE")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def startup_from_export(rows, session_id, started_at, task_paths, code_paths,
                        baseline_engine_tokens=None, now=None, prepared_fingerprints=()):
    """Read an existing exported Bionic event stream, without raw content output.

    ``rows`` are from ONE trusted export whose session identity the caller has
    verified. Uses the existing shared analytics stamp/classify/hash helpers.
    Only exactly declared project-relative paths make a successful read/search
    or edit useful. Match call and result IDs; duplicates/unpaired results do
    not create evidence. Native opaque shell commands require the operator to
    provide explicitly reviewed events directly to startup_guard. No attempts
    to parse arbitrary shell command strings or infer engine token counts from
    Bionic context estimates. Returns the same advisory metrics as startup_guard
    plus counts of paired/unpaired/unknown results.
    """
    need(key(session_id) and _timestamp(started_at) and type(rows) is list and len(rows) <= 30000,
         "INVALID_SESSION_EXPORT")
    for paths in (task_paths, code_paths):
        need(type(paths) is list and len(paths) <= 256, "INVALID_TASK_PATHS")
        for path in paths:
            safe_rel(path)
    code_paths = set(code_paths)
    useful_paths = set(task_paths) | code_paths
    a = _session_analytics()
    reads = {"read_file_lines", "read_file_chars", "search_file_line", "list_dir", "list_directory"}
    source_reads = reads - {"list_dir", "list_directory"}
    writes = {"write_file", "write_file_lines", "edit_file", "replace_file", "replace_file_lines", "apply_patch"}
    pending, used, invalid = {}, set(), set()
    observations = []
    paired = unknown = unpaired = invalid_timestamp = 0
    # Duplicate request IDs invalidate that call even if the second copy comes
    # after its result. Delay final metrics until all duplicates are known.
    recorded = []
    for row in rows:
        need(type(row) is dict and row.get("session_id",session_id) == session_id, "SESSION_EXPORT_SCOPE_MISMATCH")
        rawtime = row.get("time_msk", row.get("time"))
        if type(rawtime) is str and (rawtime.endswith("Z") or len(rawtime)>=6 and rawtime[-6] in "+-" and rawtime[-3] == ":"):
            # Python3.9 fromisoformat does not parse Z. Same explicit UTC time.
            if rawtime.endswith("Z"):
                t = a.stamp({"time":rawtime[:-1] + "+00:00"})
            else:
                t = a.stamp(row)
        else:
            t = None
        if not _timestamp(t) or t < started_at or (now is not None and t > now):
            invalid_timestamp += 1
            continue
        parts = row.get("parts",[])
        if not parts and row.get("type") in ("toolCallRequest","toolCallResult"):
            parts = [dict(row,uniqueToolCallId=row.get("call_id"),name=row.get("tool"),parameters=row.get("request"))]
        if type(parts) is not list:
            continue
        for part in parts:
            if type(part) is not dict or part.get("type") not in ("toolCallRequest","toolCallResult"):
                continue
            cid = part.get("uniqueToolCallId")
            if type(cid) is not str or not cid or len(cid)>256:
                unpaired += 1
                continue
            k = part["type"]
            # Trusted native export pairs tool calls (assistant role) with actual
            # tool-result records. Flat exporter events may omit the role, but
            # ordinary message parts may not impersonate a tool result.
            expected_role = "assistant" if k == "toolCallRequest" else "tool"
            if row.get("role") != expected_role and not (row.get("role") is None and row.get("type") == k):
                invalid.add(cid)
                pending.pop(cid,None)
                unpaired += 1
                continue
            if k == "toolCallRequest":
                if cid in used or cid in pending or cid in invalid:
                    invalid.add(cid)
                    pending.pop(cid,None)
                    unpaired += 1
                else:
                    name = part.get("name")
                    params = part.get("parameters")
                    pending[cid] = (name, params, t)
                continue
            if cid not in pending:
                unpaired += 1
                if cid in used:
                    invalid.add(cid)
                continue
            name, params, before = pending.pop(cid)
            used.add(cid)
            if t < before or type(name) is not str:
                invalid.add(cid)
                unpaired += 1
                continue
            res = part.get("result")
            try:
                code = a.classify(res,name)
                fingerprint = a.hash_obj([name,params,res])
                receipt = a.hash_obj([session_id,cid,before,t,fingerprint])
            except (TypeError, ValueError, RecursionError):
                invalid.add(cid);unpaired+=1;continue
            path = params.get("path") if type(params) is dict else None
            relevant = type(path) is str and path in useful_paths and name in (reads | writes)
            outcome = "success" if code == "success" else "failure" if code == "error" else "unknown"
            e = dict(timestamp=t, request_timestamp=before,type="tool",source="native_tool_result",outcome=outcome,
                     useful=relevant,receipt_sha256=receipt, session_id=session_id)
            if name in reads:
                e["read_fingerprint"] = fingerprint
            code_event = None
            if type(path) is str and path in code_paths and name in (source_reads | writes):
                code_event = dict(timestamp=t,request_timestamp=before,type="code",source="native_code_observation",
                                  outcome=outcome,action="write" if name in writes else "read",receipt_sha256=receipt,
                                  session_id=session_id)
                # Estimates are metadata only; never supply engine tokens.
                if nat(row.get("context_total")):
                    code_event.update(input_tokens=row["context_total"],token_source="bionic_estimate")
            recorded.append((cid,e,code_event))
    for cid,e,c in recorded:
        if cid in invalid:
            continue
        paired += 1
        if e["outcome"] == "unknown":unknown += 1
        observations.append(e)
        if c:observations.append(c)
    observations.sort(key=lambda e:e["timestamp"])
    result = startup_guard(started_at,observations,baseline_engine_tokens,now,session_id,prepared_fingerprints)
    result["export_observations"] = {"paired":paired,"unknown_outcome":unknown,
                                      "unpaired":unpaired+len(pending),"duplicate_or_invalid_ids":len(invalid),
                                      "rows_without_valid_time":invalid_timestamp}
    return result
