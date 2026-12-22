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
import functools
import importlib.util
from pathlib import Path

from adaptive_runtime import digest, parse, safe_read, safe_rel, txt
from completion_guard import ds, exact, hx, key, nat, need, one, uid

VERSION = "3.2.0"
GOAL_SCHEMA = "supervisor.goal/v1"
CHECKPOINT_SCHEMA = "supervisor.checkpoint/v1"
REVIEW_SCHEMA = "supervisor.review/v1"
TEST_RECEIPT_SCHEMA = "supervisor.test-receipt/v1"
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
    need(exact(packet, required, {"config_sha256"}), "INVALID_GOAL_FIELDS")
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


def checkpoint_goal(sealed, expected_sha256, previous_revision, checkpoint):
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
    need(checkpoint_goal(sealed, expected_sha256, expected_revision - 1, fields) == saved,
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


def acceptance_guard(root, sealed, expected_sha256, review):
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
    """
    imm = verify_goal(sealed, expected_sha256)
    root = Path(root)
    need(root.is_absolute() and root.is_dir() and root.resolve() == root,
         "PROJECT_ROOT_UNAVAILABLE")
    required = {"schema", "reviewer", "task_id", "project_id", "goal_sha256", "reviewed_at", "artifacts",
                "criteria", "tests", "blocking_defects"}
    need(exact(review, required) and review["schema"] == REVIEW_SCHEMA and review["reviewer"] == "dot" and
         (review["task_id"], review["project_id"], review["goal_sha256"]) ==
         (imm["task_id"], imm["project_id"], expected_sha256) and _timestamp(review["reviewed_at"]),
         "TRUSTED_DOT_REVIEW_REQUIRED")
    defects = review["blocking_defects"]
    need(type(defects) is list and len(defects) <= 64 and all(key(x) for x in defects) and
         len(set(defects)) == len(defects), "INVALID_DEFECTS")
    gaps, hard = [], []
    artifacts = {a["id"]: a for a in imm["artifacts"]}
    criteria = {c["id"]: c for c in imm["criteria"]}
    tests = {t["id"]: t for t in imm["tests"]}
    done_a, done_c, done_t = set(), set(), set()
    for a in _unique(review["artifacts"], {"id"}, 64, "INVALID_ARTIFACT_REVIEW"):
        expected = artifacts.get(a["id"])
        need(exact(a, {"id", "path", "sha256"}) and expected is not None and a["path"] == expected["path"],
             "ARTIFACT_OUTSIDE_TASK")
        try:
            _verify_file(root, a["path"], a["sha256"], LIMIT_ARTIFACT)
            done_a.add(a["id"])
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
            need(exact(proof, pfields) and proof["schema"] == TEST_RECEIPT_SCHEMA and
                 (proof["task_id"], proof["project_id"], proof["goal_sha256"]) ==
                 (imm["task_id"], imm["project_id"], expected_sha256) and proof["test_id"] == t["id"] and
                 key(proof["execution_id"]) and proof["mode"] == t["mode"] == expected["mode"] and
                 proof["command_sha256"] == expected["command_sha256"] and type(proof["exit_code"]) is int and
                 proof["exit_code"] == 0 and one(proof["source"], {"native_terminal"} if t["mode"] == "LIVE" else
                                                               {"native_terminal", "deterministic_local_aggregate"}),
                 "TEST_RECEIPT_UNVERIFIED")
            done_t.add(t["id"])
        except (ValueError, TypeError, UnicodeError, KeyError):
            hard.append("test_failed_or_invalid_receipt:" + t["id"])
    gaps.extend("artifact_missing:" + x for x in artifacts if x not in done_a)
    gaps.extend("criterion_missing:" + x for x in criteria if x not in done_c)
    gaps.extend("test_missing:" + x for x in tests if x not in done_t)
    hard.extend("blocking_defect:" + x for x in defects)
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
    return {"status": "ACCEPTED" if accepted else stage,
            "verification_status": stage, "accepted": accepted,
            "goal_sha256": expected_sha256, "task_id": imm["task_id"],
            "gaps": hard + gaps, "verified_artifacts": sorted(done_a),
            "verified_criteria": sorted(done_c), "verified_tests": sorted(done_t),
            "review_sha256": ds(review), "auto_dispatch": False}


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
