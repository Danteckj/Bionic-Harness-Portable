"""Plan one safe route from an explicit task and a trusted, injected observation.

No IO except reading the bundled profile; no dispatch, reservation, model load, or
session changes. A PLAN is not permission to bypass resource/verification guards.
"""
from __future__ import annotations
import json
from fractions import Fraction
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Tuple

CAPS = {
    "tools": {"tool_calls"}, "data": {"data"}, "code": {"code", "file_rw"},
    "architecture": {"architecture"}, "image": {"image_render"},
    "video": {"video_render"}, "scene": {"scene_render"},
    "verify": {"verify"}, "resources": {"resource_probe"},
}
ROLES = {"local_agent","codex","cloud_agent","comfyui","blender","verifier","resource_manager"}
MODEL_ROLES = {"local_agent","codex","cloud_agent"}
SOURCES = {"synthetic","public","owner","project"}
PRIVACY = {"public","internal","confidential"}
_SLUG = re.compile(r"[a-z0-9][a-z0-9_.-]{0,80}\Z")
def _slug(v):
    return isinstance(v,str) and _SLUG.fullmatch(v) is not None
def _number(v):
    return (type(v) is int and 0 <= v < 2**53) or (type(v) is float and math.isfinite(v) and v >= 0)
def _int(v, lower=0):
    return type(v) is int and v >= lower
def _labels(v):
    return type(v) in (tuple,frozenset) and all(_slug(x) for x in v) and len(v)==len(set(v))

@dataclass(frozen=True)
class TaskSpec:
    project: str
    task_id: str
    kind: str
    profile: str
    source: str
    privacy: str
    input_tokens: int = 0  # new tokens, excludes executor's current context
    output_tokens: int = 0
    tool_tokens: int = 0
    complexity: int = 1  # 1..3
    required_caps: Tuple[str,...] = ()
    cloud_opt_in: bool = False  # trusted owner policy, not a model decision
    producer_group: Optional[str] = None  # mandatory for independent verification

@dataclass(frozen=True)
class Executor:
    executor_id: str
    group: str  # stable principal/backend identity, not its alias or session ID
    role: str
    host: str  # mac | samedi | cloud
    data_boundary: str  # local | cloud; cloud-backed Mac CLI is cloud
    state: str  # ready | offline | busy | unknown
    observed_at: float  # from trusted availability/capability observer
    verified_caps: Tuple[str,...] = ()
    max_complexity: int = 1
    measured_window: Optional[int] = None
    used_tokens: Optional[int] = None
    cloud_quota_available: Optional[bool] = None
    requires_gpu: bool = False
    gpu_admission: str = "unknown"  # available | wait | unknown; advisory
    success_count: int = 0
    trial_count: int = 0

@dataclass(frozen=True)
class Snapshot:
    executors: Tuple[Executor,...]
    observed_at: float
    # Hard-coded maximum in route prevents caller from accepting unbounded stale data.
    max_age_s: int = 60

@dataclass(frozen=True)
class RouteDecision:
    status: str
    executor_id: Optional[str]
    reasons: Tuple[str,...]
    rejections: dict = field(default_factory=dict)
    needs_gpu_admission: bool = False

def load_profile(name):
    if name not in ("agent","creative"): raise ValueError("unknown profile")
    p=json.loads((Path(__file__).parent / "profiles" / (name+".json")).read_text(encoding="utf-8"))
    ok=(p["id"]==name and p["schema"]==1 and p["status"]=="provisional" and
        p["default_model"] is None and set(p["allow"])==set(p["preferences"]) and
        all(k in CAPS and v and len(set(v))==len(v) and set(v)<=ROLES
            for k,v in p["preferences"].items()))
    if not ok: raise ValueError("invalid profile")
    return p

def _task_ok(t):
    return (isinstance(t,TaskSpec) and _slug(t.project) and _slug(t.task_id) and
            _slug(t.kind) and t.kind in CAPS and t.profile in ("agent","creative") and
            _slug(t.source) and t.source in SOURCES and _slug(t.privacy) and t.privacy in PRIVACY and
            type(t.cloud_opt_in) is bool and _int(t.complexity,1) and t.complexity<=3 and
            _labels(t.required_caps) and all(_int(v) for v in (t.input_tokens,t.output_tokens,t.tool_tokens)) and
            (t.producer_group is None or _slug(t.producer_group)))

def _valid(e):
    return (isinstance(e,Executor) and _slug(e.executor_id) and _slug(e.group) and
            _slug(e.role) and e.role in ROLES and e.host in ("mac","samedi","cloud") and
            e.data_boundary in ("local","cloud") and e.state in ("ready","busy","offline","unknown") and
            _number(e.observed_at) and _labels(e.verified_caps) and _int(e.max_complexity,1) and
            e.max_complexity<=3 and type(e.requires_gpu) is bool and
            e.gpu_admission in ("available","wait","unknown") and
            all(n is None or _int(n) for n in (e.measured_window,e.used_tokens)) and
            (e.cloud_quota_available is None or type(e.cloud_quota_available) is bool) and
            _int(e.success_count) and _int(e.trial_count) and e.success_count<=e.trial_count)

def _fresh(ts, now, max_age):
    return 0 <= now-ts <= max_age

def route(task: TaskSpec,snapshot: Snapshot,*,now: float) -> RouteDecision:
    stop=lambda why: RouteDecision("BLOCKED",None,(why,))
    if not _task_ok(task): return stop("INVALID_TASK")
    try:
        p=load_profile(task.profile)
    except (ValueError,OSError,KeyError,TypeError):
        return stop("INVALID_PROFILE")
    if task.kind not in p["allow"]: return stop("PROFILE_MISMATCH")
    if task.kind=="verify" and not task.producer_group: return stop("UNKNOWN_PRODUCER")
    if (not _number(now) or not isinstance(snapshot,Snapshot) or not _number(snapshot.observed_at)
        or not _int(snapshot.max_age_s,1) or snapshot.max_age_s>300
        or not _fresh(snapshot.observed_at, now, snapshot.max_age_s)
        or type(snapshot.executors) is not tuple or len(snapshot.executors)>128):
        return stop("INVALID_OR_STALE_SNAPSHOT")
    if any(not _valid(e) for e in snapshot.executors): return stop("INVALID_EXECUTOR")
    if len({e.executor_id for e in snapshot.executors})!=len(snapshot.executors): return stop("DUPLICATE_ID")
    # Different aliases for a principal must not declare different privacy boundaries.
    boundaries={}
    for e in snapshot.executors:
        effective_cloud = e.data_boundary=="cloud" or e.host=="cloud" or e.role in ("codex","cloud_agent")
        if e.group in boundaries and boundaries[e.group]!=effective_cloud: return stop("CONFLICTING_BOUNDARY")
        boundaries[e.group]=effective_cloud
    rejects={}; eligible=[]; prefs=p["preferences"][task.kind]
    for e in snapshot.executors:
        why=[]
        cloud=boundaries[e.group]
        if e.role not in prefs: why.append("ROLE")
        if e.role=="local_agent" and cloud: why.append("LOCAL_ROLE_REMOTE")
        if not _fresh(e.observed_at,now,snapshot.max_age_s): why.append("STALE_EXECUTOR")
        if e.state!="ready": why.append("EXECUTOR_"+e.state.upper())
        if cloud and (not task.cloud_opt_in or task.privacy=="confidential"): why.append("CLOUD_POLICY")
        # A local project/file cannot be exported merely by marking it public.
        # All cloud destinations require this task's opt-in for every source.
        if cloud and e.cloud_quota_available is not True: why.append("QUOTA_UNAVAILABLE")
        if e.max_complexity < task.complexity: why.append("COMPLEXITY")
        need=CAPS[task.kind].union(task.required_caps)
        if not need.issubset(e.verified_caps): why.append("MISSING_VERIFIED_CAPS")
        if task.kind=="verify" and e.group==task.producer_group: why.append("NOT_INDEPENDENT")
        if e.role in MODEL_ROLES or e.measured_window is not None:
            demand=task.input_tokens+task.output_tokens+task.tool_tokens
            if (not e.measured_window or e.used_tokens is None or demand<=0): why.append("CONTEXT_UNKNOWN")
            elif e.used_tokens+demand >= min(e.measured_window,180000): why.append("CONTEXT_LIMIT")
        # Missing a GPU flag on a render service must not turn it into a CPU permit.
        render_needs_gpu = task.kind in ("image","video","scene") and "verified_cpu_render" not in e.verified_caps
        if render_needs_gpu and not e.requires_gpu: why.append("UNVERIFIED_COMPUTE_BACKEND")
        if e.requires_gpu and e.gpu_admission!="available": why.append("WAIT_GPU_ADMISSION")
        if why: rejects[e.executor_id]=tuple(why); continue
        # History only after role/boundary policy. Laplace smoothing avoids treating 1/1 as certainty.
        hist=Fraction(e.success_count+1,e.trial_count+2)
        owner_data=(task.source in ("owner","project") and task.kind in ("tools","data"))
        score=(int(task.profile=="creative" and task.kind=="tools" and e.requires_gpu),
               int(owner_data and cloud),prefs.index(e.role),-hist,e.executor_id)
        eligible.append((score,e))
    if not eligible:
        waiting={"EXECUTOR_BUSY","EXECUTOR_OFFLINE","QUOTA_UNAVAILABLE","WAIT_GPU_ADMISSION"}
        wait=any(set(rr).issubset(waiting) for rr in rejects.values())
        return RouteDecision("WAIT" if wait else "BLOCKED",None,("NO_ELIGIBLE_EXECUTOR",),rejects)
    _,best=min(eligible,key=lambda item:item[0])
    return RouteDecision("PLAN",best.executor_id,("MATCHED_ROLE_AND_VERIFIED_CAPS","POLICY_AND_CAPACITY_OK"),rejects,best.requires_gpu)
