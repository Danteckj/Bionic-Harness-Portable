"""Harness 3.2 recovery coordinator; trusted operator interface, not a Bionic MCP action.

Uses the existing stage6-intake.sqlite and a process-safe lock in its private state
folder. Never writes the Bionic session DB, submits a model, starts a server, or
changes connection settings itself. The operator supplies *native* action callbacks
and verified session evidence. Call tick() from the existing scheduler (30s default)
or run_loop() from that scheduler's existing worker; do not start a second service.

Rejoin/resume callbacks receive the immutable task and a durable operation key. They
must recheck the native action-time safety conditions and use the exact same task,
checkpoint and key. FAILED_NO_SIDE_EFFECT is a positive attestation that nothing was
submitted or partially changed. An exception/crash or missing receipt is UNKNOWN,
not a failure safe to retry. Only observed session activity/completion verifies resume.
"""
from __future__ import annotations

import dataclasses
import fcntl
import json
import math
import os
import re
import stat
import subprocess
import time
import sqlite3
import uuid
from pathlib import Path
from typing import Optional

import stage6_intake as intake
import stage4_resources as resources

VERSION = "3.2.0"
POLL_SECONDS = 30
MAX_FAILED = 3
OBS_TTL = 30
MODEL_STATES = {"IDLE", "BUSY", "MISSING", "UNKNOWN"}
SESSION_STATES = {"ACTIVE", "QUEUED", "FAILED", "STOPPED", "COMPLETE", "UNKNOWN"}
LINK_STATES = {"CONNECTED", "DISCONNECTED", "UNKNOWN"}
ERROR_KINDS = {"PEER_KEEPALIVE_TIMEOUT", "NETWORK_CONNECTION_FAILED", "NONE", "UNKNOWN"}
RECEIPTS = {"SUCCEEDED", "FAILED_NO_SIDE_EFFECT", "UNCERTAIN"}
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def ident(x):
    if not isinstance(x, str) or not IDENT.fullmatch(x):return False
    try:_, sensitive=intake.redact_request(x)
    except (ValueError,TypeError):return False
    return not sensitive


def digest(x):
    return isinstance(x, str) and bool(HEX.fullmatch(x))


def count(x):
    return type(x) is int and 0 <= x < 2**31


def stamp(x):
    return type(x) in (float, int) and math.isfinite(x) and x >= 0


@dataclasses.dataclass(frozen=True)
class RecoveryTask:
    project_id: str
    task_id: str
    session_id: str
    goal_sha256: str
    checkpoint_sha256: str
    expected_model: str
    checkpoint_revision: int = 1
    expected_context: Optional[int] = None

    def __post_init__(self):
        require(all(ident(x) for x in (self.project_id, self.task_id, self.session_id, self.expected_model)), "INVALID_RECOVERY_ID")
        require(digest(self.goal_sha256) and digest(self.checkpoint_sha256), "INVALID_RECOVERY_HASH")
        require(count(self.checkpoint_revision) and self.checkpoint_revision > 0, "INVALID_CHECKPOINT_REVISION")
        require(self.expected_context is None or count(self.expected_context) and self.expected_context > 0, "INVALID_MODEL_CONTEXT")

    def identity(self):
        # Session may be adopted only by verified resume receipt; configuration and goal never change.
        return intake.sha([self.project_id, self.task_id, self.goal_sha256, self.expected_model, self.expected_context])


@dataclasses.dataclass(frozen=True)
class Observation:
    observed_at: float
    source: str
    bionic_online: Optional[bool] = None
    samedi_online: Optional[bool] = None
    link_state: str = "UNKNOWN"
    model_id: Optional[str] = None
    model_state: str = "UNKNOWN"
    model_queued: Optional[int] = None
    model_context: Optional[int] = None
    other_active: Optional[int] = None
    session_id: Optional[str] = None
    task_id: Optional[str] = None
    goal_sha256: Optional[str] = None
    checkpoint_sha256: Optional[str] = None
    session_state: str = "UNKNOWN"
    link_error: str = "UNKNOWN"
    # True only when the native action-time probe can enumerate all active/queued remote
    # tasks, not merely the currently selected chat or one registry row.
    session_inventory_verified: bool = False
    # Optional independent native marker proof for a resume whose receipt was lost.
    # Never infer this key from the supervisor's claim alone: the marker must exist
    # in the observed replacement session and match uniquely.
    recovery_operation_key: Optional[str] = None
    native_reference: Optional[str] = None

    def __post_init__(self):
        require(stamp(self.observed_at) and self.source in {"LIVE", "MOCK"}, "INVALID_OBSERVATION")
        require(all(x is None or type(x) is bool for x in (self.bionic_online, self.samedi_online))
                and type(self.session_inventory_verified) is bool, "INVALID_LIVENESS")
        require(self.link_state in LINK_STATES and self.model_state in MODEL_STATES
                and self.session_state in SESSION_STATES and self.link_error in ERROR_KINDS, "INVALID_OBSERVED_STATE")
        require(all(x is None or ident(x) for x in (self.model_id, self.session_id, self.task_id)), "INVALID_OBSERVED_ID")
        require(all(x is None or digest(x) for x in (self.goal_sha256, self.checkpoint_sha256, self.recovery_operation_key)), "INVALID_OBSERVED_HASH")
        require(self.native_reference is None or ident(self.native_reference), "INVALID_OBSERVED_REFERENCE")
        require(all(x is None or count(x) for x in (self.model_queued, self.model_context, self.other_active)), "INVALID_OBSERVED_COUNT")

    def matches(self, task):
        return (self.session_id == task.session_id and self.task_id == task.task_id
                and self.goal_sha256 == task.goal_sha256 and self.checkpoint_sha256 == task.checkpoint_sha256)

    def stable_facts(self):
        d = dataclasses.asdict(self)
        d.pop("observed_at")
        return d

    def classified_cause(self):
        # These are observed failure classes, not an assertion of physical root cause.
        if self.bionic_online is False:
            return "BIONIC_NOT_RUNNING"
        if self.samedi_online is False:
            return "SAMEDI_UNAVAILABLE"
        if self.link_state == "DISCONNECTED":
            return self.link_error if self.link_error in {"PEER_KEEPALIVE_TIMEOUT", "NETWORK_CONNECTION_FAILED"} else "LM_LINK_DISCONNECTED"
        if self.session_state in {"FAILED", "STOPPED"} and self.link_error in {"PEER_KEEPALIVE_TIMEOUT", "NETWORK_CONNECTION_FAILED"}:
            return self.link_error
        if self.link_state == "UNKNOWN" or self.bionic_online is not True or self.samedi_online is not True:
            return "INCOMPLETE_OBSERVATION"
        if self.model_state == "MISSING":
            return "EXPECTED_MODEL_MISSING"
        if self.session_state == "FAILED":
            return "SESSION_FAILED_CAUSE_UNKNOWN"
        return "NONE"


@dataclasses.dataclass(frozen=True)
class ActionReceipt:
    operation_key: str
    result: str
    # Only an explicitly verified native receipt may identify a replacement session.
    session_id: Optional[str] = None
    native_reference: Optional[str] = None

    def __post_init__(self):
        require(digest(self.operation_key) and self.result in RECEIPTS, "INVALID_RECOVERY_RECEIPT")
        require(self.session_id is None or ident(self.session_id), "INVALID_SESSION_RECEIPT")
        require(self.native_reference is None or ident(self.native_reference), "INVALID_NATIVE_REFERENCE")
        require(self.result == "SUCCEEDED" or self.session_id is None, "UNCONFIRMED_REPLACEMENT_SESSION")


class RecoveryManager:
    def __init__(self, state, adapter, *, allow_recovery=False, interval=POLL_SECONDS, mode="LIVE"):
        require(type(allow_recovery) is bool and type(interval) is int and 1 <= interval <= 300 and mode in {"LIVE", "MOCK"}, "INVALID_RECOVERY_POLICY")
        # LIVE must extend the installed intake database, not create a parallel state.
        self.store = intake.Store(state, create=(mode == "MOCK"))
        self.adapter = adapter
        self.interval = interval
        self.allow_recovery = allow_recovery
        self.mode = mode
        self.lock_path = self.store.base / "h32-recovery.lock"
        with self.store.conn(write=True) as c:
            c.execute("""CREATE TABLE IF NOT EXISTS h32_recovery(
                project TEXT NOT NULL, task TEXT NOT NULL, identity_sha TEXT NOT NULL,
                mode TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(project,task))""")
            c.execute("""CREATE TABLE IF NOT EXISTS h32_recovery_journal(
                seq INTEGER PRIMARY KEY, ts REAL NOT NULL, project TEXT NOT NULL, task TEXT NOT NULL,
                incident TEXT, event TEXT NOT NULL, evidence_json TEXT NOT NULL)""")

    def _open_lock(self):
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            s = os.fstat(fd)
            require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1 and not s.st_mode & 0o077, "UNSAFE_RECOVERY_LOCK")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _load(self, task):
        with self.store.conn() as c:
            r = c.execute("SELECT * FROM h32_recovery WHERE project=? AND task=?", (task.project_id, task.task_id)).fetchone()
        if r is None:
            return dict(task=dataclasses.asdict(task), last_poll=None, incident=None, failed=0,
                        notice=False, action=None, last_outcome=None, session_history=[])
        require(r["identity_sha"] == task.identity() and r["mode"] == self.mode, "RECOVERY_GOAL_OR_SCOPE_CHANGED")
        body = json.loads(r["body"])
        old = RecoveryTask(**body["task"])
        require(old.identity() == task.identity(), "RECOVERY_INTEGRITY")
        # An authorized native resume may replace session ID. Do not silently adopt a
        # caller-selected different session or change checkpoint during a live incident.
        caller_same = ((task.session_id == old.session_id or task.session_id in body.get("session_history", []))
                       and task.checkpoint_sha256 == old.checkpoint_sha256 and task.checkpoint_revision == old.checkpoint_revision)
        if not caller_same:
            same_old_session = task.session_id == old.session_id
            newer_checkpoint = same_old_session and task.checkpoint_revision > old.checkpoint_revision
            # A fresh operator checkpoint after a real failure is valid only if
            # pinned by the same live goal registry and no action was claimed.
            pinned=False
            if newer_checkpoint and self.mode=="LIVE" and not body.get("action"):
                try:
                    with self.store.conn() as c:
                        pin=c.execute("SELECT goal_sha,revision,checkpoint_sha FROM h32_goal_pins WHERE project=? AND task=?",(task.project_id,task.task_id)).fetchone()
                    pinned=bool(pin and pin["goal_sha"]==task.goal_sha256 and pin["revision"]==task.checkpoint_revision and pin["checkpoint_sha"]==task.checkpoint_sha256)
                except (sqlite3.Error,KeyError,TypeError):pinned=False
            require(newer_checkpoint and not body.get("action") and (not body.get("incident") or pinned), "RECOVERY_CHECKPOINT_OR_SESSION_CHANGED")
            body["task"] = dataclasses.asdict(task)
        return body

    def _persist(self, body, now, event=None, evidence=None):
        task = RecoveryTask(**body["task"])
        with self.store.conn(write=True) as c:
            c.execute("""INSERT INTO h32_recovery(project,task,identity_sha,mode,body) VALUES(?,?,?,?,?)
                       ON CONFLICT(project,task) DO UPDATE SET body=excluded.body""",
                      (task.project_id, task.task_id, task.identity(), self.mode, intake.dump(body)))
            if event:
                c.execute("INSERT INTO h32_recovery_journal(ts,project,task,incident,event,evidence_json) VALUES(?,?,?,?,?,?)",
                          (now, task.project_id, task.task_id, body.get("incident"), event, intake.dump(evidence or {})))

    def _out(self, body, now, status, reason, observation=None, *, event=True):
        notify = body["failed"] >= MAX_FAILED and not body["notice"]
        notice_id = intake.sha([body["incident"], "attempt_limit"]) if body["failed"] >= MAX_FAILED and body["incident"] else None
        result = dict(version=VERSION, mode=self.mode, status=status, reason=reason,
                      incident_id=body["incident"], failed_attempts=body["failed"], notify=notify,
                      notification_id=notice_id,
                      requires_attention=(reason in {"UNCERTAIN_ACTION_NO_RESUBMIT", "VERIFY_PRIOR_ACTION_NO_RESUBMIT", "RECOVERY_ATTEMPT_LIMIT"}),
                      task=body["task"], action=body["action"], observation=dataclasses.asdict(observation) if observation else None)
        # Keep a bounded latest status and append only meaningful transitions; every
        # tick has a durable last_poll even if nothing changed.
        key = intake.sha([status, reason, body["incident"], body["failed"], body["action"],
                          observation.stable_facts() if observation else None])
        changed = key != body.get("last_outcome")
        body["last_outcome"] = key
        body["latest"] = result
        self._persist(body, now, status if event and changed else None,
                      {"reason": reason, "observation": result["observation"], "failed": body["failed"], "notify": notify})
        return result

    def status(self, project_id, task_id):
        require(ident(project_id) and ident(task_id), "INVALID_RECOVERY_ID")
        with self.store.conn() as c:
            r = c.execute("SELECT body FROM h32_recovery WHERE project=? AND task=? AND mode=?", (project_id, task_id, self.mode)).fetchone()
            if not r:return None
            b=json.loads(r[0]); out=dict(b.get("latest") or {})
            out.update(task=b["task"], action=b["action"], incident_id=b["incident"], failed_attempts=b["failed"])
            if b["notice"]:out["notify"]=False
            return out

    def acknowledge_notice(self, task, notification_id):
        """Called only after the existing delivery channel confirms sending the notice.
        A pending ID survives process wake; the caller can deduplicate sends by this ID.
        """
        require(isinstance(task, RecoveryTask) and digest(notification_id), "INVALID_NOTICE")
        fd=self._open_lock()
        try:
            b=self._load(task)
            require(b["failed"]>=MAX_FAILED and b["incident"] and
                    intake.sha([b["incident"],"attempt_limit"])==notification_id,"UNKNOWN_NOTICE")
            if not b["notice"]:
                b["notice"]=True
                self._persist(b,time.time(),"NOTICE_ACKNOWLEDGED",{"notification_id":notification_id})
            return True
        finally:os.close(fd)

    def journal(self, project_id, task_id, limit=100):
        require(ident(project_id) and ident(task_id) and type(limit) is int and 1 <= limit <= 1000, "INVALID_JOURNAL_QUERY")
        with self.store.conn() as c:
            rows = c.execute("""SELECT j.ts,j.incident,j.event,j.evidence_json FROM h32_recovery_journal j
                              JOIN h32_recovery r ON r.project=j.project AND r.task=j.task
                              WHERE j.project=? AND j.task=? AND r.mode=? ORDER BY j.seq DESC LIMIT ?""",
                             (project_id, task_id, self.mode, limit)).fetchall()
        return [dict(ts=r[0], incident_id=r[1], event=r[2], evidence=json.loads(r[3])) for r in reversed(rows)]

    def _observe(self, task, now):
        try:
            o = self.adapter.observe(task)
            require(isinstance(o, Observation) and o.source == self.mode, "OBSERVATION_MODE_MISMATCH")
            require(0 <= now() - o.observed_at <= OBS_TTL, "STALE_OBSERVATION")
            return o
        except Exception:
            return Observation(now(), self.mode)

    def _safe(self, task, o):
        # Unknown counts must never be treated as zero. Never unload a model or
        # interrupt work, even if an old session has terminal status.
        return (o.bionic_online is True and o.samedi_online is True and o.matches(task)
                and o.session_inventory_verified and o.other_active == 0
                and o.model_id == task.expected_model and o.model_state == "IDLE" and o.model_queued == 0
                and (task.expected_context is None or o.model_context == task.expected_context)
                and o.session_state in {"FAILED", "STOPPED"})

    def _invoke(self, body, kind, now, obs):
        task = RecoveryTask(**body["task"])
        # Immediate second read prevents acting on an old idle queue. The trusted
        # native callback must additionally enforce its own action-time preconditions.
        checked = self._observe(task, now)
        link_ok = checked.link_state == ("DISCONNECTED" if kind == "REJOIN" else "CONNECTED")
        if not (self._safe(task, checked) and link_ok):
            return self._out(body, now(), "WAITING", "ACTION_TIME_RECHECK_NOT_SAFE", checked)
        counter = body.get("attempt_serial", 0) + 1
        body["attempt_serial"] = counter
        key = intake.sha([body["incident"], task.identity(), task.checkpoint_sha256, task.session_id, kind, counter])
        body["action"] = dict(kind=kind, operation_key=key, state="CLAIMED")
        # Persist claim before crossing process boundary; a crash between the next
        # callback and receipt must not lead to another dispatch of the same task.
        self._persist(body, now(), "ACTION_CLAIMED", {"kind": kind, "operation_key": key})
        try:
            callback = self.adapter.rejoin if kind == "REJOIN" else self.adapter.resume
            receipt = callback(task, key)
            require(isinstance(receipt, ActionReceipt) and receipt.operation_key == key, "INVALID_ACTION_RECEIPT")
            if kind == "REJOIN":
                require(receipt.session_id in (None, task.session_id), "UNEXPECTED_REJOIN_SESSION")
            if receipt.session_id and receipt.session_id != task.session_id:
                # Require native reference for a replacement; never infer or create it ourselves.
                require(receipt.native_reference is not None, "NATIVE_REFERENCE_REQUIRED")
                body.setdefault("session_history",[]).append(task.session_id)
                body["session_history"]=body["session_history"][-16:]
                body["task"] = dataclasses.asdict(dataclasses.replace(task, session_id=receipt.session_id))
            body["action"]["state"] = receipt.result
            body["action"]["native_reference"] = receipt.native_reference
            if receipt.result == "FAILED_NO_SIDE_EFFECT":
                body["failed"] += 1
                failed_action=dict(body["action"])
                body["action"] = None
                self._persist(body, now(), "ACTION_FAILED_NO_SIDE_EFFECT", failed_action)
                return self._out(body, now(), "BLOCKED" if body["failed"] >= MAX_FAILED else "WAITING",
                                 "RECOVERY_ATTEMPT_LIMIT" if body["failed"] >= MAX_FAILED else "RECOVERY_ATTEMPT_FAILED", checked)
            self._persist(body, now(), "ACTION_RECEIPT", body["action"])
        except Exception:
            body["action"]["state"] = "UNCERTAIN"
            self._persist(body, now(), "ACTION_OUTCOME_UNKNOWN", body["action"])
        return self._out(body, now(), "RECOVERING" if body["action"]["state"] == "SUCCEEDED" else "BLOCKED",
                         "VERIFY_NATIVE_RESULT" if body["action"]["state"] == "SUCCEEDED" else "UNCERTAIN_ACTION_NO_RESUBMIT", checked)

    def tick(self, task, *, now=None, force=False):
        require(isinstance(task, RecoveryTask) and type(force) is bool, "INVALID_RECOVERY_TASK")
        # `now` is solely a test clock injection; live freshness uses advancing time.
        clock = time.time if now is None else (now if callable(now) else lambda: now)
        try:
            fd = self._open_lock()
        except BlockingIOError:
            return dict(version=VERSION, mode=self.mode, status="WAITING", reason="RECOVERY_LOCK_BUSY", notify=False)
        try:
            body = self._load(task)
            t = clock()
            require(stamp(t), "INVALID_CLOCK")
            if body["last_poll"] is not None:
                if t < body["last_poll"]:
                    return dict(version=VERSION, mode=self.mode, status="BLOCKED", reason="CLOCK_MOVED_BACKWARD", notify=False)
                if not force and t - body["last_poll"] < self.interval:
                    return dict(version=VERSION, mode=self.mode, status="WAITING", reason="POLL_NOT_DUE", notify=False,
                                last=body.get("latest"))
            body["last_poll"] = t
            actual = RecoveryTask(**body["task"])
            o = self._observe(actual, clock)
            cause = o.classified_cause()
            a = body.get("action")
            if (body["incident"] and a and a["kind"] == "RESUME" and o.session_inventory_verified
                    and o.session_id not in (None, actual.session_id)
                    and o.task_id == actual.task_id and o.goal_sha256 == actual.goal_sha256
                    and o.checkpoint_sha256 == actual.checkpoint_sha256
                    and o.recovery_operation_key == a["operation_key"] and o.native_reference is not None
                    and o.link_state == "CONNECTED" and o.bionic_online is True and o.samedi_online is True
                    and o.model_id == actual.expected_model and (actual.expected_context is None or o.model_context == actual.expected_context)
                    and o.session_state in {"ACTIVE", "QUEUED", "COMPLETE"}):
                # Process died after native dispatch but before storing its receipt.
                # The independently observed unique marker is enough to adopt the
                # replacement, not to submit anything else.
                body.setdefault("session_history",[]).append(actual.session_id)
                body["session_history"]=body["session_history"][-16:]
                actual=dataclasses.replace(actual,session_id=o.session_id)
                body["task"]=dataclasses.asdict(actual)
                self._persist(body,clock(),"REPLACEMENT_MARKER_RECONCILED",{"operation_key":a["operation_key"],"native_reference":o.native_reference,"session_id":o.session_id})
            # Reconcile a previously claimed/ambiguous action using independently
            # observed native facts, never just a callback's success message.
            if body["incident"] and o.link_state == "CONNECTED" and o.bionic_online is True and o.samedi_online is True and o.matches(actual) and o.model_id == actual.expected_model and (actual.expected_context is None or o.model_context == actual.expected_context) and o.session_state in {"ACTIVE", "QUEUED", "COMPLETE"}:
                out = self._out(body, clock(), "RECOVERED", "ORIGINAL_SESSION_OBSERVED_" + o.session_state, o)
                body.update(incident=None, action=None, failed=0, notice=False, attempt_serial=0)
                self._persist(body, clock(), "INCIDENT_CLOSED", {"incident_id": out["incident_id"]})
                return out
            if body["action"]:
                a = body["action"]
                if a["kind"] == "REJOIN" and o.link_state == "CONNECTED" and o.bionic_online is True and o.samedi_online is True:
                    body["action"] = None
                    self._persist(body, clock(), "REJOIN_VERIFIED", {"operation_key": a["operation_key"]})
                elif a["kind"] == "REJOIN" and a["state"] == "SUCCEEDED" and o.link_state == "DISCONNECTED":
                    # Confirmed completed rejoin did not restore link; count a failed
                    # attempt. A later fresh recheck may attempt again.
                    body["failed"] += 1
                    body["action"] = None
                    self._persist(body, clock(), "REJOIN_FAILED_VERIFICATION", {"operation_key": a["operation_key"]})
                else:
                    # Claimed, uncertain, or completed but no matching resume observed.
                    # Never create a second message/session to compensate.
                    return self._out(body, clock(), "BLOCKED", "VERIFY_PRIOR_ACTION_NO_RESUBMIT", o)
            if not body["incident"]:
                observed_link_incident = (o.link_state == "DISCONNECTED" or
                    (o.link_error in {"PEER_KEEPALIVE_TIMEOUT", "NETWORK_CONNECTION_FAILED"} and o.session_state in {"FAILED", "STOPPED"}))
                if not observed_link_incident:
                    return self._out(body, clock(), "OBSERVED" if cause == "NONE" else "WAITING", cause, o)
                body.update(incident=str(uuid.uuid4()), action=None, failed=0, notice=False, attempt_serial=0)
                self._persist(body, clock(), "INCIDENT_OPENED", {"cause": cause, "observation": dataclasses.asdict(o)})
            if body["failed"] >= MAX_FAILED:
                return self._out(body, clock(), "BLOCKED", "RECOVERY_ATTEMPT_LIMIT", o)
            if not self.allow_recovery:
                return self._out(body, clock(), "BLOCKED", "OPERATOR_ACTION_CALLBACK_NOT_AUTHORIZED", o)
            if not self._safe(actual, o):
                return self._out(body, clock(), "WAITING", "NOT_PROVEN_IDLE_OR_EXACT_SESSION", o)
            if o.link_state == "DISCONNECTED":
                return self._invoke(body, "REJOIN", clock, o)
            if o.link_state == "CONNECTED":
                return self._invoke(body, "RESUME", clock, o)
            return self._out(body, clock(), "WAITING", "LINK_STATE_UNKNOWN", o)
        finally:
            os.close(fd)

    def run_loop(self, task_provider, stop_requested, on_result=lambda _: None, sleep=time.sleep):
        """Use only from the existing operator scheduler; no process or service spawn.
        task_provider must return the latest exact task (or None); a prior session alias
        is accepted only when a native receipt has already bound the replacement. Call
        acknowledge_notice after the notification channel confirms delivery.
        """
        while not stop_requested():
            started=time.monotonic()
            task = task_provider()
            if task is not None:
                on_result(self.tick(task))
            if not stop_requested():
                sleep(max(0,self.interval-(time.monotonic()-started)))


class LmsObserver:
    """Read-only Mac/Bionic + SAMEDI adapter; injected native session/action providers.

    session_probe(task) must enumerate authoritative session state and *all* other active
    or queued remote tasks; if this isn't available it must leave inventory unverified.
    No command, app launch, or action is performed if Bionic liveness is unknown.
    rejoin_callback/resume_callback are optional trusted operator integrations, not MCP tools.
    """
    def __init__(self, session_probe, *, lms_path=None, worker_probe=resources.collect_snapshot,
                 command_runner=subprocess.run, rejoin_callback=None, resume_callback=None):
        self.session_probe = session_probe
        self.lms_path = str(lms_path or Path.home()/".lmstudio/bin/lms")
        self.worker_probe = worker_probe
        self._default_worker_probe = worker_probe is resources.collect_snapshot
        self.command_runner = command_runner
        self.rejoin_callback = rejoin_callback
        self.resume_callback = resume_callback

    def _read(self, argv):
        try:
            p = self.command_runner(argv, capture_output=True, timeout=5, check=False)
            if p.returncode == 0 and len(p.stdout) <= 262144:
                return p.stdout.decode("utf-8-sig")
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
            pass
        return None

    def observe(self, task):
        process = self._read(["ps", "-ax", "-o", "comm="])
        bionic = None if process is None else any(x.strip().endswith("/Bionic.app/Contents/MacOS/Bionic") for x in process.splitlines())
        link = "UNKNOWN"
        profile=resources.load_host_profile()
        if bionic:
            raw = self._read([self.lms_path, "link", "status", "--json"])
            try:
                peer=resources.matching_link_peer(json.loads(raw)["peers"],profile)
                if peer:
                    link = {"connected": "CONNECTED", "disconnected": "DISCONNECTED"}.get(peer.get("status"), "UNKNOWN")
            except (TypeError, ValueError, KeyError, AttributeError):
                pass
        remote = None
        try:
            remote = self.worker_probe(profile) if self._default_worker_probe else self.worker_probe()
        except Exception:
            pass
        kw = dict(bionic_online=bionic, link_state=link)
        if isinstance(remote, resources.Snapshot) and remote.source == "LIVE" and 0 <= time.time()-remote.observed <= resources.TTL:
            if resources.verified_worker(remote,profile):
                kw["samedi_online"] = True
                instances = remote.instances
                if instances is not None:
                    local = [i for i in instances if i[2] == "local"]
                    if not local and not instances:
                        kw["model_state"] = "MISSING"
                    elif len(local) == 1 and len(instances) == 1:
                        _, mid, _, state, queued, ctx = local[0]
                        kw.update(model_id=mid, model_state="IDLE" if state == "idle" else "UNKNOWN" if state == "unknown" else "BUSY", model_queued=queued, model_context=ctx)
            elif remote.problem in {"SSH_OR_REMOTE_PROBE_FAILED", "PROBE_TIMEOUT"}:
                # An SSH probe failure is insufficient to identify a physical power loss.
                kw["samedi_online"] = False
        try:
            session = self.session_probe(task)
            allowed = {"other_active", "session_id", "task_id", "goal_sha256", "checkpoint_sha256", "session_state", "link_error", "session_inventory_verified", "recovery_operation_key", "native_reference"}
            if type(session) is dict and session.keys() <= allowed:
                kw.update(session)
        except Exception:
            pass
        try:
            return Observation(time.time(), "LIVE", **kw)
        except (ValueError, TypeError):
            return Observation(time.time(), "LIVE", bionic_online=bionic, link_state=link)

    def rejoin(self, task, operation_key):
        if self.rejoin_callback is None:
            return ActionReceipt(operation_key, "FAILED_NO_SIDE_EFFECT")
        return self.rejoin_callback(task, operation_key)

    def resume(self, task, operation_key):
        if self.resume_callback is None:
            return ActionReceipt(operation_key, "FAILED_NO_SIDE_EFFECT")
        return self.resume_callback(task, operation_key)
