"""Deterministic OFFLINE/MOCK recovery acceptance. No native action is executed."""
import dataclasses
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from pathlib import Path

from supervisor_recovery import (RecoveryTask, Observation, ActionReceipt,
    RecoveryManager, LmsObserver, POLL_SECONDS)
import stage4_resources as resources


def task(**changes):
    return dataclasses.replace(RecoveryTask("example-project", "example-a1", "native-original", "a"*64, "b"*64,
                                            "qwen4-approved", expected_context=395520), **changes)


class Clock:
    def __init__(self):self.t = 1000
    def __call__(self):return self.t
    def advance(self, n=30):self.t += n


class Adapter:
    def __init__(self, clock, base):
        self.clock=clock; self.base=base; self.link="DISCONNECTED"; self.ended="FAILED"; self.calls=[]
        self.other=0; self.verified=True; self.model="qwen4-approved"; self.context=395520; self.queue=0
        self.model_state="IDLE"; self.host=True; self.bionic=True; self.error="PEER_KEEPALIVE_TIMEOUT"; self.source="MOCK"
        self.force_outcome=None; self.crash=None; self.new_session=None; self.observer=None; self.rejoin_effect=True; self.resume_effect=True
        self.observed=0
    def observe(self,t):
        self.observed+=1
        if self.observer:self.observer(self)
        return Observation(self.clock(), self.source, self.bionic, self.host, self.link, self.model, self.model_state,
            self.queue, self.context, self.other, t.session_id, t.task_id, t.goal_sha256, t.checkpoint_sha256, self.ended,
            self.error, self.verified)
    def rejoin(self,t,key):
        self.calls.append(("REJOIN",key,t))
        if self.force_outcome:return ActionReceipt(key,self.force_outcome)
        if self.rejoin_effect:self.link="CONNECTED"
        if self.crash:raise self.crash
        return ActionReceipt(key,"SUCCEEDED")
    def resume(self,t,key):
        self.calls.append(("RESUME",key,t))
        if self.force_outcome:return ActionReceipt(key,self.force_outcome)
        if self.resume_effect:self.ended="ACTIVE";self.model_state="BUSY"
        if self.crash:raise self.crash
        return ActionReceipt(key,"SUCCEEDED",self.new_session,"native-receipt" if self.new_session else None)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.state=Path(self.tmp.name).resolve();self.clock=Clock();self.task=task()
        self.a=Adapter(self.clock,self.task);self.m=RecoveryManager(self.state,self.a,allow_recovery=True,mode="MOCK")
    def tearDown(self):self.tmp.cleanup()
    def tick(self,t=None,advance=True,**kw):
        if advance:self.clock.advance()
        return self.m.tick(t or self.task,now=self.clock,**kw)
    def test_outage_no_duplicates_across_wake(self):
        r=self.tick(advance=False);self.assertEqual(r["status"],"RECOVERING");self.assertEqual(self.a.calls[0][0],"REJOIN")
        self.assertEqual(self.tick(advance=False)["reason"],"POLL_NOT_DUE")
        # Reconstruct the controller process using the same existing registry.
        self.m=RecoveryManager(self.state,self.a,allow_recovery=True,mode="MOCK")
        r=self.tick();self.assertEqual(r["status"],"RECOVERING");self.assertEqual(self.a.calls[1][0],"RESUME")
        r=self.tick();self.assertEqual(r["status"],"RECOVERED")
        self.assertEqual(self.tick()["status"],"OBSERVED")
        self.assertEqual(len(self.a.calls),2);self.assertEqual(len({x[1] for x in self.a.calls}),2)
        self.assertTrue(all(x[2].goal_sha256==self.task.goal_sha256 and x[2].checkpoint_sha256==self.task.checkpoint_sha256 for x in self.a.calls))
        events=[x["event"] for x in self.m.journal(self.task.project_id,self.task.task_id)]
        self.assertIn("INCIDENT_OPENED",events);self.assertEqual(events.count("ACTION_CLAIMED"),2);self.assertIn("INCIDENT_CLOSED",events)
    def test_three_known_failures_notify_once_then_diagnose(self):
        self.a.force_outcome="FAILED_NO_SIDE_EFFECT"
        self.assertFalse(self.tick()["notify"]);self.assertFalse(self.tick()["notify"])
        r=self.tick();self.assertEqual(r["reason"],"RECOVERY_ATTEMPT_LIMIT");self.assertTrue(r["notify"])
        notice_id=r["notification_id"]
        self.m=RecoveryManager(self.state,self.a,allow_recovery=True,mode="MOCK")
        pending=self.tick(); self.assertTrue(pending["notify"]);self.assertEqual(pending["notification_id"],notice_id)
        self.assertTrue(self.m.acknowledge_notice(self.task,notice_id))
        self.assertFalse(self.tick()["notify"]);self.assertEqual(len(self.a.calls),3)
        self.assertEqual(len({x[1] for x in self.a.calls}),3)
    def test_successful_rejoin_command_but_still_disconnected_counts_failure(self):
        self.a.rejoin_effect=False
        self.assertEqual(self.tick()["status"],"RECOVERING")
        self.assertEqual(self.tick()["failed_attempts"],1)
        self.assertEqual(self.tick()["failed_attempts"],2)
        r=self.tick();self.assertEqual(r["failed_attempts"],3);self.assertTrue(r["notify"]);self.assertEqual(len(self.a.calls),3)
    def test_crash_after_native_resume_never_duplicate(self):
        self.a.link="CONNECTED";self.a.crash=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):self.tick()
        self.assertEqual(len(self.a.calls),1)
        self.m=RecoveryManager(self.state,self.a,allow_recovery=True,mode="MOCK")
        r=self.tick();self.assertEqual(r["status"],"RECOVERED");self.assertEqual(len(self.a.calls),1)
    def test_lost_receipt_can_reconcile_unique_native_replacement_marker(self):
        self.a.link="CONNECTED";self.a.crash=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):self.tick()
        self.assertEqual(len(self.a.calls),1)
        op=self.a.calls[0][1];original_observer=self.a.observe
        self.a.observe=lambda t:dataclasses.replace(original_observer(t),session_id="native-replacement",recovery_operation_key=op,native_reference="entry-uuid")
        self.m=RecoveryManager(self.state,self.a,allow_recovery=True,mode="MOCK")
        r=self.tick();self.assertEqual(r["status"],"RECOVERED");self.assertEqual(r["task"]["session_id"],"native-replacement")
        self.assertEqual(len(self.a.calls),1)
        self.assertIn("REPLACEMENT_MARKER_RECONCILED",[x["event"] for x in self.m.journal(self.task.project_id,self.task.task_id)])
    def test_uncertain_resume_without_effect_never_duplicate(self):
        self.a.link="CONNECTED";self.a.crash=RuntimeError("outcome unknown");self.a.resume_effect=False
        self.assertEqual(self.tick()["reason"],"UNCERTAIN_ACTION_NO_RESUBMIT")
        self.m=RecoveryManager(self.state,self.a,allow_recovery=True,mode="MOCK")
        self.assertEqual(self.tick()["reason"],"VERIFY_PRIOR_ACTION_NO_RESUBMIT");self.assertEqual(len(self.a.calls),1)
        self.a.ended="ACTIVE";self.a.model_state="BUSY";self.assertEqual(self.tick()["status"],"RECOVERED")
    def test_no_actions_with_unknown_or_other_busy(self):
        for field,value in [("other",None),("other",1),("verified",False),("queue",1),("queue",None),("model_state","BUSY"),("model","qwen-other"),("context",200000),("host",None),("bionic",False),("ended","ACTIVE")]:
            with self.subTest(field=field,value=value):
                backup=getattr(self.a,field);setattr(self.a,field,value)
                self.assertEqual(self.tick()["reason"],"NOT_PROVEN_IDLE_OR_EXACT_SESSION")
                self.assertEqual(len(self.a.calls),0);setattr(self.a,field,backup)
    def test_immediate_recheck_prevents_race(self):
        def change(a):
            if a.observed==2:a.other=1
        self.a.observer=change
        self.assertEqual(self.tick()["reason"],"ACTION_TIME_RECHECK_NOT_SAFE");self.assertEqual(len(self.a.calls),0)
    def test_operator_enable_and_mode_mismatch(self):
        self.m=RecoveryManager(self.state,self.a,allow_recovery=False,mode="MOCK")
        self.assertEqual(self.tick()["reason"],"OPERATOR_ACTION_CALLBACK_NOT_AUTHORIZED")
        self.a.source="LIVE";self.assertEqual(self.tick()["reason"],"OPERATOR_ACTION_CALLBACK_NOT_AUTHORIZED")
        self.assertEqual(len(self.a.calls),0)
    def test_mode_mismatch_cannot_dispatch_even_when_authorized(self):
        self.a.source="LIVE"
        self.assertEqual(self.tick()["reason"],"INCOMPLETE_OBSERVATION")
        self.assertFalse(self.a.calls)
    def test_live_cannot_create_new_parallel_intake_database(self):
        other=self.state/"other-state"
        with self.assertRaises(ValueError):
            RecoveryManager(other,self.a,allow_recovery=True,mode="LIVE")
        self.assertFalse(other.exists())
    def test_goal_checkpoint_cannot_change_mid_recovery(self):
        self.tick()
        for t in (task(goal_sha256="c"*64),task(checkpoint_sha256="c"*64,checkpoint_revision=2),task(session_id="another"),task(expected_model="another-model")):
            with self.subTest(t=t),self.assertRaises(ValueError):self.tick(t)
        self.assertEqual(len(self.a.calls),1)
    def test_replacement_session_only_native_receipt(self):
        self.a.link="CONNECTED";self.a.new_session="native-replacement"
        r=self.tick();self.assertEqual(r["task"]["session_id"],"native-replacement")
        # Old caller alias is safe: actual observer uses the verified replacement.
        self.assertEqual(self.tick()["status"],"RECOVERED");self.assertEqual(len(self.a.calls),1)
        self.assertEqual(self.m.status(self.task.project_id,self.task.task_id)["task"]["session_id"],"native-replacement")
    def test_lock_excludes_parallel_tick(self):
        fd=self.m._open_lock()
        try:
            other=RecoveryManager(self.state,self.a,allow_recovery=True,mode="MOCK")
            r=other.tick(self.task,now=self.clock);self.assertEqual(r["reason"],"RECOVERY_LOCK_BUSY");self.assertFalse(self.a.calls)
        finally:
            import os;os.close(fd)
    def test_stale_observation_does_not_dispatch(self):
        orig=self.a.observe
        self.a.observe=lambda t:dataclasses.replace(orig(t),observed_at=self.clock()-31)
        r=self.tick();self.assertEqual(r["reason"],"INCOMPLETE_OBSERVATION");self.assertEqual(len(self.a.calls),0)
    def test_existing_completed_session_not_resubmitted(self):
        self.a.link="CONNECTED";self.a.ended="COMPLETE";r=self.tick()
        self.assertEqual(r["status"],"OBSERVED");self.assertEqual(len(self.a.calls),0)
    def test_new_checkpoint_only_outside_incident(self):
        self.a.link="CONNECTED";self.a.ended="ACTIVE";self.a.error="NONE";self.tick()
        newer=task(checkpoint_sha256="c"*64,checkpoint_revision=2)
        r=self.tick(newer);self.assertEqual(r["task"]["checkpoint_revision"],2)


class ObserverTests(unittest.TestCase):
    def test_live_probe_uses_existing_readonly_cli_and_worker(self):
        calls=[]
        def runner(argv,**kwargs):
            calls.append(argv)
            if argv[0]=="ps": return subprocess.CompletedProcess(argv,0,b"/Applications/Bionic.app/Contents/MacOS/Bionic\n",b"")
            return subprocess.CompletedProcess(argv,0,b'{"peers":[{"deviceName":"samedi","status":"connected"}]}',b"")
        def session(t):
            return dict(session_id=t.session_id,task_id=t.task_id,goal_sha256=t.goal_sha256,
                        checkpoint_sha256=t.checkpoint_sha256,session_state="FAILED",other_active=0,session_inventory_verified=True)
        from test_host_profile import PROFILE,fixture_live
        def worker():
            return fixture_live(time.time(),instances=(("model-key","qwen4-approved","local","idle",0,395520),))
        with patch("stage4_resources.load_host_profile",return_value=PROFILE):
            o=LmsObserver(session,lms_path="/test/lms",worker_probe=worker,command_runner=runner).observe(task())
        self.assertEqual(o.model_id,"qwen4-approved");self.assertEqual(o.model_state,"IDLE");self.assertEqual(o.link_state,"CONNECTED")
        self.assertTrue(o.bionic_online);self.assertTrue(o.samedi_online);self.assertTrue(o.matches(task()))
        self.assertEqual(calls,[["ps","-ax","-o","comm="],["/test/lms","link","status","--json"]])
    def test_absent_bionic_does_not_run_lms_cli(self):
        calls=[]
        def run(argv,**kw):
            calls.append(argv);return subprocess.CompletedProcess(argv,0,b"/usr/sbin/example\n",b"")
        o=LmsObserver(lambda _: {},worker_probe=lambda:None,command_runner=run).observe(task())
        self.assertFalse(o.bionic_online);self.assertEqual(o.link_state,"UNKNOWN");self.assertEqual(len(calls),1)


if __name__=="__main__":unittest.main()
