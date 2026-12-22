"""OFFLINE gate tests; probes and helper launchers are simulated."""
import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import stage4_resources as rm
from test_stage4_resources import snap,record


class NativeSamediTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory=Path(temp.name)
        self.m=rm.ResourceManager(self.directory/"offline.sqlite",source="OFFLINE")
        self.owner=rm.issue_owner()
        self.task="samedi-fixture"
        record(self.m)
        self.m.enqueue(self.task,"cfg1",self.owner)

    def test_remote_down_cannot_grant_or_reset_queue(self):
        for fault in ("SSH_OR_REMOTE_PROBE_FAILED","PROBE_TIMEOUT","TELEMETRY_UNAVAILABLE"):
            r=self.m.acquire(self.task,self.owner,snap(problem=fault))
            self.assertEqual((r["granted"],r["reason"]),(False,"TELEMETRY_DENIED"))
            self.assertIn(fault,r["blockers"])
        self.assertEqual(self.m.status(self.task)["state"],"QUEUED")

    def test_busy_gpu_and_native_activity_cannot_grant(self):
        for data,reason in (
            ({"gpu_percent":17},"GPU_ACTIVITY"),
            ({"comfy_running":1},"COMFY_BUSY"),
            ({"gpu_apps":("unknown-worker.exe",)},"EXTERNAL_COMPUTE_PROCESS"),
            ({"instances":(("qwen","native-id","linked","processing",1,1024),),
              "models":(("qwen",1),)},"LINKED_MODEL_ACTIVITY_UNVERIFIED"),
        ):
            r=self.m.acquire(self.task,self.owner,snap(**data))
            self.assertFalse(r["granted"])
            self.assertIn(reason,r["blockers"])
        self.assertEqual(self.m.status(self.task)["state"],"QUEUED")

    def test_foreign_idle_local_model_not_evictable(self):
        evidence=snap(instances=(("other-owner-model","unowned-instance","local","idle",0,16000),),
                      models=(("other-owner-model",1),))
        r=self.m.acquire(self.task,self.owner,evidence)
        self.assertFalse(r["granted"])
        self.assertIn("LOCAL_MODEL_RESIDENT_DEPENDENCIES_UNVERIFIED",r["blockers"])
        receipt=rm.native_remote_preflight(evidence)
        self.assertEqual(receipt["resident_local_count"],1)
        self.assertFalse(receipt["model_mutation_allowed"])
        self.assertNotIn("other-owner-model",json.dumps(receipt))
        with patch("stage4_resources.subprocess.run") as process:
            for unsupported in ("load","unload","kill","link","serve"):
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as failure:
                    rm.main([unsupported])
                self.assertEqual(failure.exception.code,2)
            process.assert_not_called()

    def test_same_total_different_models_and_duplicates_are_not_idle(self):
        models=(("a",1),("b",0))
        changed=(("b","duplicate","linked","idle",0,16384),)
        self.assertIn("LM_INVENTORY_CHANGED",snap(models=models,instances=changed).blockers())
        duplicates=(("a","duplicate","linked","idle",0,16384),("a","duplicate","linked","idle",0,16384))
        self.assertIn("DUPLICATE_LM_INSTANCE",snap(models=(("a",2),),instances=duplicates).blockers())
        self.assertIn("LM_INVENTORY_CHANGED",snap(models=(("a",1),("a",1)),instances=duplicates).blockers())
        good=(("a","native","linked","idle",0,16384),)
        r=rm.native_remote_preflight(snap(models=models,instances=good))
        self.assertEqual(r["status"],"NO_BLOCKERS_SEEN")
        self.assertFalse(r["dispatch_allowed"])

    def test_live_cannot_accept_snapshot_and_offline_cannot_probe(self):
        m=rm.ResourceManager(self.directory/"live-fixture.sqlite",source="LIVE")
        m.enqueue(self.task,"cfg1",self.owner)
        with patch("stage4_resources.collect_snapshot") as observer:
            for call in (lambda:m.acquire(self.task,self.owner,snap(source="LIVE")),
                         lambda:m.start(self.task,self.owner,99999,snap(source="LIVE")),
                         lambda:m.reconcile(self.task,self.owner,snap(source="LIVE"))):
                with self.assertRaisesRegex(rm.Denied,"LIVE_OBSERVER_REQUIRED"):
                    call()
            with self.assertRaisesRegex(rm.Denied,"OFFLINE_SNAPSHOT_REQUIRED"):
                self.m.acquire(self.task,self.owner)
            observer.assert_not_called()
        self.assertEqual(m.status(self.task)["state"],"QUEUED")

    def test_disconnected_worker_does_not_release_after_local_exit(self):
        self.assertTrue(self.m.acquire(self.task,self.owner,snap())["granted"])
        with patch("stage4_resources.process_identity",return_value="fixture-born"):
            self.assertEqual(self.m.start(self.task,self.owner,123,snap()),"RUNNING")
        with patch("stage4_resources.process_identity",return_value=None):
            result=self.m.reconcile(self.task,self.owner,snap(problem="SSH_OR_REMOTE_PROBE_FAILED"))
        self.assertFalse(result["released"])
        self.assertEqual(self.m.status(self.task)["state"],"AWAIT_RECONCILE")
        other=rm.issue_owner()
        self.m.enqueue("cannot-start-another","cfg1",other)
        self.assertEqual(self.m.acquire("cannot-start-another",other,snap())["reason"],"LANE_OCCUPIED")

    def test_observe_only_existing_alias_and_lms_ps(self):
        fixture=SimpleNamespace(returncode=1,stdout=b"",stderr=b"synthetic offline")
        with patch("stage4_resources.subprocess.run",return_value=fixture) as proc:
            from test_host_profile import PROFILE
            s=rm.collect_snapshot(PROFILE)
        cmd=proc.call_args.args[0]
        self.assertEqual(cmd[0],"ssh")
        self.assertEqual(cmd[-2],PROFILE.ssh_alias)
        self.assertIn("StrictHostKeyChecking=yes",cmd)
        ps=base64.b64decode(cmd[-1].split()[-1]).decode("utf-16le")
        self.assertIn("lms.exe\" ps --json",ps)
        for word in ("lms.exe\" load","lms.exe\" unload","lms.exe\" server","Invoke-RestMethod -Method Post"):
            self.assertNotIn(word,ps)
        self.assertEqual(s.problem,"SSH_OR_REMOTE_PROBE_FAILED")
        self.assertFalse(rm.native_remote_preflight(s)["dispatch_allowed"])

    def test_wrong_live_gpu_does_not_count_as_samedi_configuration(self):
        info=snap(source="LIVE",gpu_name="Other GPU",device="GPU-11111111")
        self.assertIn("UNEXPECTED_GPU_OR_UNOBSERVED",info.blockers())


if __name__=="__main__":
    unittest.main()
