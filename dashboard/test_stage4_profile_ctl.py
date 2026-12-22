import dataclasses
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from harness import Registry
from stage4_profile_ctl import change_profile, read_state, show_policy
from stage4_resources import ResourceManager, Snapshot, issue_owner


class ProfileSwitchTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory=Path(temp.name).resolve()
        self.registry=Registry(self.directory)
        self.manager=ResourceManager(self.directory/"resources.sqlite",source="OFFLINE")
        self.state=self.directory/"profile-state.json"
        self.snap=Snapshot("OFFLINE",100,host="SAMEDI",device="test-gpu",
                           gpu_name="test",vram_total_mib=16384,vram_free_mib=14992,gpu_percent=0,
                           ram_total_mib=32000,ram_free_mib=20010,disk_free_bytes=40960,
                           comfy_running=0,comfy_pending=0,blender=0,gpu_apps=(),models=(),instances=())

    def switch(self,profile="agent",revision=0,snapshot=None,dry_run=False,clock=None):
        return change_profile(profile,revision,directory=self.directory,mode="OFFLINE",
                              snapshot=snapshot or self.snap,dry_run=dry_run,clock=clock or (lambda:101))

    def test_select_roundtrip_and_checkpoint(self):
        task_id=str(uuid.uuid4())
        with self.registry.connect() as c:
            c.execute("INSERT INTO jobs(id,key,spec_hash,status,result,updated) VALUES(?,?,?,?,?,?)",
                      (task_id,"test", "e"*64,"PASS", json.dumps({"prompt":"must not persist"}),100))
        o=self.switch()
        self.assertEqual((o["status"],o["revision"],o["runtime_changed"]),("SAVED",1,False))
        v=read_state(self.state,"OFFLINE")["payload"]
        self.assertEqual(v["checkpoint_sha256"],o["checkpoint_sha256"])
        self.assertEqual(v["checkpoint"]["recent_task_states"],[{"task_id":task_id,"status":"PASS","spec_sha256":"e"*64}])
        self.assertNotIn("must not persist",self.state.read_text())
        self.assertEqual(self.state.stat().st_mode & 0o777,0o600)
        o=self.switch("creative",1)
        self.assertEqual((o["status"],o["revision"],o["previous_profile"]),("SAVED",2,"agent"))
        self.assertEqual(self.switch("agent",2)["revision"],3)

    def test_stale_revision_and_idempotent(self):
        self.switch()
        before=self.state.read_bytes()
        self.assertEqual(self.switch("creative",0)["reasons"],["REVISION_RACE"])
        self.assertEqual(self.switch("agent",1)["status"],"UNCHANGED")
        self.assertEqual(self.state.read_bytes(),before)

    def test_dry_run_and_busy_comfy_leave_no_checkpoint(self):
        self.assertEqual(self.switch(dry_run=True)["status"],"READY")
        for waiting in ("comfy_running","comfy_pending"):
            bad=dataclasses.replace(self.snap,**{waiting:1})
            self.assertIn("COMFY_BUSY",self.switch(snapshot=bad)["reasons"])
        self.assertFalse(self.state.exists())

    def test_stale_unknown_or_racing_telemetry(self):
        for snap in [dataclasses.replace(self.snap,observed=10),
                     dataclasses.replace(self.snap,vram_free_mib=None),
                     dataclasses.replace(self.snap,comfy_pending=None),
                     dataclasses.replace(self.snap,instances=(("a","b","linked","processing",1,123),),models=(("a",1),)),
                     dataclasses.replace(self.snap,source="LIVE")]:
            self.assertEqual(self.switch(snapshot=snap)["status"],"BLOCKED")
        times=iter([101,102,200])
        self.assertEqual(self.switch(clock=lambda:next(times))["reasons"],["TELEMETRY_CHANGED_OR_STALE"])
        self.assertFalse(self.state.exists())
        self.assertEqual(list(self.directory.glob(".profile-state.*")),[])

    def test_active_task_gpu_queue_and_unknown_status_hold(self):
        ident,_=self.registry.enqueue({"key":"active"})
        self.assertEqual(self.switch()["reasons"],["ACTIVE_HARNESS_TASK"])
        self.registry.transition(ident,"QUEUED","PASS")
        self.manager.enqueue("creative-render","small",issue_owner())
        self.assertEqual(self.switch()["reasons"],["ACTIVE_GPU_QUEUE"])
        self.registry.transition(ident,"PASS","NOT_REAL_STATUS")
        self.assertEqual(self.switch()["reasons"],["UNKNOWN_REGISTRY_STATUS"])
        self.assertFalse(self.state.exists())

    def test_gate_same_sqlite_transactions_as_submitter(self):
        for conn in (self.registry.connect(),self.manager.tx()):
            with conn as c:
                if not c.in_transaction:c.execute("BEGIN IMMEDIATE")
                self.assertEqual(self.switch()["reasons"],["REGISTRY_LOCKED"])
        self.assertFalse(self.state.exists())
        self.assertEqual(self.switch()["status"],"SAVED")

    def test_toctou_job_enqueue_locked_up_to_publish(self):
        # A concurrent queue writer uses the real shared API. It must not be able
        # to create an active run between our last check and the profile replace.
        result=[]
        import stage4_profile_ctl
        real=stage4_profile_ctl._replace
        def try_submit(p,obj,*,final_check):
            import sqlite3
            # Reuse the production registry lock with a zero timeout in the test.
            @stage4_profile_ctl.contextmanager
            def connect_without_wait():
                c=sqlite3.connect(self.registry.db,timeout=0)
                try:
                    with c:yield c
                finally:c.close()
            with patch.object(self.registry,"connect",connect_without_wait):
                with self.assertRaisesRegex(sqlite3.Error,"locked"):
                    self.registry.enqueue({"key":"race-job"})
                result.append(True)
            return real(p,obj,final_check=final_check)
        with patch.object(stage4_profile_ctl,"_replace",try_submit):
            self.assertEqual(self.switch()["status"],"SAVED")
        self.assertEqual(result,[True])
        self.assertEqual(self.registry.enqueue({"key":"race-job"})[1],True)

    def test_bad_checkpoint_and_missing_registry_no_repair(self):
        self.switch()
        self.state.write_text('{"payload":{},"sha256":"wrong"}')
        before=self.state.read_bytes()
        self.assertEqual(self.switch("creative",1)["reasons"],["BAD_STATE_DIGEST"])
        self.assertEqual(self.state.read_bytes(),before)
        self.manager.path.unlink()
        self.assertEqual(self.switch("creative",1)["reasons"],["REGISTRY_MISSING"])
        self.assertFalse(self.manager.path.exists())

    def test_policy_defaults_provisional(self):
        a,b=(show_policy(p) for p in ("agent","creative"))
        self.assertEqual(a["orchestrator"],"gpt-oss-20b")
        self.assertEqual(a["reserve_api_only"],"qwen4-35b-a3b-uncensored")
        self.assertIsNone(b["orchestrator"])
        self.assertTrue(all(not p["auto_model_changes"] and p["cloud_must_pass_task_policy"] for p in (a,b)))
        self.assertEqual(change_profile("agent",0,directory=self.directory,mode="LIVE")["reasons"],["STATE_SCOPE_MISMATCH"])

    def test_policy_change_requires_new_receipt(self):
        self.switch()
        old=read_state(self.state,"OFFLINE")["payload"]["policy_sha256"]
        modified=dict(show_policy("agent"),policy_revision_for_test=2)
        with patch("stage4_profile_ctl.show_policy",return_value=modified):
            self.assertEqual(self.switch("agent",1,dry_run=True)["revision"],1)
            self.assertEqual(self.switch("agent",1)["revision"],2)
        self.assertNotEqual(read_state(self.state,"OFFLINE")["payload"]["policy_sha256"],old)
