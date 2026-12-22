"""Stage 5.1 offline cases: no Bionic, LM Studio, ComfyUI or Blender is launched."""
import ast
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from uuid import uuid4

import agent_router as router
from stage4_resources import Denied, ResourceManager, Snapshot, issue_owner


def card(executor="mac_agent", execution="mac", inference="samedi"):
    gpu=inference=="samedi" or (execution=="samedi" and executor in ("comfyui","blender"))
    return {"schema":"stage51.task/v1","project":"fixture","spec":"v1","idempotency_key":"qa-"+str(uuid4()),
            "task_id":str(uuid4()),"parent_task_id":None,"session_id":None,"executor":executor,
            "execution_host":execution,"inference_host":inference,
            "model":"gpt-oss-20b" if inference!="none" else None,"workspace":"fixture-stage51",
            "resource_requirements":{"gpu":gpu,**({"profile":"test-config-v1"} if gpu else {})},
            "verification_policy":{"required":True,"mode":"OFFLINE","artifact":{
                "name":"result.txt","sha256":hashlib.sha256(b"ok\n").hexdigest(),"bytes":3}}}


def snap(**updates):
    return Snapshot(**{**dict(source="OFFLINE",observed=time.time(),host="SAMEDI",device="GPU-test",
                              gpu_name="offline",gpu_percent=0,vram_total_mib=16303,vram_free_mib=14000,
                              ram_total_mib=32212,ram_free_mib=20000,disk_free_bytes=40960,
                              comfy_running=0,comfy_pending=0,blender=0,gpu_apps=(),models=(),instances=()),**updates})


def consent(task):
    return {"approved_task_id":task["task_id"],"approved_route_sha256":router.route_task(task)["route_sha256"]}


class RouterTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir=Path(tmp.name).resolve()
        self.ledger=self.dir/"resources.sqlite"
        self.manager=ResourceManager(self.ledger,"OFFLINE")
        baseline=time.time()-5
        self.manager.record_budget("test-config-v1",snap(observed=baseline),
            [snap(observed=baseline+1,vram_free_mib=12000,ram_free_mib=18700)])

    def test_six_routes_and_execution_inference_are_distinct(self):
        for args in [("mac_agent","mac","samedi"),("samedi_agent","samedi","samedi"),
                     ("codex","mac","cloud"),("local_model","mac","mac"),
                     ("comfyui","samedi","samedi"),("blender","mac","none")]:
            t=card(*args);d=router.route_task(t)
            self.assertEqual(d["status"],"MANUAL_REQUIRED")
            self.assertEqual(d["route"],t)
            self.assertTrue(d["registerable"])
            self.assertFalse(d["dispatch_allowed"])
        d=router.route_task(card("samedi_agent","mac","samedi"))
        self.assertEqual(d["reason"],"UNSUPPORTED_HOST_COMBINATION")

    def test_shared_id_for_models_and_renderers(self):
        for args in [("mac_agent","mac","samedi"),("samedi_agent","samedi","samedi"),
                     ("local_model","samedi","samedi"),("comfyui","samedi","none"),("blender","samedi","none")]:
            t=card(*args);self.assertEqual(router.route_task(t)["gpu_gate"]["lane"],router.LANE)
            t["resource_requirements"]["gpu"]=False
            self.assertEqual(router.route_task(t)["reason"],"SAMEDI_GPU_PROFILE_REQUIRED")
        self.assertFalse(router.route_task(card("samedi_agent","samedi","mac"))["gpu_gate"]["required"])

    def test_metadata_only_and_explicit_verification(self):
        t=card(); t["command"]="pwd"
        self.assertEqual(router.route_task(t)["reason"],"TASK_SCHEMA")
        del t["command"]; t["workspace"]="../../real/working/session"
        self.assertEqual(router.route_task(t)["reason"],"INVALID_WORKSPACE_ID")
        t["workspace"]="fixture";t["verification_policy"]["artifact"]["name"]="../outside"
        self.assertEqual(router.route_task(t)["reason"],"INVALID_ARTIFACT_CONTRACT")
        t=card();t["parent_task_id"]=t["task_id"]
        self.assertEqual(router.route_task(t)["reason"],"INVALID_SESSION_OR_PARENT")
        t=card();t["verification_policy"]["required"]=False
        self.assertEqual(router.route_task(t)["reason"],"INVALID_VERIFICATION_POLICY")

    def test_cli_and_duplicate_json_fields(self):
        p=self.dir/"test.json";p.write_text(json.dumps(card()))
        with patch("agent_router.collect_snapshot") as observer,redirect_stdout(io.StringIO()) as out:
            self.assertEqual(router.main(["route",str(p)]),0)
            self.assertEqual(json.loads(out.getvalue())["status"],"MANUAL_REQUIRED")
            observer.assert_not_called()
        p.write_text('{"workspace":"one","workspace":"other"}')
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(router.main(["route",str(p)]),2)
            self.assertEqual(json.loads(out.getvalue())["reason"],"TASK_CARD_UNREADABLE")

    def test_physical_lane_competes_for_both_agents_and_renderers(self):
        t=card();first=router.SharedGpuLease(t,self.manager);owner=issue_owner()
        self.assertTrue(first.acquire(owner,snapshot=snap(),**consent(t))["granted"])
        for args in (("samedi_agent","samedi","samedi"),("comfyui","samedi","samedi"),("blender","samedi","none")):
            other=card(*args);next_lease=router.SharedGpuLease(other,self.manager)
            o=router.inspect_shared_gpu(other,mode="OFFLINE",snapshot=snap(),ledger=self.ledger)
            self.assertEqual(o["reason"],"SHARED_GPU_QUEUE_BUSY")
            self.assertEqual(next_lease.acquire(issue_owner(),snapshot=snap(),**consent(other))["reason"],"LANE_OCCUPIED")

    def test_lease_round_trip_disconnect_reconnect_no_duplicate(self):
        t=card();lease=router.SharedGpuLease(t,self.manager);owner=issue_owner()
        with self.assertRaisesRegex(Denied,"MANUAL_ROUTE_APPROVAL_REQUIRED"):
            lease.acquire(owner,snapshot=snap())
        unavailable=snap(problem="SSH_OR_REMOTE_PROBE_FAILED")
        self.assertFalse(lease.acquire(owner,snapshot=unavailable,**consent(t))["granted"])
        self.assertEqual(self.manager.status(t["task_id"])["state"],"QUEUED")
        self.assertTrue(lease.acquire(owner,snapshot=snap(),**consent(t))["granted"])
        self.assertEqual(lease.acquire(owner,snapshot=snap(),**consent(t))["reason"],"NOT_QUEUED")
        with subprocess.Popen([sys.executable,"-c","import sys; sys.stdin.read()"],stdin=subprocess.PIPE) as child:
            result=lease.start(owner,child.pid,snapshot=snap(),**consent(t))
            self.assertEqual(result["state"],"RUNNING")
            self.assertFalse(result["remote_task_started"])
            self.assertEqual(lease.finish(owner,snapshot=unavailable)["reason"],"EXECUTOR_STILL_RUNNING")
            child.stdin.close();child.wait(4)
        self.assertFalse(lease.finish(owner,snapshot=unavailable)["released"])
        after=lease.finish(owner,snapshot=snap())
        self.assertEqual((after["state"],after["artifact_verified"]),("EXECUTOR_EXITED",False))
        self.assertEqual(lease.acquire(owner,snapshot=snap(),**consent(t))["reason"],"NOT_QUEUED")
        with self.manager.tx() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM queue").fetchone()[0],1)

    def test_task_lease_immutable_against_same_uuid_or_other_owner(self):
        t=card();lease=router.SharedGpuLease(t,self.manager);owner=issue_owner()
        lease.acquire(owner,snapshot=snap(),**consent(t))
        with self.assertRaisesRegex(Denied,"GPU_ROUTE_BINDING_CONFLICT"):
            lease.acquire(issue_owner(),snapshot=snap(),**consent(t))
        changed={**t,"model":"other-model"}
        other=router.SharedGpuLease(changed,self.manager)
        with self.assertRaisesRegex(Denied,"GPU_ROUTE_BINDING_CONFLICT"):
            other.acquire(owner,snapshot=snap(),**consent(changed))

    def test_unknown_ledger_or_offline_probe_never_grants(self):
        t=card()
        out=router.inspect_shared_gpu(t,mode="OFFLINE",snapshot=snap(problem="PROBE_TIMEOUT"),ledger=self.ledger)
        self.assertEqual(out["status"],"BLOCKED")
        self.assertIn("PROBE_TIMEOUT",out["resource_blockers"])
        missing=self.dir/"new.sqlite"
        self.assertEqual(router.inspect_shared_gpu(t,mode="OFFLINE",snapshot=snap(),ledger=missing)["reason"],
                         "MISSING_OR_UNSAFE_QUEUE")
        self.assertFalse(missing.exists())
        self.assertEqual(router.inspect_shared_gpu(t,snapshot=snap())["reason"],"INVALID_PREFLIGHT_SOURCE")
        observed=router.inspect_shared_gpu(t,mode="OFFLINE",snapshot=snap(),ledger=self.ledger)
        self.assertEqual((observed["status"],observed["dispatch_allowed"]),("OBSERVED_ONLY",False))

    def test_python39_grammar(self):
        for module in ("agent_router.py","stage4_resources.py"):
            ast.parse((router.ROOT/module).read_text(),feature_version=(3,9))

    def test_deterministic_mac_coordinator_is_parent_only(self):
        t=card("mac_agent","mac","none")
        d=router.route_task(t)
        self.assertEqual((d["handoff"],d["dispatch_allowed"]),("local_mac_coordinator",False))
        t["parent_task_id"]=str(uuid4())
        self.assertEqual(router.route_task(t)["reason"],"MAC_COORDINATOR_PARENT_ONLY")
        t["parent_task_id"]=None;t["model"]="forbidden"
        self.assertEqual(router.route_task(t)["reason"],"MAC_COORDINATOR_PARENT_ONLY")
        t["model"]=None;t["session_id"]=str(uuid4())
        self.assertEqual(router.route_task(t)["reason"],"MAC_COORDINATOR_PARENT_ONLY")
