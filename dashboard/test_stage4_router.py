import unittest
from dataclasses import replace
from stage4_router import TaskSpec,Snapshot,Executor,route,load_profile
class RouteTests(unittest.TestCase):
    def setUp(self):
        self.t=TaskSpec("game","check","tools","agent","project","internal",input_tokens=400,output_tokens=200)
        self.e=Executor("tested-model","gpu-model-a","local_agent","samedi","local","ready",98,
                        verified_caps=("tool_calls",),measured_window=8192,used_tokens=500,
                        requires_gpu=True,gpu_admission="available")
    def decide(self,t,*es):
        return route(t,Snapshot(es,100),now=100)
    def test_only_structured_tool_capability(self):
        a=replace(self.e,executor_id="qwen3b",verified_caps=("text_json",))
        d=self.decide(self.t,a,self.e)
        self.assertEqual((d.status,d.executor_id,d.needs_gpu_admission),("PLAN",self.e.executor_id,True))
        self.assertIn("MISSING_VERIFIED_CAPS",d.rejections["qwen3b"])
    def test_mac_fallback_if_windows_offline_only_with_optin(self):
        win=replace(self.e,state="offline")
        mac=replace(self.e,executor_id="codex-mac",group="provider-a",role="codex",host="mac",data_boundary="local",
                    requires_gpu=False,cloud_quota_available=True)
        self.assertIsNone(self.decide(self.t,win,mac).executor_id)
        self.assertEqual(self.decide(replace(self.t,cloud_opt_in=True),win,mac).executor_id,"codex-mac")
        self.assertIsNone(self.decide(replace(self.t,cloud_opt_in=True,privacy="confidential"),win,mac).executor_id)
    def test_costly_programmatic_render_and_resource_roles(self):
        t=replace(self.t,kind="scene",profile="creative",input_tokens=0,output_tokens=0)
        e=Executor("blender","renderer","blender","samedi","local","ready",100,
                   ("scene_render",),requires_gpu=True,gpu_admission="wait")
        d=self.decide(t,self.e,e)
        self.assertEqual(d.status,"WAIT")
        self.assertEqual(self.decide(t,replace(e,gpu_admission="available")).executor_id,"blender")
        self.assertEqual(self.decide(replace(t,profile="agent"),e).reasons,("PROFILE_MISMATCH",))
        r=Executor("resources","host-probe","resource_manager","mac","local","ready",100,("resource_probe",))
        self.assertEqual(self.decide(replace(t,kind="resources"),r).executor_id,"resources")
    def test_live_context_unknown_or_too_small(self):
        for e in [replace(self.e,measured_window=None), replace(self.e,used_tokens=None),
                  replace(self.e,measured_window=1600,used_tokens=1000),
                  replace(self.e,measured_window=300000,used_tokens=179500)]:
            self.assertIsNone(self.decide(self.t,e).executor_id)
        self.assertIsNone(self.decide(replace(self.t,tool_tokens=7000),replace(self.e,measured_window=8192,used_tokens=701)).executor_id)
    def test_cloud_limit_wait_not_retry(self):
        c=replace(self.e,executor_id="codex",role="codex",host="mac",data_boundary="cloud",cloud_quota_available=False)
        self.assertEqual(self.decide(replace(self.t,cloud_opt_in=True),c).status,"WAIT")
    def test_verifier_independent(self):
        t=replace(self.t,kind="verify")
        v=replace(self.e,verified_caps=("verify",))
        self.assertEqual(self.decide(t,v).reasons,("UNKNOWN_PRODUCER",))
        self.assertIn("NOT_INDEPENDENT",self.decide(replace(t,producer_group=v.group),v).rejections[v.executor_id])
        self.assertEqual(self.decide(replace(t,producer_group="independent"),v).status,"PLAN")
    def test_fail_closed_bad_input_staleness_quota(self):
        self.assertIsNone(self.decide(replace(self.t,cloud_opt_in="yes"),self.e).executor_id)
        self.assertIsNone(self.decide(self.t,self.e,self.e).executor_id)
        self.assertIsNone(route(self.t,Snapshot((self.e,),1),now=100).executor_id)
        self.assertIsNone(self.decide(self.t,replace(self.e,observed_at=101)).executor_id)
        self.assertIsNone(self.decide(self.t,replace(self.e,measured_window="8192")).executor_id)
    def test_history_and_complexity(self):
        a=replace(self.e,executor_id="a",success_count=1,trial_count=10)
        b=replace(self.e,executor_id="b",success_count=9,trial_count=10)
        self.assertEqual(self.decide(self.t,a,b).executor_id,"b")
        self.assertIsNone(self.decide(replace(self.t,complexity=3),b).executor_id)
    def test_profiles_not_model_default(self):
        for k in ("agent","creative"): self.assertIsNone(load_profile(k)["default_model"])
        with self.assertRaises(ValueError): load_profile("../config")
    def test_unknown_render_backend_not_free_gpu(self):
        t=replace(self.t,kind="video",profile="creative")
        e=Executor("worker","render-a","comfyui","samedi","local","ready",99,("video_render",))
        self.assertIn("UNVERIFIED_COMPUTE_BACKEND",self.decide(t,e).rejections["worker"])
