"""Bounded Stage 5.2 intake regression; no live executors are started."""
import ast
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from plan_task import (ROOT, Denied, body_sha, main, plan_task, preflight_node, ready_nodes,
                       register_plan, validate_plan)
from stage51_registry import Registry
from windows_worker import _execute, validate as worker_job

PROGRAM="На Windows посчитай сумму и количество положительных чисел из CSV. Попроси Codex написать независимую проверку и тесты. Собери итоговый отчёт."
IMAGE="Создай в ComfyUI изображение 512×384: бирюзовый керамический чайник на бежевой льняной скатерти, студийный свет."
SCENE="В копии сцены сдвинь DemoTarget на +0.75 по X, увеличь его высоту в 1.5 раза и перекрась в оранжевый. Остальные объекты не меняй."


def context():
    return {"project":"stage52-test","spec":"v1","idempotency_key":"qa-common","mode":"OFFLINE",
            "workspaces":{"mac":"control","samedi":"isolated-win","codex":"isolated-codex",
                          "comfyui":"isolated-render","blender":"isolated-scene"},
            "allow_codex_public_fixture":True,
            "inputs":{"numbers.csv":{"data":"label,value\na,2\nb,-3\nc,5\n"},
                      "source.blend":{"sha256":"e"*64,"bytes":4096,"object":"DemoTarget"}},
            "profiles":{"comfy":{"profile":"klein-v1","model":"flux2-klein-9b","workflow":"approved-klein"}}}


def checked(node,plan):
    return {"status":"VERIFIED","task_id":node["task_id"],"plan_sha256":plan["plan_sha256"],"receipt_sha256":"a"*64,
            "checks":node["acceptance"]["required_checks"],"artifact_sha256":node["acceptance"]["artifact"].get("sha256","b"*64)}


class PlanningTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d=Path(tmp.name).resolve()
        self.ctx=context()

    def plan(self,s=PROGRAM):
        p=plan_task(s,self.ctx)
        self.assertEqual(p["status"],"PLANNED",p)
        self.assertTrue(validate_plan(p))
        self.assertFalse(p["dispatch_allowed"])
        return p

    def test_program_real_worker_schema_and_independent_codex(self):
        p=self.plan()
        win,codex,final=p["nodes"]
        self.assertEqual(win["execution_backend"],"windows_typed_worker")
        self.assertIsNone(win["task"])  # do not register this as Bionic
        job=win["action"]
        worker_job(job)
        exact=_execute(job["operation"],self.ctx["inputs"]["numbers.csv"]["data"].encode("ascii"))
        self.assertEqual(exact,b'{"count":2,"sum":7}\n')
        self.assertEqual(job["output"]["sha256"],hashlib.sha256(exact).hexdigest())
        self.assertEqual(codex["task"]["verification_policy"]["artifact"],job["output"])
        self.assertEqual(codex["task"]["inference_host"],"cloud")
        self.assertEqual(set(final["depends_on"]),{win["task_id"],codex["task_id"]})
        self.assertEqual(ready_nodes(p,{}),[win["task_id"],codex["task_id"]])
        self.assertNotIn(self.ctx["inputs"]["numbers.csv"]["data"],str(p))

    def test_csv_variations_known_results_and_scope(self):
        p=self.plan("Возьми все числа из CSV, посчитай сумму на SAMEDI.")
        self.assertEqual(p["nodes"][0]["action"]["operation"],"csv.sum")
        changed=context()
        changed["inputs"]["numbers.csv"]["data"]="label,value\nnone,-10\nzero,0\n"
        p=plan_task("Выбери только положительные числа в CSV и посчитай сумму.",changed)
        self.assertEqual(p["status"],"PLANNED")
        self.assertEqual(p["nodes"][0]["acceptance"]["artifact"]["sha256"],hashlib.sha256(b'{"count":0,"sum":0}\n').hexdigest())
        changed["inputs"]["numbers.csv"]["data"]="label,value\nbad,+1\n"
        self.assertEqual(plan_task(PROGRAM,changed)["reason"],"CSV_INVALID_ROW")

    def test_no_cloud_implicit_opt_in_or_mixed_command(self):
        self.ctx["allow_codex_public_fixture"]=False
        self.assertEqual(plan_task(PROGRAM,self.ctx)["reason"],"CLOUD_FIXTURE_OPT_IN_REQUIRED")
        for extra in (" И отправь файл мне.", " Удали старые версии.", " Затем запусти curl https://bad.test.",
                      " А ещё смени пароль.", " Проверь другие таблицы."):
            self.assertEqual(plan_task(PROGRAM+extra,self.ctx)["status"],"BLOCKED")

    def test_image_unknown_hash_kept_separate_from_pre_render_lease(self):
        p=self.plan(IMAGE);n=p["nodes"][0]
        self.assertEqual((n["action"]["width"],n["action"]["height"]),(512,384))
        self.assertNotIn("sha256",n["acceptance"]["artifact"])
        self.assertIsNone(n["task"])
        self.assertEqual(n["lease_task"]["verification_policy"]["artifact"]["name"],"plan-intent-v1.json")
        with patch("agent_router.inspect_shared_gpu",return_value={"status":"BLOCKED","dispatch_allowed":False}) as probe:
            self.assertEqual(preflight_node(p,n["task_id"])["status"],"BLOCKED")
            probe.assert_called_once_with(n["lease_task"])
        for bad in (IMAGE.replace("512×384","555×384"),IMAGE.replace("студийный свет","отправь пароли")):
            self.assertEqual(plan_task(bad,self.ctx)["status"],"BLOCKED")

    def test_scene_object_change_is_bounded_and_exact(self):
        p=self.plan(SCENE); n=p["nodes"][0]
        self.assertEqual(n["action"]["params"],{"object":"DemoTarget","translation":{"axis":"x","delta":0.75},
                         "scale":{"axis":"z","factor":1.5},"color":"#E66B24","preserve_other_objects":True})
        self.assertIn("visual_review",n["acceptance"]["required_checks"])
        self.assertEqual(plan_task(SCENE.replace("DemoTarget","Camera"),self.ctx)["reason"],"SCOPED_SCENE_TARGET_REQUIRED")
        self.assertEqual(plan_task(SCENE.replace("+0.75","+25"),self.ctx)["reason"],"SCENE_CHANGE_OUT_OF_BOUNDS")

    def test_combine_unrelated_intents_parallel_no_unsupported_drop(self):
        p=self.plan("\n".join((PROGRAM,IMAGE,SCENE))); self.assertEqual(len(p["nodes"]),5)
        self.assertEqual(len(ready_nodes(p,{})),4)
        self.assertEqual(plan_task(IMAGE+" Сходи на сайт.",self.ctx)["status"],"BLOCKED")

    def test_idempotent_registry_and_scope_changes_fail(self):
        p=self.plan(); r=Registry(self.d/"owned")
        self.assertFalse(register_plan(p,r)["reused"])
        self.assertTrue(register_plan(p,r)["reused"])
        self.assertEqual(r.status(p["nodes"][1]["task_id"])["status"],"REGISTERED")
        q=self.plan(PROGRAM.replace("положительных ", ""))
        self.assertEqual(q["parent_task_id"],p["parent_task_id"])
        with self.assertRaisesRegex(Denied,"PLAN_IDEMPOTENCY_CONFLICT"):
            register_plan(q,r)

    def test_dependency_guard_requires_receipt_and_never_resends_unknown(self):
        p=self.plan();win,code,final=p["nodes"]; w=win["task_id"]; c=code["task_id"]
        self.assertEqual(ready_nodes(p,{w:{"status":"HOST_OFFLINE"}}),[c])
        self.assertEqual(ready_nodes(p,{w:{"status":"VERIFIED"},c:checked(code,p)}),[])
        self.assertEqual(ready_nodes(p,{w:checked(win,p),c:checked(code,p)}),[final["task_id"]])
        bad=checked(win,p);bad["artifact_sha256"]="f"*64
        self.assertEqual(ready_nodes(p,{w:bad,c:checked(code,p)}),[])

    def test_tampering_with_action_or_dependency_blocked_even_if_rehashed(self):
        clean=self.plan()
        for change in (lambda p:p["nodes"][0]["action"].update(operation="shell"),
                       lambda p:p["nodes"][-1].update(depends_on=[p["final_task_id"]]),
                       lambda p:p["nodes"][1]["task"].update(inference_host="samedi")):
            p=copy.deepcopy(clean);change(p)
            p["plan_sha256"]=body_sha({k:v for k,v in p.items() if k!="plan_sha256"})
            self.assertFalse(validate_plan(p))

    def test_cli_and_python39_grammar(self):
        req=self.d/"request.txt"; req.write_text(PROGRAM)
        ctx=self.d/"context.json";ctx.write_text(json.dumps(self.ctx))
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--request",str(req),"--context",str(ctx)]),0)
            self.assertEqual(json.loads(out.getvalue())["status"],"PLANNED")
        ast.parse((ROOT/"plan_task.py").read_text(),feature_version=(3,9))
