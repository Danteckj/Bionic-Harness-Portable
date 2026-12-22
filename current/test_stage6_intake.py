"""Non-live tests: MCP-shaped intake and local SQLite only, no Bionic or tools start."""
import ast
import copy
from pathlib import Path
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch

from stage6_intake import Denied, Store, handle, load_plan, record_checkpoint

CSV="На Windows посчитай сумму и количество положительных чисел из CSV. Собери итоговый отчёт."
IMG="Создай в ComfyUI изображение 512×384: бирюзовый керамический чайник на бежевой льняной скатерти, студийный свет."
SCENE="В копии сцены сдвинь DemoTarget на +0.75 по X, увеличь его высоту в 1.5 раза и перекрась в оранжевый. Остальные объекты не меняй."


class IntakeTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.project=self.root/"project"
        self.project.mkdir()
        (self.project/"numbers.csv").write_bytes(b"label,value\na,2\nb,-3\nc,5\n")
        (self.project/"source.blend").write_bytes(b"BLENDER fixture for intake only")
        self.state=self.root/"state"
        self.config={"projects":{"demo":{"root":str(self.project),"spec":"v1","mode":"OFFLINE",
                     "allowed_workflows":["windows.csv_stats","comfy.image","blender.copy_edit"],
                     "workspaces":{"mac":"mac-scope","samedi":"win-scope","blender":"scene-scope","comfyui":"image-scope"},
                     "inputs":{"numbers.csv":"numbers.csv","source.blend":{"path":"source.blend","object":"DemoTarget"}},
                     "profiles":{"comfy":{"model":"flux2-local","profile":"flux2-fixed","workflow":"bounded-image"}}}}}

    def call(self,n,**args):
        return handle(n,{"project_id":"demo",**args},self.state,self.config)

    def submit(self,text,nonce):
        return self.call("submit_request",text=text,nonce=nonce)

    def test_new_normal_requests_plan_different_bound_parameters(self):
        a=self.submit(CSV,"a")
        b=self.submit(IMG,"b")
        c=self.submit(SCENE,"c")
        self.assertTrue(all(o["status"]=="PLANNED" for o in (a,b,c)))
        self.assertTrue(all(o["dispatch_allowed"] is False for o in (a,b,c)))
        self.assertEqual(len({o["request_id"] for o in (a,b,c)}),3)
        la=load_plan(self.state,self.config,"demo",a["request_id"])
        lb=load_plan(self.state,self.config,"demo",b["request_id"])
        lc=load_plan(self.state,self.config,"demo",c["request_id"])
        self.assertEqual(la["nodes"][0]["action"]["operation"],"csv.sum_positive")
        self.assertEqual((lb["nodes"][0]["action"]["width"],lb["nodes"][0]["action"]["height"]),(512,384))
        self.assertEqual(lc["nodes"][0]["action"]["params"]["translation"]["delta"],0.75)
        self.assertNotIn("numbers.csv",str(a))  # never echo request or plan in MCP result

    def test_unsupported_scope_is_durable_and_reason_specific(self):
        text="Изучи проект, найди ошибку и исправь её"
        a=self.submit(text,"review")
        self.assertEqual(a["reason"],"BUG_TRIAGE_NEEDS_BOUND_CASE")
        self.assertEqual(a["status"],"BLOCKED")
        self.assertIn("рабочую копию",a["next_action"])
        self.assertEqual(Store(self.state).find("demo",a["request_id"])["text_redacted"],text)
        self.assertEqual(self.call("get_request_status",request_id=a["request_id"])["status"],"BLOCKED")
        self.assertFalse(self.call("continue_request",request_id=a["request_id"])["dispatch_allowed"])

    def test_unknown_reference_and_long_requirements_stored_no_dispatch(self):
        a=self.submit("Создай изображение через ComfyUI по этому референсу","photo")
        self.assertEqual(a["reason"],"REFERENCE_WORKFLOW_REQUIRED")
        text="Проверь требования по сценарию. "*101
        b=self.submit(text,"long")
        self.assertEqual(b["reason"],"LONG_INTAKE_REQUIRES_SCOPING")
        self.assertEqual(Store(self.state).find("demo",b["request_id"])["text_redacted"],text.strip())

    def test_never_persist_auth_material_or_echo_it(self):
        raw=CSV+"\nOPENAI_API_KEY=generic-sensitive-3217\nПароль: not-a-real-test-secret\nghp_12345abcdefghi"
        a=self.submit(raw,"sensitive")
        self.assertEqual(a["reason"],"SENSITIVE_REQUEST_REDACTED")
        state=(self.state/"stage6-intake.sqlite").read_bytes()
        for secret in (b"generic-sensitive-3217",b"not-a-real-test-secret",b"ghp_12345abcdefghi"):
            self.assertNotIn(secret,state)
            self.assertNotIn(secret.decode(),str(a))
        self.assertEqual(self.submit(CSV,"ghp_12345abcdefghi")["reason"],"INVALID_NONCE")

    def test_nonce_reuse_conflict_across_restart_and_concurrent_publish(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(lambda _:self.submit(CSV,"shared"),range(2)))
        self.assertEqual({r["status"] for r in result},{"PLANNED"})
        self.assertEqual(result[0]["request_id"],result[1]["request_id"])
        self.assertEqual(sum(r["reused"] for r in result),1)
        self.assertTrue(self.submit(CSV,"shared")["reused"])
        self.assertEqual(self.submit(IMG,"shared")["reason"],"NONCE_CONFLICT")

    def test_continue_last_same_request_and_new_catalog_cannot_resume(self):
        a=self.submit(CSV,"run")
        r=load_plan(self.state,self.config,"demo",a["request_id"])
        n=r["nodes"][0]["task_id"]
        saved=record_checkpoint(self.state,self.config,"demo",a["request_id"],1,"CHECKPOINTED",
                                "RECONCILE_SAME_DISPATCH",node_id=n,receipt_sha256="b"*64)
        self.assertEqual(saved["checkpoint"]["revision"],2)
        resumed=self.call("continue_request")
        self.assertEqual(resumed["request_id"],a["request_id"])
        self.assertEqual(resumed["checkpoint"]["next_action"],"RECONCILE_SAME_DISPATCH")
        self.assertFalse(resumed["dispatch_allowed"])
        phrase=self.submit("Продолжи разработку проекта с последней контрольной точки.","resume")
        self.assertEqual(phrase["resume_request_id"],a["request_id"])
        self.assertEqual(load_plan(self.state,self.config,"demo",phrase["request_id"]),r)
        self.config["projects"]["demo"]["spec"]="v2"
        self.assertEqual(self.call("continue_request",request_id=a["request_id"])["reason"],"PROJECT_REVISION_CHANGED")

    def test_final_node_guard_and_checkpoint_cas(self):
        a=self.submit(CSV,"run")
        r=load_plan(self.state,self.config,"demo",a["request_id"])
        with self.assertRaisesRegex(Denied,"CHECKPOINT_FINAL_PROOF_REQUIRED"):
            record_checkpoint(self.state,self.config,"demo",a["request_id"],1,"VERIFIED","RETURN_VERIFIED_RESULT",
                              node_id=r["nodes"][0]["task_id"],receipt_sha256="a"*64)
        with self.assertRaisesRegex(Denied,"CHECKPOINT_REVISION_CONFLICT"):
            record_checkpoint(self.state,self.config,"demo",a["request_id"],2,"VERIFIED","RETURN_VERIFIED_RESULT",
                              node_id=r["final_task_id"],receipt_sha256="a"*64)
        out=record_checkpoint(self.state,self.config,"demo",a["request_id"],1,"VERIFIED","RETURN_VERIFIED_RESULT",
                              node_id=r["final_task_id"],receipt_sha256="a"*64)
        self.assertEqual(out["status"],"VERIFIED")
        self.assertEqual(self.call("continue_request",request_id=a["request_id"])["status"],"VERIFIED")

    def test_request_path_and_impersonated_tools_rejected(self):
        self.assertEqual(self.call("submit_request",text=CSV,nonce="hack",path="/tmp")["reason"],"INVALID_TOOL_ARGUMENTS")
        self.assertEqual(self.call("run_shell",command="pwd")["reason"],"UNKNOWN_INTAKE_TOOL")
        a=self.submit(CSV,"one")
        self.config["projects"]["other"]=copy.deepcopy(self.config["projects"]["demo"])
        result=handle("get_request_status",{"project_id":"other","request_id":a["request_id"]},self.state,self.config)
        self.assertEqual(result["reason"],"UNKNOWN_REQUEST")
        self.config["projects"]["demo"]["inputs"]["numbers.csv"]="../outside.csv"
        self.assertEqual(self.submit(CSV,"two")["reason"],"SCOPED_INPUT_UNAVAILABLE")

    def test_no_symlink_no_read_when_workflow_forbidden_or_unrelated(self):
        out=self.root/"outside.csv";out.write_bytes(b"label,value\na,1\n")
        (self.project/"link.csv").symlink_to(out)
        self.config["projects"]["demo"]["inputs"]["numbers.csv"]="link.csv"
        self.assertEqual(self.submit(CSV,"link")["reason"],"SCOPED_INPUT_UNAVAILABLE")
        with patch("stage6_intake.local_input",side_effect=AssertionError("unnecessary file read")):
            self.assertEqual(self.submit(IMG,"no-files")["status"],"PLANNED")
            self.config["projects"]["demo"]["allowed_workflows"]=[]
            self.assertEqual(self.submit(CSV,"disabled")["reason"],"WORKFLOW_NOT_ALLOWED")

    def test_readonly_inputs_and_preserve_request_when_mount_unavailable(self):
        original=(self.project/"numbers.csv").read_bytes()
        self.submit(CSV,"work")
        self.assertEqual((self.project/"numbers.csv").read_bytes(),original)
        self.config["projects"]["demo"]["root"]=str(self.root/"unmounted")
        out=self.submit(CSV,"mount-check")
        self.assertEqual(out["reason"],"SCOPED_INPUT_UNAVAILABLE")
        self.assertTrue(out["request_id"])

    def test_foreign_db_not_taken_over(self):
        self.state.mkdir(mode=0o700)
        p=self.state/"stage6-intake.sqlite"
        with closing(sqlite3.connect(p)) as c:
            c.execute("CREATE TABLE unrelated(a int)")
            c.commit()
        p.chmod(0o600)
        self.assertEqual(self.submit(CSV,"wrong-db")["reason"],"UNSAFE_INTAKE_DATABASE")
        with closing(sqlite3.connect(p)) as c:
            self.assertEqual(c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(),[("unrelated",)])

    def test_python39_grammar(self):
        ast.parse(Path("stage6_intake.py").read_text(),feature_version=(3,9))

    def test_resume_uses_real_checkpoint_over_new_unstarted_request(self):
        started=self.submit(CSV,"earlier")
        unstarted=self.submit(IMG,"later")
        p=load_plan(self.state,self.config,"demo",started["request_id"])
        record_checkpoint(self.state,self.config,"demo",started["request_id"],1,"CHECKPOINTED",
                          "RECONCILE_SAME_DISPATCH",node_id=p["nodes"][0]["task_id"],receipt_sha256="b"*64)
        self.assertNotEqual(started["request_id"],unstarted["request_id"])
        self.assertEqual(self.call("continue_request")["request_id"],started["request_id"])
        with self.assertRaisesRegex(Denied,"CHECKPOINT_PHASE_MISMATCH"):
            record_checkpoint(self.state,self.config,"demo",started["request_id"],2,"PLANNED",
                              "REGISTER_AND_OBSERVE_READY_NODES",node_id=p["nodes"][0]["task_id"],receipt_sha256="b"*64)

    def test_read_without_intake_never_creates_store(self):
        self.assertEqual(self.call("continue_request")["reason"],"NO_CHECKPOINT")
        self.assertEqual(self.call("get_request_status",request_id="11111111-1111-4111-8111-111111111108")["reason"],"UNKNOWN_REQUEST")
        self.assertFalse(self.state.exists())
