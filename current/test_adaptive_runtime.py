import copy,hashlib,json,os,tempfile,unittest,subprocess,sys
from pathlib import Path
from unittest.mock import patch
from stage6_gateway import Gateway
from adaptive_runtime import Adaptive,context_budget
from adaptive_cli import dashboard_summary
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name).resolve();self.root=self.base/"project";self.root.mkdir()
        self.state=self.base/"state";self.conf={"projects":{"demo":{"root":str(self.root),"spec":"v1","workspaces":{"mac":"demo"},"allowed_workflows":[]}}}
        self.conf["projects"]["other"]=dict(self.conf["projects"]["demo"])
        self.g=Gateway(self.state,self.conf,adaptive=True);self.a=self.g.adaptive
        self.d={"nonce":"batch-one","goal":"Correct file handling","criteria":[{"id":"unit","description":"unit suite passed","mode":"OFFLINE"},{"id":"live","description":"actual interface works","mode":"LIVE"}],"family":"software","configuration":"Existing LM Link and Qwen4","constraints":"Existing permissions; no model changes","next_action":"Read task card"}
    def call(self,n,d=None,p="demo"):return self.g.call(n,{"project_id":p,"data":json.dumps(d or {})})
    def open(self):
        out=self.call("mission_open",self.d);self.assertEqual(out["status"],"OK",out);return out
    def artifact(self,path="qa.log",body=b"verified receipt"):
        (self.root/path).write_bytes(body);return hashlib.sha256(body).hexdigest()
    def proof(self,row,key="unit",mode="OFFLINE",path="qa.log"):
        return dict(request_id=row["request_id"],revision=row["revision"],criterion=key,mode=mode,reviewer="independent operator",artifact=path,sha256=self.artifact(path),finding="Reviewed against original acceptance requirement")
    def review(self,d):return self.a.attach_reviewed("demo",self.conf["projects"]["demo"],self.root,d)
    def test_opt_in_and_original_tools(self):
        self.assertEqual(len(Gateway(self.state,self.conf).tools),7)
        self.assertEqual(len(self.g.tools),16)
        self.assertFalse(self.g.call("harness_capabilities",{})["automatic_session_intercept"])
        self.assertEqual(self.g.call("mission_open",{"project_id":"demo","data":"{"})["reason"],"INVALID_ADAPTIVE_JSON")
    def test_open_duplicate(self):
        a=self.open();b=self.open();self.assertEqual(a,b)
        self.assertEqual(len(self.call("mission_list")["missions"]),1)
        self.d["goal"]="different";self.assertEqual(self.call("mission_open",self.d)["reason"],"NONCE_CONFLICT")
    def test_recover_same_id(self):
        a=self.open()
        new=Gateway(self.state,self.conf,adaptive=True)
        self.assertEqual(new.call("mission_status",{"project_id":"demo","data":json.dumps(dict(request_id=a["request_id"]))}),a)
        self.assertEqual(dashboard_summary(self.state),[{"project":"demo","status":"RUNNING","count":1}])
        self.assertEqual(self.g.call("get_request_status",{"project_id":"demo","request_id":a["request_id"]})["request_id"],a["request_id"])
    def test_legacy_resume_ignores_native_card(self):
        a=self.open()
        from stage6_intake import Store,stamped
        s=Store(self.state)
        self.assertIsNone(s.newest_resume("demo",stamped(self.conf["projects"]["demo"])))
        self.assertEqual(self.call("mission_status",{"request_id":a["request_id"]})["mission_status"],"RUNNING")
    def test_scope_and_revision(self):
        a=self.open()
        self.assertEqual(self.call("mission_status",{"request_id":a["request_id"]},"other")["reason"],"UNKNOWN_REQUEST")
        self.conf["projects"]["demo"]["spec"]="v2"
        self.assertEqual(self.call("mission_status",{"request_id":a["request_id"]})["reason"],"PROJECT_REVISION_CHANGED")
    def test_checkpoint_returns_to_goal(self):
        a=self.open()
        d=dict(request_id=a["request_id"],revision=1,next_action="Fix browser address",last_verified="Read task",refs=["qa.log"],blocker="address mismatch")
        b=self.call("mission_checkpoint",d);self.assertEqual(b["mission_status"],"WAITING")
        self.assertEqual(self.call("mission_checkpoint",d)["reason"],"REVISION_CONFLICT")
        d.update(revision=2,next_action="Resume original test",blocker=None)
        c=self.call("mission_checkpoint",d);self.assertEqual(c["goal"],a["goal"]);self.assertEqual(c["configuration"],a["configuration"])
        self.assertEqual(c["mission_status"],"CHECKPOINTED");self.assertFalse(c["accepted"])
    def test_model_cannot_accept(self):
        a=self.open()
        self.assertNotIn("attach_reviewed",self.g.tools)
        d=dict(request_id=a["request_id"],revision=1,next_action="done",last_verified="everything",refs=[],status="VERIFIED")
        self.assertEqual(self.call("mission_checkpoint",d)["reason"],"INVALID_FIELDS")
    def test_review_modes(self):
        a=self.open()
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_PROOF_MODE"):self.review(self.proof(a,"live","OFFLINE"))
        b=self.review(self.proof(a));self.assertFalse(b["accepted"])
        c=self.review(self.proof(b,"live","LIVE","live.log"));self.assertTrue(c["accepted"])
        self.assertEqual(c["mission_status"],"VERIFIED")
    def test_stale_evidence(self):
        a=self.review(self.proof(self.open()))
        (self.root/"qa.log").write_bytes(b"changed")
        b=self.review(self.proof(a,"live","LIVE","live.log"))
        self.assertFalse(b["accepted"])
    def test_knowledge_scope(self):
        d=dict(id="vite-address",symptom="Vite IPv6",cause="test selected IPv4",fix="check listener before browser",evidence="qa.log",sha256=self.artifact(),expected_revision=0)
        self.a.learn_reviewed("demo",self.conf["projects"]["demo"],self.root,d)
        self.assertEqual(self.call("experience_recall")["notes"][0]["payload"]["fix"],d["fix"])
        self.assertEqual(self.call("experience_recall",p="other")["notes"],[])
        with self.assertRaises(ValueError):self.a.learn_reviewed("demo",self.conf["projects"]["demo"],self.root,d)
    def test_batch_and_hash(self):
        sha=self.artifact("a.ts",b"line 1\nline 2\n");self.artifact("b.ts",b"file b")
        a=self.call("read_project_batch",dict(files=[dict(path="a.ts",start_line=2),dict(path="b.ts")]))
        self.assertEqual(a["files"][0]["text"],"line 2\n")
        b=self.call("read_project_batch",dict(files=[dict(path="a.ts",start_line=2,known_sha256=sha)]))
        self.assertEqual(b["files"][0]["state"],"UNCHANGED_CALLER_HAS_RANGE")
        # No remembered hash supplied: always return content even after previous successful read.
        self.assertEqual(self.call("read_project_batch",dict(files=[dict(path="a.ts",start_line=2)]))["files"][0]["state"],"READ")
        self.artifact("a.ts",b"updated")
        self.assertEqual(self.call("read_project_batch",dict(files=[dict(path="a.ts",known_sha256=sha)]))["files"][0]["text"],"updated")
    def test_read_no_escape(self):
        self.artifact("a.txt",b"hello")
        (self.root/"link").symlink_to(self.root/"a.txt")
        for path in ("../outside","/etc/passwd",".env"):
            self.assertEqual(self.call("read_project_batch",dict(files=[dict(path=path)]))["status"],"BLOCKED")
        self.assertEqual(self.call("read_project_batch",dict(files=[dict(path="link")]))["files"][0]["state"],"UNAVAILABLE_OR_UNSAFE")
    def test_no_secret(self):
        self.artifact("a.txt",b"password: secret-example")
        self.assertEqual(self.call("read_project_batch",dict(files=[dict(path="a.txt")]))["files"][0]["state"],"UNAVAILABLE_OR_UNSAFE")
        self.d["goal"]="password: secret-example"
        self.assertEqual(self.call("mission_open",self.d)["reason"],"SENSITIVE_TEXT")
    def test_preflight_route(self):
        self.artifact("AGENTS.md",b"instructions")
        a=self.call("project_assist",dict(family="frontend",files=["AGENTS.md","missing"],tools=["python3"],changed=["a.tsx"],risk="high"))
        self.assertEqual(a["file_checks"],[{"path":"AGENTS.md","present":True},{"path":"missing","present":False}]);self.assertIn("independent_review",a["qa_advice"]);self.assertIn("ui_check_if_required",a["qa_advice"])
        self.assertFalse(a["dispatch"])
    def test_context(self):
        self.assertEqual(context_budget(dict(window=160000,used=130000,source="engine"))["advice"],"HANDOFF")
        a=context_budget(dict(window=200000,used=90000,source="bionic_estimate"));self.assertFalse(a["measured"])
        self.assertEqual(context_budget(dict(window=160000,used=None,source="unknown"))["advice"],"UNKNOWN")
    def test_wire_rpc(self):
        cfg=self.base/"config.json";cfg.write_text(json.dumps(self.conf));cfg.chmod(0o600)
        cmd=[sys.executable,str(Path(__file__).with_name("stage6_gateway.py")),"--config",str(cfg),"--state",str(self.state),"--adaptive"]
        def req(id_,method,params):return dict(jsonrpc="2.0",id=id_,method=method,params=params)
        requests=[req(1,"initialize",{"protocolVersion":"2025-03-26"}),{"jsonrpc":"2.0","method":"notifications/initialized"},req(2,"tools/list",{}),req(3,"tools/call",{"name":"mission_open","arguments":{"project_id":"demo","data":json.dumps(self.d)}})]
        proc=subprocess.run(cmd,input="\n".join(map(json.dumps,requests))+"\n",capture_output=True,text=True,timeout=10)
        self.assertEqual(proc.returncode,0,proc.stderr)
        rows=[json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(rows[1]["result"]["tools"]),16)
        self.assertEqual(json.loads(rows[2]["result"]["content"][0]["text"])["mission_status"],"RUNNING")
if __name__=="__main__":unittest.main()
