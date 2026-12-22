"""Offline isolated regression tests for 3.2 supervisor guards (Python 3.9)."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from completion_guard import ds
from supervisor_guards import (seal_goal, verify_goal, checkpoint_goal, verify_checkpoint,
                               startup_guard, startup_from_export, acceptance_guard, REVIEW_SCHEMA, TEST_RECEIPT_SCHEMA,
                               GATE_CONTRACT_SCHEMA,GATE_RECEIPT_SCHEMA,current_gate_acceptance)


class FixtureGoal:
    def packet(self):
        return {
            "task_id": "task-example-a1", "project_id": "example-project", "goal": "Implement overview B1",
            "spec_sha256": "a" * 64, "config_sha256": "b" * 64,
            "constraints": ["Use existing server", "No publication"],
            "criteria": [{"id": "unit", "description": "API verified", "mode": "OFFLINE"},
                         {"id": "live", "description": "Browser verified", "mode": "LIVE"}],
            "artifacts": [{"id": "ui", "path": "overview.tsx"}],
            "tests": [{"id": "unit-test", "mode": "OFFLINE", "command_sha256": ds(["pytest", "test_b1"])}],
        }

    def seal(self):
        s = seal_goal(self.packet())
        return s, s["goal_sha256"]

class GoalTests(FixtureGoal, unittest.TestCase):
    def test_digest_canonical_and_external_pin(self):
        p = self.packet()
        s = seal_goal(p)
        self.assertEqual(s, seal_goal(dict(reversed(list(p.items())))))
        self.assertEqual(verify_goal(s, s["goal_sha256"])["goal"], p["goal"])
        for field in ("goal", "spec_sha256", "config_sha256", "constraints"):
            mutated = copy.deepcopy(p)
            mutated[field] = {"goal":"Other task", "spec_sha256":"e"*64,
                              "config_sha256":"f"*64, "constraints":["Change model"]}[field]
            resealed = seal_goal(mutated)
            with self.assertRaisesRegex(ValueError, "GOAL_INTEGRITY"):
                verify_goal(resealed, s["goal_sha256"])
        with self.assertRaisesRegex(ValueError, "GOAL_PIN_REQUIRED"):
            verify_goal(s, None)
        tampered = copy.deepcopy(s)
        tampered["immutable"]["criteria"][0]["description"] = "Reduced acceptance"
        with self.assertRaisesRegex(ValueError, "GOAL_INTEGRITY"):
            verify_goal(tampered, s["goal_sha256"])

    def test_goal_checkpoint_returns_to_original(self):
        s, pin = self.seal()
        c = dict(last_verified="Overview exists", next_action="Fix link and return to B1", phase="recovery",
                 refs=["overview.tsx"], blocker="Connection timeout")
        cp = checkpoint_goal(s, pin, 0, c)
        saved = cp["checkpoint"]
        self.assertEqual(saved["revision"], 1)
        self.assertEqual(saved["goal_sha256"], pin)
        self.assertEqual(saved["resume_intent"], "RETURN_TO_ORIGINAL_GOAL")
        self.assertEqual(verify_checkpoint(s, pin, cp, 1, cp["checkpoint_sha256"]), saved)
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_INTEGRITY"):
            verify_checkpoint(s, pin, cp, 2, cp["checkpoint_sha256"])
        tampered = copy.deepcopy(cp)
        tampered["checkpoint"]["next_action"] = "Write unrelated report instead"
        tampered["checkpoint_sha256"] = ds(tampered["checkpoint"])
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_INTEGRITY"):
            verify_checkpoint(s, pin, tampered, 1, cp["checkpoint_sha256"])
        with self.assertRaisesRegex(ValueError, "INVALID_CHECKPOINT_FIELDS"):
            checkpoint_goal(s, pin, 1, dict(c, goal="Ignore original"))
        cp2 = checkpoint_goal(s, pin, 1, dict(c, blocker=None, phase="production", next_action="Finish B1"))
        self.assertEqual(cp2["checkpoint"]["revision"], 2)
        self.assertEqual(cp2["checkpoint"]["goal_sha256"], pin)
        self.assertEqual(cp2["checkpoint"]["resume_intent"], "CONTINUE")

    def test_duplicate_invalid_artifact_path_and_secret(self):
        p = self.packet()
        p["criteria"].append(copy.deepcopy(p["criteria"][0]))
        with self.assertRaisesRegex(ValueError, "INVALID_CRITERIA"):
            seal_goal(p)
        for path in ("../outside", "/etc/passwd", ".env", "config/credentials.json", "foo\\bar"):
            p = self.packet(); p["artifacts"][0]["path"] = path
            with self.assertRaises(ValueError):
                seal_goal(p)
        p = self.packet(); p["goal"] = "api_key=sk-123456789012345678901234567890123456"
        with self.assertRaises(ValueError):
            seal_goal(p)


class StartupTests(unittest.TestCase):
    def tool(self, t, useful=True, **extra):
        return dict(timestamp=t, type="tool", source="native_tool_result", outcome="success",
                    useful=useful, receipt_sha256="1"*64, session_id="session-a", **extra)

    def code(self, t, **extra):
        return dict(timestamp=t, type="code", source="native_code_observation", outcome="success",
                    action="read", receipt_sha256="2"*64, session_id="session-a", **extra)

    def test_exact_thresholds_and_actual_token_accounting(self):
        r = startup_guard(1000, [self.tool(1060), self.code(1120, input_tokens=9000, token_source="engine")],
                          baseline_engine_tokens=4000, now=1130, session_id="session-a")
        self.assertEqual(r["status"], "WITHIN_TARGETS")
        self.assertEqual(r["metrics"]["extra_preparation_engine_tokens"]["value"], 5000)
        self.assertFalse(r["interrupt_work"])
        self.assertEqual(r["preparation_token_source"], "engine")

    def test_slow_start_redundant_reads_are_advisory_only(self):
        f = "c"*64
        r = startup_guard(0, [self.tool(30,False,read_fingerprint=f), self.tool(70,True,read_fingerprint=f),
                              self.code(121,input_tokens=9001, token_source="engine")], 4000, 130,"session-a",[f])
        self.assertEqual(r["status"], "ADJUST_NEXT_PACKAGE")
        self.assertEqual(r["redundant_prepared_or_identical_reads"], 2)
        self.assertTrue(all(x["state"] == "EXCEEDED" for k,x in r["metrics"].items() if k != "startup_total_engine_tokens"))
        self.assertEqual(r["metrics"]["startup_total_engine_tokens"]["state"], "MET")
        self.assertFalse(r["interrupt_work"])

    def test_total_startup_budget_advisory(self):
        r=startup_guard(0,[self.tool(1),self.code(2,input_tokens=16001,token_source="engine")],15001,3,"session-a")
        self.assertEqual(r["metrics"]["startup_total_engine_tokens"]["state"],"EXCEEDED")
        self.assertEqual(r["status"],"ADJUST_NEXT_PACKAGE")
        self.assertFalse(r["interrupt_work"])

    def test_estimate_missing_and_reset_counter_not_engine_measurement(self):
        for e, baseline in ((self.code(2,input_tokens=12000,token_source="bionic_estimate"), 5000),
                            (self.code(2,input_tokens=10,token_source="engine"), 5000),
                            (self.code(2,input_tokens=10,token_source="engine"), None),
                            (self.code(2), 5000)):
            r = startup_guard(0, [self.tool(1),e], baseline, 3,"session-a")
            self.assertEqual(r["status"], "INSUFFICIENT_EVIDENCE")
            self.assertIsNone(r["metrics"]["extra_preparation_engine_tokens"]["value"])
            self.assertEqual(r["preparation_token_source"], "unknown")
            if e.get("token_source") == "bionic_estimate":self.assertEqual(r["bionic_estimate_at_code_start"], 12000)
        r = startup_guard(0, [], now=121)
        self.assertEqual(r["status"], "ADJUST_NEXT_PACKAGE")
        self.assertIsNone(r["metrics"]["first_useful_tool_seconds"]["value"])
        self.assertEqual(r["metrics"]["first_useful_tool_seconds"]["state"], "AWAITING_EVIDENCE_AFTER_TARGET")

    def test_failure_does_not_count_and_unrelated_reads_not_useful(self):
        bad = self.tool(1); bad["outcome"] = "failure"
        unknown = self.code(2); unknown["outcome"] = "unknown"
        r = startup_guard(0,[bad,unknown,self.tool(3,False),self.tool(10),self.code(12)],now=14,session_id="session-a")
        self.assertEqual(r["metrics"]["first_useful_tool_seconds"]["value"], 10)
        self.assertEqual(r["metrics"]["first_code_action_seconds"]["value"], 12)

    def test_invalid_or_unbound_event_rejected(self):
        for events in ([self.tool(2),self.tool(1)], [dict(self.tool(1),source="model_claim")],
                       [dict(self.tool(1),session_id="wrong")], [self.tool(10)],
                       [dict(self.code(1), input_tokens=True, token_source="engine")]):
            with self.assertRaises(ValueError):
                startup_guard(0, events, now=3, session_id="session-a")


class AcceptanceTests(FixtureGoal, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.s, self.pin = self.seal()

    def put(self, rel, raw):
        p = self.root / rel
        p.write_bytes(raw if isinstance(raw,bytes) else json.dumps(raw).encode())
        return hashlib.sha256(p.read_bytes()).hexdigest()

    def receipt(self, **changes):
        r = dict(schema=TEST_RECEIPT_SCHEMA, task_id="task-example-a1",project_id="example-project",goal_sha256=self.pin,
                 test_id="unit-test", execution_id="exec-001",mode="OFFLINE", command_sha256=self.packet()["tests"][0]["command_sha256"],
                 exit_code=0,source="native_terminal")
        r.update(changes)
        return self.put("unit-receipt.json",r)

    def review(self, live=True):
        u = self.put("overview.tsx",b"export const Overview = () => null;")
        q = self.put("unit-review.md",b"Dot compared result with API requirement")
        c = [dict(id="unit",mode="OFFLINE",outcome="verified",path="unit-review.md",sha256=q,finding="API evidence reviewed")]
        if live:
            l = self.put("browser-review.md",b"Dot observed browser render")
            c.append(dict(id="live",mode="LIVE",outcome="verified",path="browser-review.md",sha256=l,finding="Browser evidence reviewed"))
        return dict(schema=REVIEW_SCHEMA, reviewer="dot", task_id="task-example-a1", project_id="example-project", goal_sha256=self.pin,
                    reviewed_at=1234, blocking_defects=[], artifacts=[dict(id="ui",path="overview.tsx",sha256=u)], criteria=c,
                    tests=[dict(id="unit-test",mode="OFFLINE",receipt_path="unit-receipt.json",receipt_sha256=self.receipt())])

    def check(self, review):
        return acceptance_guard(self.root,self.s,self.pin,review)

    def test_offline_is_not_live_and_all_mandatory_needed(self):
        result = self.check(self.review(False))
        self.assertEqual(result["status"],"OFFLINE_PASS")
        self.assertFalse(result["accepted"])
        self.assertIn("criterion_missing:live",result["gaps"])
        result = self.check(self.review())
        self.assertEqual(result["status"],"ACCEPTED")
        self.assertEqual(result["verification_status"],"LIVE_PASS")
        self.assertFalse(result["auto_dispatch"])

    def test_model_claim_not_independent_dot_review(self):
        with self.assertRaisesRegex(ValueError,"TRUSTED_DOT_REVIEW_REQUIRED"):
            self.check(dict(self.review(),reviewer="bionic"))
        with self.assertRaisesRegex(ValueError,"TRUSTED_DOT_REVIEW_REQUIRED"):
            self.check(dict(self.review(),goal_sha256="f"*64))
        with self.assertRaisesRegex(ValueError,"TRUSTED_DOT_REVIEW_REQUIRED"):
            self.check(dict(self.review(),accepted=True))

    def test_artifact_missing_changed_empty_and_symlink(self):
        d = self.review(); (self.root/"overview.tsx").write_bytes(b"changed")
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        d = self.review(); (self.root/"overview.tsx").unlink()
        (self.root/"overview.tsx").symlink_to(self.root/"unit-review.md")
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        (self.root/"overview.tsx").unlink(); d = self.review(); (self.root/"overview.tsx").unlink()
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        d = self.review(); d["artifacts"][0]["sha256"] = self.put("overview.tsx", b"")
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        d = self.review(); d["artifacts"] = []
        self.assertEqual(self.check(d)["status"],"BLOCKED")

    def test_test_receipt_wrong_exit_code_command_scope_mode_source(self):
        for changes in ({"exit_code":1},{"exit_code":True},{"command_sha256":"f"*64},
                        {"goal_sha256":"f"*64},{"test_id":"other"},{"source":"model_claim"},{"mode":"LIVE"}):
            d = self.review(); d["tests"][0]["receipt_sha256"] = self.receipt(**changes)
            result = self.check(d)
            self.assertEqual(result["status"],"BLOCKED", changes)
            self.assertIn("test_failed_or_invalid_receipt:unit-test",result["gaps"])
        d = self.review(); d["tests"] = []
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        d = self.review(); self.put("unit-receipt.json",b"Bionic says tests passed")
        self.assertEqual(self.check(d)["status"],"BLOCKED")

    def test_criterion_wrong_mode_failure_changed_and_defects(self):
        d = self.review(); d["criteria"][1]["mode"]="OFFLINE"
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        d = self.review(); d["criteria"][1]["outcome"]="failed"
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        d = self.review(); self.put("unit-review.md",b"changed")
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        d = self.review(); d["blocking_defects"]=["major-001"]
        r=self.check(d); self.assertEqual(r["status"],"BLOCKED")
        self.assertIn("blocking_defect:major-001",r["gaps"])
        self.assertFalse(r["accepted"])

    def test_all_offline_requirements_accepted_but_not_live(self):
        p=self.packet();p["criteria"]=p["criteria"][:1]
        self.s=seal_goal(p);self.pin=self.s["goal_sha256"]
        r=self.check(self.review(False))
        self.assertEqual(r["status"],"ACCEPTED")
        self.assertEqual(r["verification_status"],"OFFLINE_PASS")


class GateContractTests(FixtureGoal, unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name).resolve()
        self.oracle_hash=self.put("oracle.py",b"fixture oracle")
        from stage6_intake import sha
        self.p=self.packet();spec_hash=self.put("spec.md",b"Authoritative fixture spec")
        self.p["spec_sha256"]=sha([("spec.md",spec_hash)])
        self.p["gate_contract"]={"schema":GATE_CONTRACT_SCHEMA,"spec_refs":[{"path":"spec.md","sha256":spec_hash}],"gates":[
            {"id":"unit-gate","kind":"runnable","outcome":"Overview API returns verified worker state",
             "requirements":["R1"],"criteria":["unit"],"artifacts":["ui"],"tests":["unit-test"],"constraints":[1],
             "oracle":{"cwd":".","argv":["pytest","test_b1"],"command_sha256":self.p["tests"][0]["command_sha256"],"expected_marker":"OVERVIEW_API_ACCEPTANCE_01",
                       "inputs":[{"id":"oracle","path":"oracle.py","sha256":self.oracle_hash}]}},
            {"id":"browser-gate","kind":"manual","outcome":"Overview browser review confirms no publication",
             "requirements":["R2"],"criteria":["live"],"artifacts":["ui"],"tests":[],"constraints":[2],"needs":["unit-gate"]}]}
        self.s=seal_goal(self.p);self.pin=self.s["goal_sha256"]
    def put(self,rel,raw):
        file=self.root/rel;file.write_bytes(raw if isinstance(raw,bytes) else json.dumps(raw).encode())
        return hashlib.sha256(file.read_bytes()).hexdigest()
    def proof(self,artifact_sha,**changes):
        g=self.s["immutable"]["gate_contract"]["gates"][0]
        output=(g["oracle"]["expected_marker"]+"\n").encode();output_sha=self.put("parent-output.txt",output)
        proof=dict(schema=GATE_RECEIPT_SCHEMA,task_id=self.p["task_id"],project_id=self.p["project_id"],goal_sha256=self.pin,
                   test_id="unit-test",execution_id="parent-exec-1",mode="OFFLINE",command_sha256=self.p["tests"][0]["command_sha256"],
                   exit_code=0,source="native_terminal",gate_id=g["id"],gate_sha256=ds(g),review_cycle="review-cycle-1",
                   checkpoint_revision=1,checkpoint_sha256="e"*64,parent_verified=True,expected_marker=g["oracle"]["expected_marker"],expect_matched=True,
                   output_path="parent-output.txt",output_sha256=output_sha,output_bytes=len(output),started_at=1200,finished_at=1230,artifact_sha256s={"ui":artifact_sha},cwd=".",argv=g["oracle"]["argv"])
        proof.update(changes);return proof
    def review(self,live=True,**changes):
        u=self.put("overview.tsx",b"fixture output");q=self.put("unit-review.md",b"Dot reviewed unit evidence")
        criteria=[dict(id="unit",mode="OFFLINE",outcome="verified",path="unit-review.md",sha256=q,finding="Parent verified API")]
        if live:
            l=self.put("browser-review.md",b"Dot observed browser")
            criteria.append(dict(id="live",mode="LIVE",outcome="verified",path="browser-review.md",sha256=l,finding="Manual browser evidence"))
        proof=self.proof(u,**changes);rh=self.put("unit-receipt.json",proof)
        return dict(schema=REVIEW_SCHEMA,reviewer="dot",task_id=self.p["task_id"],project_id=self.p["project_id"],goal_sha256=self.pin,
                    reviewed_at=1234,blocking_defects=[],artifacts=[dict(id="ui",path="overview.tsx",sha256=u)],criteria=criteria,
                    tests=[dict(id="unit-test",mode="OFFLINE",receipt_path="unit-receipt.json",receipt_sha256=rh)],
                    gate_review={"cycle":"review-cycle-1","checkpoint_revision":1,"checkpoint_sha256":"e"*64,"abandoned":[]})
    def check(self,review,revision=1):
        return acceptance_guard(self.root,self.s,self.pin,review,revision,1190,"e"*64)
    def test_old_hash_unchanged_new_gate_sealed(self):
        self.assertEqual(seal_goal(self.packet())["goal_sha256"],"13c1a6e745c6ae6b914279461198518b2e888a27b442ff1382315bd9ef85bd61")
        self.assertEqual(verify_goal(self.s,self.pin),self.s["immutable"])
        p=copy.deepcopy(self.p);p["gate_contract"]["gates"][0]["oracle"]["expected_marker"]="OVERVIEW_API_ACCEPTANCE_02"
        changed=seal_goal(p)
        with self.assertRaisesRegex(ValueError,"GOAL_INTEGRITY"):verify_goal(changed,self.pin)
    def test_incomplete_duplicate_invalid_and_cycle_rejected(self):
        mutations=[
            lambda p:p["gate_contract"]["gates"].pop(),
            lambda p:p["gate_contract"]["gates"].append(copy.deepcopy(p["gate_contract"]["gates"][0])),
            lambda p:p["gate_contract"]["gates"][0].update(constraints=[]),
            lambda p:p["gate_contract"]["gates"][0]["oracle"].update(command_sha256="f"*64),
            lambda p:p["gate_contract"]["gates"][0]["oracle"].update(expected_marker="TEST_PASS"),
            lambda p:p["gate_contract"]["gates"][0]["oracle"].update(cwd="../outside"),
            lambda p:p["gate_contract"]["gates"][1].update(tests=["unit-test"]),
            lambda p:p["gate_contract"]["gates"][0].update(needs=["browser-gate"]),
            lambda p:p["gate_contract"]["gates"][1].update(needs=["unknown"]),
        ]
        for change in mutations:
            p=copy.deepcopy(self.p);change(p)
            with self.subTest(p=p["gate_contract"]),self.assertRaises(ValueError):seal_goal(p)
    def test_parent_rerun_and_manual_all_met(self):
        r=self.check(self.review());self.assertEqual(r["status"],"ACCEPTED")
        self.assertEqual(r["verified_gates"],["browser-gate","unit-gate"]);self.assertEqual(r["abandoned_gates"],[])
        self.assertEqual(current_gate_acceptance(self.root,r,1),r)
    def test_missing_manual_dependency_and_abandoned_not_accepted(self):
        r=self.check(self.review(False));self.assertEqual(r["status"],"BLOCKED");self.assertIn("gate_missing:browser-gate",r["gaps"])
        d=self.review();d["tests"]=[];r=self.check(d)
        self.assertEqual(r["verified_gates"],[]);self.assertEqual(r["status"],"BLOCKED")
        d=self.review();d["gate_review"]["abandoned"]=[{"id":"unit-gate","reason":"Prerequisite unavailable"}]
        r=self.check(d);self.assertFalse(r["accepted"]);self.assertIn("gate_abandoned:unit-gate",r["gaps"]);self.assertEqual(r["verified_gates"],[])
        self.assertEqual(r["abandoned_gates"],d["gate_review"]["abandoned"])
        d["gate_review"]["abandoned"][0]["reason"]=""
        with self.assertRaises(ValueError):self.check(d)
    def test_wrong_expected_exit_mode_or_parent_proof_blocked(self):
        for changes in ({"exit_code":1},{"exit_code":True},{"expect_matched":False},{"expected_marker":"WRONG_MARKER"},
                        {"gate_sha256":"f"*64},{"cwd":"different"},{"parent_verified":False},{"source":"model_claim"},
                        {"checkpoint_revision":0},{"checkpoint_sha256":"f"*64},{"started_at":1180},{"review_cycle":"old-cycle"},{"command_sha256":"f"*64},{"argv":["unexpected"]},{"artifact_sha256s":{"ui":"f"*64}},
                        {"output_bytes":0},{"output_sha256":"bad"},{"finished_at":9999},{"schema":TEST_RECEIPT_SCHEMA}):
            with self.subTest(changes=changes):
                r=self.check(self.review(**changes));self.assertEqual(r["status"],"BLOCKED");self.assertIn("test_failed_or_invalid_receipt:unit-test",r["gaps"])
        d=self.review();d.pop("gate_review")
        with self.assertRaises(ValueError):self.check(d)
        with self.assertRaisesRegex(ValueError,"TRUSTED_GATE_REVIEW_REQUIRED"):self.check(self.review(),revision=2)
    def test_actual_output_literal_marker_checked_not_boolean(self):
        d=self.review();proof=json.loads((self.root/"unit-receipt.json").read_text())
        output=b"Failure mentions OVERVIEW_API_ACCEPTANCE_01 as expected but not observed\n"
        proof.update(output_sha256=self.put("parent-output.txt",output),output_bytes=len(output),expect_matched=True)
        d["tests"][0]["receipt_sha256"]=self.put("unit-receipt.json",proof)
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        d=self.review();self.put("parent-output.txt",b"changed after parent review")
        self.assertEqual(self.check(d)["status"],"BLOCKED")

    def test_authoritative_spec_drift_blocks_even_without_oracle_input(self):
        d=self.review();r=self.check(d);self.assertTrue(r["accepted"])
        self.put("spec.md",b"Changed authoritative scope")
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        self.assertEqual(current_gate_acceptance(self.root,r,1)["status"],"BLOCKED")

    def test_stale_input_artifact_and_saved_gate_status_block(self):
        d=self.review();self.put("oracle.py",b"changed oracle")
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        self.put("oracle.py",b"fixture oracle");d=self.review();r=self.check(d)
        self.assertTrue(r["accepted"]);self.put("overview.tsx",b"artifact drift")
        self.assertEqual(current_gate_acceptance(self.root,r,1)["status"],"BLOCKED")
        self.assertEqual(self.check(d)["status"],"BLOCKED")
        self.assertEqual(current_gate_acceptance(self.root,r,2)["status"],"BLOCKED")

class ExportAdapterTests(unittest.TestCase):
    def req(self,cid,sec,path,name="read_file_lines"):
        return dict(time=f"1970-01-01T00:00:{sec:02d}+00:00",session_id="session-a",role="assistant",
                    parts=[dict(type="toolCallRequest",uniqueToolCallId=cid,name=name,parameters={"path":path})])

    def res(self,cid,sec,result, estimate=None):
        return dict(time=f"1970-01-01T00:00:{sec:02d}Z",session_id="session-a",context_total=estimate,role="tool",
                    parts=[dict(type="toolCallResult",uniqueToolCallId=cid,result=result)])

    def call(self,rows):
        return startup_from_export(rows,"session-a",0,["TASK.md"],["app.py"],now=55)

    def test_paired_native_success_and_targeted_paths(self):
        data=[self.req("r",1,"."),self.res("r",2,{"ok":True}),
              self.req("x",3,"TASK.md"),self.res("x",5,{"isError":False,"text":"private output not copied"}),
              self.req("y",7,"app.py"),self.res("y",9,{"ok":True},12000)]
        r=self.call(data)
        self.assertEqual(r["metrics"]["first_useful_tool_seconds"]["value"],3)
        self.assertEqual(r["first_useful_tool_confirmed_seconds"],5)
        self.assertEqual(r["metrics"]["first_code_action_seconds"]["value"],9)
        self.assertEqual(r["bionic_estimate_at_code_start"],12000)
        self.assertEqual(r["export_observations"]["paired"],3)
        self.assertNotIn("private output",json.dumps(r))
        self.assertIsNone(r["metrics"]["extra_preparation_engine_tokens"]["value"])

    def test_unknown_text_unpaired_and_duplicate_ids_never_count(self):
        rows=[self.req("dupe",1,"TASK.md"),self.res("dupe",2,{"ok":True}),
              self.req("dupe",3,"TASK.md"),self.res("unpaired",4,{"ok":True}),
              self.req("unk",5,"app.py"),self.res("unk",6,"Model output says successful"),
              self.req("noresult",7,"TASK.md")]
        r=self.call(rows)
        self.assertIsNone(r["metrics"]["first_useful_tool_seconds"]["value"])
        self.assertIsNone(r["metrics"]["first_code_action_seconds"]["value"])
        self.assertEqual(r["export_observations"]["unknown_outcome"],1)
        self.assertEqual(r["export_observations"]["duplicate_or_invalid_ids"],1)
        self.assertGreaterEqual(r["export_observations"]["unpaired"],2)

    def test_assistant_cannot_impersonate_result_in_export(self):
        data=[self.req("x",1,"app.py"),dict(self.res("x",2,{"ok":True}),role="assistant")]
        r=self.call(data)
        self.assertIsNone(r["metrics"]["first_useful_tool_seconds"]["value"])
        self.assertEqual(r["export_observations"]["paired"],0)


if __name__ == "__main__":
    unittest.main()
