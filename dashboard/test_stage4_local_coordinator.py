from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gateway import fixture
from harness import Registry
from stage4_local_coordinator import CARD, TASK, SPEC, SCOPE, POLICY, TRACE_FILE, Stop, run
from stage4_memory import ProjectMemory
from synthetic_test_fixtures import synthetic_pilot_terminal, synthetic_pilot_events

ROOT=Path(__file__).resolve().parent
@contextmanager
def sandbox(which="PASS"):
    with tempfile.TemporaryDirectory() as d:
        base=Path(d).resolve()
        state=base/"state";store=base/"coordinator";store.mkdir(mode=0o700)
        case=fixture();reg=Registry(state);rid,_=reg.enqueue(case)
        with reg.connect() as c:c.execute("UPDATE jobs SET id=? WHERE id=?",(TASK,rid))
        job=state/TASK;work=job/"work";work.mkdir(parents=True)
        # Exact deterministic pilot bytes from the fixed public synthetic specification;
        # fake receipt/events generated only in this test workspace (not LIVE evidence).
        artifact=work/case["artifact"]
        artifact.write_bytes(b"BIONIC STAGE4 MCP PILOT OK\n")
        terminal=synthetic_pilot_terminal(TASK,artifact,case)
        (job/"events.jsonl").write_text(synthetic_pilot_events())
        (job/"launch-intent.json").write_text(json.dumps({"task_id":TASK,"expected_sha256":case["sha256"],
                                                          "artifact":case["artifact"],"local_only":True}))
        reg.transition(TASK,"QUEUED",which,terminal)
        yield state,store,artifact
class CoordinatorTests(unittest.TestCase):
    def test_strict_scope_and_tool(self):
        for card in ({**CARD,"path":"/tmp"}, {**CARD,"action":"submit_task"}, {**CARD,"spec":"v2"},
                     {**CARD,"project":"other-project"}, {**CARD,"task_id":"11111111-1111-4111-8111-111111111111"}):
            with self.assertRaisesRegex(Stop,"CARD_OUTSIDE_APPROVED_CAPABILITY"):
                run(card,Path("/nonexistent"),Path("/nonexistent"))
    def test_saved_local_reverify_and_dedup_without_registry_writes(self):
        with sandbox() as (state,store,artifact):
            snapshot=(state/"registry.sqlite").read_bytes()
            a=run(CARD,state,store);b=run(CARD,state,store)
            self.assertEqual(a["result"],b["result"])
            self.assertFalse(a["reused"]);self.assertTrue(b["reused"]);self.assertFalse(b["result"]["submitted"])
            self.assertEqual(b["result"]["artifact"]["bytes"],27)
            self.assertEqual((state/"registry.sqlite").read_bytes(),snapshot)
            self.assertEqual(sorted(x.name for x in state.iterdir()),sorted(["registry.sqlite",TASK]))
            mem=ProjectMemory(store/"scoped-memory")
            notes=mem.recall(SCOPE,categories=("task","success","artifact"),kinds=("fact",),limit=8)
            self.assertEqual({x["category"] for x in notes},{"task","success","artifact"})
            self.assertTrue(all(x["revision"]==1 for x in notes))
    def test_corrupted_artifact_never_reuses_past_pass(self):
        with sandbox() as (state,store,artifact):
            a=run(CARD,state,store);saved=(store/TRACE_FILE).read_bytes()
            self.assertFalse(a["reused"]);artifact.write_text("changed bytes")
            with self.assertRaisesRegex(Stop,"GATEWAY_VERIFICATION_FAILED"):run(CARD,state,store)
            self.assertEqual((store/TRACE_FILE).read_bytes(),saved)
    def test_unregister_status_fails_closed(self):
        with sandbox("FAIL") as (state,store,_):
            with self.assertRaisesRegex(Stop,"OWNED_RECEIPT_NOT_COMPLETED"):run(CARD,state,store)
            self.assertFalse((store/TRACE_FILE).exists())
        with sandbox() as (state,store,_):
            with Registry(state).connect() as con:con.execute("UPDATE jobs SET spec_hash='wrong' WHERE id=?",(TASK,))
            with self.assertRaisesRegex(Stop,"OWNED_RECEIPT_NOT_FOUND"):run(CARD,state,store)
            self.assertFalse((store/TRACE_FILE).exists())
    def test_changed_authority_and_trace_fail_closed(self):
        with sandbox() as (state,store,_):
            run(CARD,state,store)
            mem=ProjectMemory(store/"scoped-memory")
            mem.put(SCOPE,"project","verification-policy","approved",POLICY,expected=1,refs=("compiled-local-policy-v1",))
            with self.assertRaisesRegex(Stop,"PROJECT_MEMORY_CONFLICT"):run(CARD,state,store)
        with sandbox() as (state,store,_):
            run(CARD,state,store)
            trace=store/TRACE_FILE;trace.write_text('{"status":"PASS","submitted":true}')
            with self.assertRaisesRegex(Stop,"STORED_TRACE_CONFLICT"):run(CARD,state,store)
    def test_no_resource_no_action(self):
        with sandbox() as (state,store,_):
            a=type("Disk",(),{"free":0})()
            with patch("stage4_local_coordinator.shutil.disk_usage",return_value=a):
                with self.assertRaisesRegex(Stop,"LOCAL_EVIDENCE_DISK_LOW"):run(CARD,state,store)
            self.assertFalse((store/TRACE_FILE).exists())
    def test_symlink_artifact_fails_before_verification(self):
        with sandbox() as (state,store,artifact):
            alt=artifact.with_name("same-new-copy.txt")
            alt.write_bytes(artifact.read_bytes());artifact.unlink();artifact.symlink_to(alt)
            with self.assertRaises(OSError):run(CARD,state,store)
if __name__=="__main__":
    unittest.main()
