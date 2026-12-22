import concurrent.futures
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
import uuid

from stage51_registry import Denied, Registry, combined_bytes, decode, secure_read, sha256

A="11111111-1111-4111-8111-111111111101"
B="11111111-1111-4111-8111-111111111102"
WIN="11111111-1111-4111-8111-111111111105"
CO="11111111-1111-4111-8111-111111111106"
RAW=b"stage51 synthetic fixture\n"

def task(tid=A,executor="samedi_agent",mode="MOCK",data=RAW,parent=None,idem="fixture-one",project="sandbox"):
    is_remote=executor=="samedi_agent"
    return {"schema":"stage51.task/v1","task_id":tid,"parent_task_id":parent,"project":project,"spec":"v1",
            "idempotency_key":idem,"execution_host":"samedi" if is_remote else "mac",
            "inference_host":"samedi" if is_remote else "cloud","executor":executor,"workspace":"fixture-owned-workspace",
            "model":"chosen-test-model","session_id":"new-test","resource_requirements":{"gpu":is_remote},
            "verification_policy":{"required":True,"mode":mode,"artifact":{"name":"result.txt","sha256":sha256(data),"bytes":len(data)}}}
def env(c,did):
    return {"schema":"stage51.result/v1","task_id":c["task_id"],"dispatch_id":did,"mode":c["verification_policy"]["mode"],
            "executor":c["executor"],"execution_host":c["execution_host"],"workspace":c["workspace"],"evidence_ref":"captured-immutable-evidence"}
def win(c,did):
    a=c["verification_policy"]["artifact"]
    return {**env(c,did),"proof":{"kind":"windows_native_ssh","session_id":WIN,"terminal":True,"tool_call_id":"shell-native-ui-tool-run",
        "ssh":{"mode":"WINDOWS_SSH_INDEPENDENT_VERIFICATION_ONLY","host":"SAMEDI","artifact":a["name"],
               "bytes":a["bytes"],"sha256":a["sha256"],"single_workspace_entry":True},"assisted":True}}
def codex(c,did,gateway=False):
    a=c["verification_policy"]["artifact"];pair={"bytes":a["bytes"],"sha256":a["sha256"]}
    if gateway:
        proof={"kind":"stage4_verify","thread_id":CO,"receipt":{"status":"OK","verification":"PASS",
                 "artifact":{**pair,"name":a["name"],"evidence":"LIVE"},"task":{"task_id":B,"task_status":"PASS"}},
               "thread_proof":{"task_id":B,"thread_id":CO,"turn_completed":True,"exit_code":0,"artifact_sha256":a["sha256"]}}
    else:
        proof={"kind":"stage4_verify","thread_id":CO,"receipt":{"status":"PASS","id":B,"reverified":pair,
                 "result":{"task_id":B,"codex_thread_id":CO,"verification":pair,"spec_expected_sha256":a["sha256"],
                           "turn_completed":True,"executor_exit_code":0,"reason":None,"artifact":"/not/stored/private/path"}}}
    return {**env(c,did),"proof":proof}
def observation(c,did,finding,when,session=None,code=None):
    return {"schema":"stage51.observation/v1","task_id":c["task_id"],"dispatch_id":did,
            "executor":c["executor"],"workspace":c["workspace"],"execution_host":c["execution_host"],"mode":c["verification_policy"]["mode"],
            "finding":finding,"code":code or {"ACTIVE":"REMOTE_ACTIVE","UNKNOWN":"NETWORK_TIMEOUT","INACTIVE_CONFIRMED":"TERMINAL_NO_RESULT"}[finding],
            "source":"operator_readonly_probe" if finding=="UNKNOWN" else "native_executor_status_verified",
            "evidence_ref":"test-fact-reference","observed_at":when,"execution_id":session,"result_missing":finding=="INACTIVE_CONFIRMED"}

class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.base=Path(self.temp.name).resolve()
        self.r=Registry(self.base/"private")
    def tearDown(self):
        self.temp.cleanup()
    def start(self,c):
        self.r.register(c); d=self.r.dispatch(c["task_id"])
        self.assertTrue(d["may_issue_once"]); self.assertFalse(d["executed"])
        return d["dispatch_id"]
    def test_exact_card_uuid_and_scope(self):
        c=task()
        self.assertFalse(self.r.register(c)["reused"])
        self.assertTrue(self.r.register(c)["reused"])
        for bad in ({**c,"workspace":"../tmp"},{**c,"executor":"windows_bionic"},{**c,"command":"sh"},
                    {**c,"task_id":B},{**c,"parent_task_id":c["task_id"]},{**c,"model":"https://unsafe.example"}):
            with self.assertRaises(Denied):self.r.register(bad)
    def test_single_issuance_with_two_parallel_local_callers(self):
        c=task();self.r.register(c)
        with concurrent.futures.ThreadPoolExecutor(2) as ex:
            rs=list(ex.map(self.r.dispatch,[c["task_id"]]*2))
        self.assertEqual(len({x["dispatch_id"] for x in rs}),1)
        self.assertEqual(sum(r["may_issue_once"] for r in rs),1)
    def test_disconnect_resume_fixture_same_dispatch_checkpoint(self):
        c=task();d=self.start(c);n=int(time.time())
        cp={"schema":"stage51.checkpoint/v1","task_id":A,"dispatch_id":d,"done":["issued"],"next_step":"inspect-reconnect",
            "evidence_ref":"mock-checkpoint","artifact_sha256":sha256(RAW)}
        first=self.r.checkpoint(A,cp);self.assertEqual(first["revision"],1)
        self.assertTrue(self.r.checkpoint(A,cp)["reused"])
        r=self.r.reconcile(A,observation(c,d,"UNKNOWN",n-4))
        self.assertEqual((r["status"],r["error_code"]),("DISPATCHED","NETWORK_TIMEOUT"))
        q=Registry(self.r.base)
        self.assertEqual(q.status(A)["checkpoint"]["record"],cp)
        self.assertFalse(q.dispatch(A)["may_issue_once"])
        self.assertEqual(q.reconcile(A,observation(c,d,"ACTIVE",n-3,WIN))["execution_id"],WIN)
        v=q.ingest(A,win(c,d),RAW)
        self.assertEqual(v["verification"]["evidence_mode"],"MOCK")
        self.assertEqual(q.verify(A)["sha256"],sha256(RAW))
    def test_no_retry_until_verified_inactivity_and_explicit_replacement(self):
        c=task();d=self.start(c);now=int(time.time())
        self.r.reconcile(A,observation(c,d,"UNKNOWN",now-4))
        n=task(B,"codex",parent=A,idem="fallback-one")
        auth={"schema":"stage51.replacement/v1","source_task_id":A,"inactivity_sha256":"a"*64,"approval_ref":"test-explicit-owner","new_task_id":B,
              "new_executor":"codex","decision":"OWNER_APPROVED_ONE_REPLACEMENT"}
        with self.assertRaisesRegex(Denied,"PREVIOUS_INACTIVITY_UNPROVEN"):self.r.replace(A,auth,n)
        with self.assertRaisesRegex(Denied,"PREVIOUS_INACTIVITY_UNPROVEN"):
            self.r.reconcile(A,observation(c,d,"INACTIVE_CONFIRMED",now-3,WIN))
        self.r.reconcile(A,observation(c,d,"ACTIVE",now-3,WIN))
        x=self.r.reconcile(A,observation(c,d,"INACTIVE_CONFIRMED",now-2,WIN))
        auth["inactivity_sha256"]=x["inactivity_sha256"]
        self.assertFalse(self.r.replace(A,auth,n)["executed"])
        self.assertEqual(self.r.status(A)["status"],"REPLACED")
        self.assertEqual(self.r.status(B)["status"],"REGISTERED")
        self.assertFalse(self.r.dispatch(A)["may_issue_once"])
        with self.assertRaises(Denied):self.r.replace(A,auth,n)
    def test_windows_ssh_and_canonical_native_match_both_required(self):
        c=task(mode="LIVE");d=self.start(c);o=win(c,d)
        for k,x in (("execution_host","mac"),("workspace","other-workspace"),("mode","MOCK"),
                    ("dispatch_id",str(uuid.uuid4())),("proof",{**o["proof"],"terminal":False})):
            with self.assertRaises(Denied):self.r.ingest(A,{**o,k:x},RAW)
        with self.assertRaisesRegex(Denied,"ARTIFACT_BYTES_OR_SHA_MISMATCH"):self.r.ingest(A,o,b"wrong")
        self.assertEqual(self.r.ingest(A,o,RAW)["verification"]["assisted"],True)
        self.assertTrue(self.r.ingest(A,o,RAW)["reused"])
        with self.assertRaisesRegex(Denied,"IMMUTABLE_RESULT_CONFLICT"):
            self.r.ingest(A,{**o,"evidence_ref":"other-evidence"},RAW)
        self.assertEqual(self.r.verify(A)["mode"],"LIVE")
    def test_codex_local_execution_cloud_inference_no_unbound_thread(self):
        c=task(executor="codex",mode="LIVE");d=self.start(c);o=codex(c,d,gateway=True)
        other={**o["proof"]};del other["thread_proof"]
        with self.assertRaisesRegex(Denied,"REQUIRES_THREAD_COMPANION"):self.r.ingest(A,{**o,"proof":other},RAW)
        self.r.ingest(A,o,RAW); v=self.r.verify(A)
        self.assertFalse(v["executed"]); self.assertEqual(v["status"],"VERIFIED")
    def test_codex_harness_proof_and_memory_filtered(self):
        c=task(executor="codex",mode="LIVE");d=self.start(c)
        o=codex(c,d)
        with self.assertRaises(Denied):
            self.r.ingest(A,{**o,"proof":{**o["proof"],"thread_id":WIN}},RAW)
        self.r.ingest(A,o,RAW)
        x=self.r.memory("sandbox","v1")
        self.assertEqual({y["kind"] for y in x["records"]},{"task","success","artifact"})
        self.assertEqual(self.r.memory("other","v1")["records"],[])
        raw=self.r.db.read_bytes()
        self.assertNotIn(b"/not/stored/private/path",raw)
    def test_live_cannot_use_fixture_or_unsent_proof(self):
        c=task(mode="LIVE");self.r.register(c)
        with self.assertRaises(Denied):self.r.ingest(A,win(c,str(uuid.uuid4())),RAW)
        d=self.r.dispatch(A)["dispatch_id"]
        with self.assertRaises(Denied):
            self.r.ingest(A,{**env(c,d),"proof":{"kind":"fixture","sha256":sha256(RAW),"bytes":len(RAW)}},RAW)
        c2=task(tid=B,idem="different",mode="OFFLINE");d2=self.start(c2)
        r=self.r.ingest(B,{**env(c2,d2),"proof":{"kind":"fixture","sha256":sha256(RAW),"bytes":len(RAW)}},RAW)
        self.assertEqual(r["verification"]["evidence_mode"],"OFFLINE")
    def test_existing_unowned_and_raw_or_symlink_input(self):
        bad=self.base/"already-usermachine";bad.mkdir();(bad/"session-data").write_bytes(b"untouched")
        with self.assertRaisesRegex(Denied,"STATE_DIRECTORY_NOT_ISOLATED"):Registry(bad)
        self.assertEqual((bad/"session-data").read_bytes(),b"untouched")
        with self.assertRaisesRegex(Denied,"DUPLICATE_JSON_KEY"):decode(b'{"token":1,"token":2}')
        a=self.base/"proof.txt";a.write_bytes(RAW)
        b=self.base/"symlink.txt";b.symlink_to(a)
        with self.assertRaises(OSError):secure_read(b,300)
        with self.assertRaises(Denied):secure_read(a,1)
    def test_artifact_table_immutable_and_old_unknown_cannot_replace(self):
        c=task(mode="LIVE");d=self.start(c)
        t=int(time.time())
        with self.assertRaisesRegex(Denied,"INVALID_OR_STALE"):self.r.reconcile(A,observation(c,d,"UNKNOWN",t-900))
        self.r.ingest(A,win(c,d),RAW)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.r.conn(write=True) as db:db.execute("UPDATE verified_results SET body=x'00' WHERE task_id=?", (A,))
        self.assertEqual(self.r.verify(A)["sha256"],sha256(RAW))
    def test_strict_parent_finalization_rechecks_exact_two_children(self):
        parent="11111111-1111-4111-8111-111111111107"
        a=task(A,mode="MOCK",parent=parent)
        b=task(B,executor="codex",mode="MOCK",parent=parent,idem="fixture-two")
        spec="v1";project="sandbox"
        children=[{"task_id":a["task_id"],"executor":a["executor"],"sha256":sha256(RAW),"bytes":len(RAW)},
                  {"task_id":b["task_id"],"executor":b["executor"],"sha256":sha256(RAW),"bytes":len(RAW)}]
        payload=combined_bytes(project,spec,parent,children)
        p=task(parent,executor="mac_agent",data=payload,idem="combined-parent")
        p["inference_host"]="none"
        pd=self.start(p)
        plan={"schema":"stage51.aggregate/v1","task_id":parent,"dispatch_id":pd,"children":children}
        with self.assertRaisesRegex(Denied,"EXACT_CHILDREN_MISMATCH"):self.r.finalize(parent,plan)
        d=self.start(a);e=self.start(b)
        self.r.ingest(A,win(a,d),RAW)
        with self.assertRaisesRegex(Denied,"CHILD_NOT_INDEPENDENTLY_VERIFIED"):self.r.finalize(parent,plan)
        self.r.ingest(B,codex(b,e),RAW)
        forged={**plan,"children":[{**children[0],"bytes":503},children[1]]}
        with self.assertRaisesRegex(Denied,"CHILD_NOT_INDEPENDENTLY_VERIFIED"):self.r.finalize(parent,forged)
        out=self.r.finalize(parent,plan)
        self.assertEqual(out["report"]["result"],"PASS_ASSISTED")
        self.assertFalse(out["verification"]["mac_model_invoked"])
        self.assertEqual(self.r.verify(parent)["sha256"],sha256(payload))
        self.assertTrue(self.r.finalize(parent,{**plan,"children":list(reversed(children))})["reused"])
    def test_extra_child_blocks_aggregate(self):
        parent="11111111-1111-4111-8111-111111111107"
        children=[{"task_id":t,"executor":e,"sha256":sha256(RAW),"bytes":len(RAW)}
                  for t,e in ((A,"samedi_agent"),(B,"codex"))]
        p=task(parent,executor="mac_agent",data=combined_bytes("sandbox","v1",parent,children),idem="parent")
        p["inference_host"]="none"; pd=self.start(p)
        for t,e,n in ((A,"samedi_agent","a"),(B,"codex","b"),(WIN,"codex","extra")):
            self.r.register(task(t,executor=e,parent=parent,idem=n))
        with self.assertRaisesRegex(Denied,"EXACT_CHILDREN_MISMATCH"):
            self.r.finalize(parent,{"schema":"stage51.aggregate/v1","task_id":parent,"dispatch_id":pd,"children":children})
if __name__=="__main__":
    unittest.main()
