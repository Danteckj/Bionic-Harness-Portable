from pathlib import Path
import tempfile
import unittest

from completion_guard import Guard, Reject, ds, evaluate, replay, scope_sha, stage51_replay

A="11111111-1111-4111-8111-111111111101"; B="11111111-1111-4111-8111-111111111102"
C="11111111-1111-4111-8111-111111111104"; D="11111111-1111-4111-8111-111111111103"
ROOT=Path(__file__).resolve().parent
def policy(context=False,children=()):
    return {"schema":"stage52.completion/v1",
            "task":{"schema":"stage51.task/v1","task_id":A,"project":"safe-pilot","spec":"v1","workspace":"work",
                    "verification_policy":{"required":True,"mode":"MOCK","artifact":{"name":"x.txt","sha256":"a"*64,"bytes":27}}},
            "target":"work","version":"v1","mandatory":["content-check","native-proof"],"children":list(children),
            "tools":[{"tool":"viewer","operation":"read","kind":"read","needs_permission":False},
                     {"tool":"invoker","operation":"submit","kind":"submit","needs_permission":False},
                     {"tool":"win","operation":"write","kind":"tool","needs_permission":True},
                     {"tool":"checker","operation":"verify","kind":"verify","needs_permission":False}],
            "max_unproductive":3,"context_gate":context}
def header(e,n):
    return {**e,"seq":n,"task_id":A,"scope_sha256":ds([A,"safe-pilot","v1","work"])}
def event(t,**p):return {"type":t,**p}
def request(k,id,**p):
    f={"read":("viewer","read"),"tool":("win","write"),"permission":("win","write"),
       "verify":("checker","verify"),"submit":("invoker","submit"),"report_done":("checker","verify")}[k]
    return event("request",**{"kind":k,"request_id":id,"target":"work","version":"v1","operation":f[1],"tool":f[0],
                   "input_sha256":"a"*64,"conditions_sha256":"b"*64,"projected_tokens":300,**p})
def wrapped(evs):return [header(x,i+1) for i,x in enumerate(evs)]
def run(*evs,p=None):return replay(p or policy(),wrapped(evs))
def codes(o):return [d["decision"] for d in o["decisions"]]
def terminal():return event("terminal",execution_id=B,source="native_terminal",exit_code=0,receipt_sha256="b"*64)
def artifact(kind="artifact",**p):
    d=dict(execution_id=B,bytes=27,sha256="a"*64,name="x.txt",receipt_sha256=("c" if kind=="artifact" else "d")*64,**p)
    return event(kind,**d)
def independent():return artifact("independent",source="ssh_independent_readonly")
def registry(status="VERIFIED",fresh=False,dispatch=C):
    return event("registry",status=status,dispatch_id=dispatch,may_issue_once=fresh,receipt_sha256="e"*64)
def done_events():
    return [terminal(),artifact(),independent(),registry(),event("criterion",criterion_id="content-check",receipt_sha256="1"*64),
            event("criterion",criterion_id="native-proof",receipt_sha256="2"*64)]
class CompletionTests(unittest.TestCase):
    def test_artifact_non_terminal_and_checks_not_enough(self):
        for partial in ([artifact()],[terminal(),artifact()],[terminal(),artifact(),independent(),registry()]):
            r=run(*partial,request("report_done","r1"),request("verify","r2"))
            self.assertNotEqual(r["status"],"ACCEPTED")
            self.assertEqual(codes(r),["ADVANCE_BLOCKED_MISSING_ACCEPTANCE","ALLOW_VERIFY_READ_ONLY"])
    def test_required_children_exact_independent_artifact(self):
        p=policy(children=[{"task_id":D,"executor":"codex","sha256":"9"*64,"bytes":13}])
        child=event("child",child_task_id=D,parent_task_id=A,project="safe-pilot",spec="v1",executor="codex",sha256="9"*64,
                    bytes=13,mode="MOCK",status="VERIFIED",receipt_sha256="7"*64)
        self.assertEqual(run(*done_events(),p=p)["missing_acceptance"],["child:"+D])
        with self.assertRaises(Reject):run(*done_events(),{**child,"parent_task_id":C},p=p)
        self.assertEqual(run(*done_events(),child,p=p)["status"],"ACCEPTED")
    def test_verify_pending_and_after_accept_exact_producer_blocked(self):
        r=run(terminal(),request("permission","post-terminal-permission"),request("tool","post-terminal-write"),*done_events()[1:],
              request("tool","post-accept-write"),request("report_done","delivery"),request("verify","verify-1"),
              request("verify","verify-2"))
        self.assertEqual(codes(r),["VERIFY_PENDING_NO_REPEAT","VERIFY_PENDING_NO_REPEAT","BLOCK_COMPLETED_ACTION",
                                   "ALLOW_ACCEPTED_REPORT","ALLOW_VERIFY_READ_ONLY","READ_UNCHANGED"])
        self.assertEqual(r["counters"]["total_prevented_requests"],4)
    def test_foreign_target_report_never_passes(self):
        r=run(*done_events(),request("report_done","other",target="something"))
        self.assertEqual(codes(r),["TARGET_OR_VERSION_NOT_AUTHORIZED"])
    def test_exact_permission_ask_dedup_never_escalates_and_consumes_one_grant(self):
        ask=request("permission","ask1");want=request("tool","run1")
        grant=event("permission_grant",action_scope_sha256=scope_sha(want),approval_ref="owner-approved-1",uses=1)
        r=run(ask,request("permission","ask2"),request("tool","ungiven"),grant,want,request("tool","run2"))
        self.assertEqual(codes(r),["ASK_EXACT_PERMISSION_ONCE","PERMISSION_ALREADY_REQUESTED","PERMISSION_REQUIRED",
                                   "ALLOW_SCOPED_ACTION_ONCE","PERMISSION_SCOPE_CONSUMED"])
        with self.assertRaises(Reject):run(ask,{**grant,"uses":2})
        with self.assertRaises(Reject):run(ask,grant,grant)
        self.assertEqual(codes(run(ask,grant,{**want,"target":"broader"}))[-1],"TARGET_OR_VERSION_NOT_AUTHORIZED")
    def test_read_unchanged_uses_file_or_input_fingerprint_not_conditions(self):
        r=run(request("read","r1"),request("read","r2",conditions_sha256="e"*64),
              request("read","r3",input_sha256="7"*64),request("read","r4",input_sha256="9"*64),
              request("read","p5",input_sha256="1"*64))
        self.assertEqual(codes(r),["ALLOW_SCOPED_ACTION_ONCE","READ_UNCHANGED","ALLOW_SCOPED_ACTION_ONCE",
                                    "ALLOW_SCOPED_ACTION_ONCE","PROGRESS_LIMIT"])
    def test_progress_resets_only_new_verified_marker(self):
        evs=[request("read","r"+str(i),input_sha256=str(i)*64) for i in range(3)]
        mark=event("criterion",criterion_id="native-proof",receipt_sha256="b"*64)
        r=run(*evs,mark,*[request("read","m"+str(i),input_sha256=str(i+4)*64) for i in range(3)],
              mark,request("read","end",input_sha256="8"*64))
        self.assertEqual(codes(r)[-1],"PROGRESS_LIMIT")
    def test_context_projection_checkpoint_rotate_and_unknown(self):
        p=policy(context=True)
        sample=event("context",source="fixture",used=11200,window=16384,receipt_sha256="5"*64)
        checkpoint=event("checkpoint",context_receipt_sha256="5"*64,receipt_sha256="6"*64)
        r=run(request("read","x"),sample,request("read","y"),checkpoint,request("read","z"),
              request("read","w",projected_tokens=2500,input_sha256="9"*64),p=p)
        self.assertEqual(codes(r),["CONTEXT_UNKNOWN","SAVE_CHECKPOINT","ALLOW_SCOPED_ACTION_ONCE","ROTATE_CONTEXT"])
        huge=event("context",source="fixture",used=179999,window=500000,receipt_sha256="5"*64)
        self.assertEqual(codes(run(huge,request("read","abs",projected_tokens=1),p=p)),["ROTATE_CONTEXT"])
        live=policy(context=True);live["task"]["verification_policy"]["mode"]="LIVE"
        with self.assertRaisesRegex(Reject,"UNVERIFIED_CONTEXT_WINDOW"):run(sample,p=live)
    def test_dispatched_once_even_when_input_changed(self):
        first=registry("DISPATCHED",True)
        r=run(request("submit","s0"),first,request("submit","s1"),request("submit","s2",input_sha256="7"*64))
        self.assertEqual(codes(r),["REGISTRY_HANDSHAKE_REQUIRED","ALLOW_HANDOFF_ONCE","REGISTRY_ALREADY_DISPATCHED"])
        r=run(registry("DISPATCHED",False),request("submit","r"))
        self.assertEqual(codes(r),["REGISTRY_ALREADY_DISPATCHED"])
    def test_change_needs_audited_new_scope_not_reopening_verified_task(self):
        altered=request("tool","v2",target="work",version="v2")
        change=event("change",approval_ref="specific-owner-approval",next_task_id=D,old_target="work",old_version="v1",
                     new_target="work",new_version="v2",reason="OWNER_NEW_VERSION",action_scope_sha256=scope_sha(altered))
        r=run(*done_events(),request("tool","unknown",version="v2"),change,altered,{**altered,"request_id":"new-repeat"},
              request("tool","old-repeat"))
        self.assertEqual(codes(r),["TARGET_OR_VERSION_NOT_AUTHORIZED","PLAN_NEW_SCOPE","TARGET_OR_VERSION_NOT_AUTHORIZED","BLOCK_COMPLETED_ACTION"])
        self.assertEqual(r["decisions"][1]["authorized_change"]["next_task_id"],D)
        with self.assertRaises(Reject):run(*done_events(),{**change,"new_version":"v1"})
    def test_hash_mismatch_never_reports_ready(self):
        conflict={**artifact(),"sha256":"f"*64}
        r=run(terminal(),conflict,request("report_done","r"),request("tool","unsafe"))
        self.assertIn("ARTIFACT_PROOF_CONFLICT",r["missing_acceptance"])
        self.assertEqual(codes(r),["ADVANCE_BLOCKED_MISSING_ACCEPTANCE","PROOF_FAILURE_NO_RETRY"])
        with self.assertRaises(Reject):run(terminal(),{**independent(),"source":"from_assistant_reply"})
    def test_reject_raw_fields_and_scope_skip(self):
        with self.assertRaises(Reject):run({**terminal(),"reasoning":"do not read"})
        with self.assertRaises(Reject):evaluate(policy(),[],{**header(terminal(),1),"task_id":C})
        with self.assertRaises(Reject):replay(policy(),[header(terminal(),1),header(artifact(),1)])
    def test_stage51_archive_if_supplied_and_real_modes_separated(self):
        d=ROOT/"evidence"/"stage51-regression"
        if not (d/"aggregate-result.json").is_file():d=ROOT.parent/"Bionic-Harness-2.0-stage51"/"evidence"/"pilot-20261220-2038"
        if not (d/"aggregate-result.json").is_file():self.skipTest("explicit Stage51 archived pilot not beside test")
        r=stage51_replay(d)
        self.assertEqual(r["historical_flag_count"],2);self.assertEqual(r["counterfactual_preventions_bound_to_historical_flags"],2)
        self.assertEqual(r["new_live_preventions"],0);self.assertEqual(r["parent_guard"]["status"],"ACCEPTED")
        self.assertEqual(codes(r["parent_guard"]),["ADVANCE_BLOCKED_MISSING_ACCEPTANCE","ALLOW_ACCEPTED_REPORT"])
if __name__=="__main__":
    unittest.main()
