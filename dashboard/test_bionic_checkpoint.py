import copy
import unittest
from resume_bionic_checkpoint import KEY,PILOT,receipt
from bionic_meter import measure

class CheckpointTest(unittest.TestCase):
    def setUp(self):
        self.c={'project':PILOT,'decision':'CHECKPOINT','task':{'key':KEY,'id':'pilot-task','thread_id':'pilot-thread','sha256':'a'*64}}
        self.v={'status':'PASS','key':KEY,'id':'pilot-task','result':{'codex_thread_id':'pilot-thread'},'reverified':{'sha256':'a'*64}}
    def test_receipt_reuses_verified_task(self):
        self.assertFalse(receipt(self.c,self.v)['submitted'])
    def test_mismatch_and_blocked_fail_closed(self):
        for k,bad in [('status','BLOCKED'),('id','another'),('reverified',{'sha256':'b'*64})]:
            with self.subTest(field=k),self.assertRaises(ValueError):
                v=copy.deepcopy(self.v);v[k]=bad;receipt(self.c,v)
    def test_fake_window_cannot_be_smuggled_through_budget(self):
        with self.assertRaises(ValueError):
            measure('not-consulted','not-consulted',window=8192,budget=10000)
    def test_portable_historical_commands_are_blocked(self):
        import json,subprocess,sys
        from pathlib import Path
        from stage4_local_coordinator import CARD
        root=Path(__file__).resolve().parent
        params=[("resume_bionic_checkpoint.py",[],None),
                ("stage4_local_coordinator.py",[],json.dumps(CARD)),
                ("stage4_recovery.py",["stage31-archive","/nonexistent"],None)]
        for script,args,payload in params:
            with self.subTest(script=script):
                result=subprocess.run([sys.executable,"-B",str(root/script),*args],input=payload,
                                      capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,2)
                self.assertIn("HISTORICAL_PIN_REDACTED",result.stdout+result.stderr)
