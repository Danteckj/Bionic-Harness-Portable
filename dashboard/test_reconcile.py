import os,hashlib,json, subprocess, sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from harness import Registry,atom,recover_proof
from reconcile import Busy, execution_lock,probe,recover,spawn_record
class Recovery(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
    self.reg=Registry(Path(self.t.name)/'state')
 def queue(self,key):
    i,_=self.reg.enqueue({'key':key});return i,self.reg.base/i
 def apply(self,i):
    v=self.reg.find(i);return recover(self.reg,i,30,recover_proof,atom,now=v['updated']+65)
 def test_verified_output_during_silent_transport_is_progress_not_live_proof(self):
    # The producer writes its file before emitting JSONL. A synthetic clock
    # crosses the *real* idle threshold after that file exists, never before.
    import harness as h
    from guards import ProgressGuard
    fake=Path(self.t.name)/'offline-transport'
    fake.write_text('#!'+sys.executable+'\n'+"""import json,sys,time
from pathlib import Path
sys.stdin.read()
Path('result.txt').write_bytes(b'correct')
expiry=time.monotonic()+8
while not Path('test-idle-observed').exists() and time.monotonic()<expiry:
    time.sleep(.01)
for e in [{'type':'thread.started','thread_id':'12345678-1234-4234-8234-1234567890ab'},{'type':'turn.started'},{'type':'turn.completed'}]:
    print(json.dumps(e),flush=True)
""");fake.chmod(0o700)
    spec={'key':'offline-silent','prompt':'synthetic','artifact':'result.txt',
          'sha256':hashlib.sha256(b'correct').hexdigest(),'max_actions':4,'idle_seconds':5,'timeout':20}
    i,_=self.reg.enqueue(spec);work=self.reg.base/i/'work'
    class IdleClock(ProgressGuard):
        def __init__(self,actions,seconds):super().__init__(actions,seconds,last=0.)
        def observe(self,milestone=None,action=False,now=None):
            clock=6. if (work/'result.txt').is_file() else 0.
            if milestone and clock: (work/'test-idle-observed').touch()
            return super().observe(milestone,action,now=clock)
    with patch.object(h,'CLI',str(fake)),patch.object(h,'ProgressGuard',IdleClock):
        res=h.run(self.reg,i,spec)
    self.assertEqual((res['status'],res['result']['reason']),('PASS',None))
    self.assertTrue(res['result']['turn_completed'])
    self.assertEqual(res['result']['events'],3)
 def test_silent_unchanged_artifact_is_not_proof_and_cannot_extend_idle_twice(self):
    import harness as h
    from guards import ProgressGuard
    fake=Path(self.t.name)/'quiet-transport'
    fake.write_text('#!'+sys.executable+'\nimport sys,time\nfrom pathlib import Path\nsys.stdin.read()\nPath("result.txt").write_bytes(b"correct")\ntime.sleep(12)\n');fake.chmod(0o700)
    spec={'key':'offline-quiet','prompt':'synthetic','artifact':'result.txt',
          'sha256':hashlib.sha256(b'correct').hexdigest(),'max_actions':4,'idle_seconds':5,'timeout':20}
    i,_=self.reg.enqueue(spec);work=self.reg.base/i/'work';seen=[]
    class IdleClock(ProgressGuard):
        def __init__(self,actions,seconds):super().__init__(actions,seconds,last=0.)
        def observe(self,milestone=None,action=False,now=None):
            clock=(12. if seen else 6.) if (work/'result.txt').is_file() else 0.
            if milestone:seen.append(milestone)
            return super().observe(milestone,action,now=clock)
    with patch.object(h,'CLI',str(fake)),patch.object(h,'ProgressGuard',IdleClock):
        res=h.run(self.reg,i,spec)
    self.assertEqual(seen,[spec['sha256']]*2)
    self.assertEqual((res['status'],res['result']['reason']),('BLOCKED','NO_PROGRESS'))
    self.assertEqual(res['result']['events'],0)
    self.assertIsNone(res['result']['verification'])
 def test_queued_safe_and_no_replay(self):
    i,p=self.queue('queued')
    self.assertEqual(self.apply(i)['reconciliation'],'BLOCKED_NOT_LAUNCHED')
    self.assertEqual(self.reg.enqueue({'key':'queued'}),(i,False))
    self.assertFalse((p/'executor.json').exists())
 def test_queue_spawn_window_remains_unknown(self):
    i,p=self.queue('gap');p.mkdir();atom(p/'launch-intent.json',{'task_id':i})
    self.assertEqual(self.apply(i)['reconciliation'],'UNKNOWN_EXECUTOR')
    self.assertEqual(self.reg.find(i)['status'],'QUEUED')
 def test_old_schema_running_without_proof_is_not_cleared(self):
    i,p=self.queue('old');self.reg.transition(i,'QUEUED','RUNNING')
    self.assertEqual(self.apply(i)['reconciliation'],'UNKNOWN_EXECUTOR')
 def test_real_process_lifetime_and_inherited_lock(self):
    i,p=self.queue('live');self.reg.transition(i,'QUEUED','RUNNING')
    with execution_lock(p,create=True) as owned:
        proc=subprocess.Popen([sys.executable,'-c','import time;time.sleep(4)'],start_new_session=True,pass_fds=(owned,))
        self.addCleanup(proc.wait)
        rec=spawn_record(proc.pid);atom(p/'executor.json',rec)
    self.assertIn(self.apply(i)['reconciliation'],('ALIVE_EXECUTOR_LOCK','ALIVE_EXECUTOR'))
    self.assertEqual(proc.poll(),None)
    proc.wait(timeout=6)
    self.assertEqual(self.apply(i)['reconciliation'],'BLOCKED_EXECUTOR_EXITED')
    self.assertEqual(self.reg.enqueue({'key':'live'}),(i,False))
 def test_pid_reuse_or_unreadable(self):
    r={'pid':100,'pgid':100,'boot':'test','started':'old'}
    with patch('reconcile.boot',return_value='test'),patch('reconcile.process_table',return_value={100:{'started':'new','pgid':100,'stat':'S'}}):
        self.assertEqual(probe(r),'ALIVE')
    with patch('reconcile.boot',return_value='test'),patch('reconcile.process_table',return_value=None):
        self.assertEqual(probe(r),'UNKNOWN')
 def terminal(self,exit_code):
    i,p=self.queue('recover-proof');self.reg.transition(i,'QUEUED','RUNNING');work=p/'work';work.mkdir(parents=True)
    artifact=work/'result.txt';artifact.write_bytes(b'checked')
    sha=hashlib.sha256(b'checked').hexdigest()
    uuid='12345678-1234-4234-8234-1234567890ab'
    atom(p/'executor.json',{'pid':888,'pgid':888,'boot':'old','started':'x'})
    atom(p/'launch-intent.json',{'task_id':i,'artifact':'result.txt','expected_sha256':sha})
    atom(p/'result.json',{'task_id':i,'executor_exit_code':exit_code,'turn_completed':True,'reason':None,
                          'verification':{'bytes':7,'sha256':sha},'artifact':str(artifact),
                          'workspace_owner_id':i,'codex_thread_id':uuid,'spec_expected_sha256':sha})
    (p/'events.jsonl').write_text(''.join(json.dumps(v)+'\n' for v in [{'type':'thread.started','thread_id':uuid},{'type':'turn.started'},{'type':'turn.completed'}]))
    return i
 def test_completed_recovers_only_with_verified_proof(self):
    i=self.terminal(0)
    with patch('reconcile.probe',return_value='EXITED'):
        self.assertEqual(self.apply(i)['reconciliation'],'RECOVERED_PASS')
 def test_unverified_never_promoted(self):
    i=self.terminal(1)
    with patch('reconcile.probe',return_value='EXITED'):
        self.assertEqual(self.apply(i)['reconciliation'],'UNVERIFIED_TERMINAL_RECORD')
    self.assertEqual(self.reg.find(i)['status'],'RUNNING')
if __name__=='__main__':unittest.main()
