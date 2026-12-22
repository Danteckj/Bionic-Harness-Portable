import concurrent.futures, hashlib, json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import harness as h
from guards import ContextGuard, ProgressGuard, ToolGuard, VerificationEngine as V

class Tests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.root=Path(self.t.name)
        self.addCleanup(self.t.cleanup)
    def test_synthetic_controller_history(self):
        fixture=json.loads((Path(__file__).resolve().parent/'fixtures/history-synthetic.json').read_bytes())
        for name,value in fixture.items():
            if name=='source':continue
            with self.subTest(name=name):
                f=self.root/(name+'.json'); f.write_text(json.dumps(value['run']))
                check=self.root/(name+'.check')
                self.assertEqual(value['decisions'],h.controller(f,check))
                if value['checkpoint']:
                    self.assertIn(json.loads(check.read_text())['reason'],h.CHECKPOINTS)
    def test_progress_useful_once_and_idle(self):
        g=ProgressGuard(3,10,last=0)
        self.assertEqual(g.observe('verified-x',now=1),'CONTINUE')
        for n in range(2,4): self.assertEqual(g.observe('verified-x',True,now=n),'CONTINUE')
        self.assertEqual(g.observe('verified-x',True,now=4),'NO_PROGRESS')
        self.assertEqual(g.observe('verified-y',now=5),'CONTINUE')
        self.assertEqual(g.observe(now=15),'NO_PROGRESS')
    def test_tool_fail_and_change(self):
        g=ToolGuard({'local'})
        self.assertEqual(g.before('numpy','measure','v1'),'TOOL_UNAVAILABLE')
        self.assertEqual(g.before('local','measure','v1'),'ALLOW')
        self.assertEqual(g.before('local','measure','v1'),'EXISTING_CALL')
        g.result('local','measure','v1',False)
        self.assertEqual(g.before('local','measure','v1'),'REPEAT_FAILED')
        self.assertEqual(g.before('local','measure','v2'),'ALLOW')
    def test_context_busy_and_untrusted(self):
        self.assertEqual(ContextGuard(65536,True).check(2000),'SHARED_MODEL_BUSY')
        self.assertEqual(ContextGuard(65536).check(None),'UNVERIFIED_WINDOW')
        self.assertEqual(ContextGuard(400000).rotate_at,180000)
    def test_verifier_substitution_and_mode(self):
        p=self.root/'ok.txt';p.write_bytes(b'correct')
        expected=hashlib.sha256(b'correct').hexdigest()
        self.assertEqual(V.verify(self.root,'ok.txt',expected,'LIVE','LIVE')['bytes'],7)
        with self.assertRaises(ValueError):V.verify(self.root,'ok.txt',expected,'LIVE','OFFLINE')
        with self.assertRaises(ValueError):V.verify(self.root,'ok.txt','0'*64,'LIVE','LIVE')
        with self.assertRaises(ValueError):V.digest_at(self.root,'../ok.txt')
        os.symlink(p,self.root/'sym')
        with self.assertRaises(OSError):V.digest_at(self.root,'sym')
        os.link(p,self.root/'hard')
        with self.assertRaises(ValueError):V.digest_at(self.root,'hard')
        os.mkfifo(self.root/'pipe')
        with self.assertRaises(ValueError):V.digest_at(self.root,'pipe')
    def test_registry_concurrent_one_slot(self):
        r=h.Registry(self.root/'state')
        with concurrent.futures.ThreadPoolExecutor(5) as pool:
            outcomes=list(pool.map(lambda _:r.enqueue({'key':'same','data':1}),range(10)))
        self.assertEqual(sum(fresh for _,fresh in outcomes),1)
        self.assertEqual(len({i for i,_ in outcomes}),1)
        i=outcomes[0][0]
        with self.assertRaises(ValueError):r.enqueue({'key':'same','data':2})
        with self.assertRaises(ValueError):r.enqueue({'key':'other'})
        r.transition(i,'QUEUED','RUNNING')
        r.transition(i,'RUNNING','PASS')
        self.assertEqual(r.find('same')['status'],'PASS')
        self.assertEqual(r.enqueue({'key':'same','data':1}),(i,False))
        self.assertTrue(r.enqueue({'key':'other'})[1])
    def fake_run(self,key,lines,content=None):
        fake=self.root/key
        body='#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\nsys.stdin.read()\n'
        if content is not None: body+=f"Path('result.txt').write_bytes({content!r})\n"
        for line in lines: body+=f"print({json.dumps(line)!r}, flush=True)\n"
        fake.write_text(body);fake.chmod(0o700)
        r=h.Registry(self.root/'state')
        spec={'key':key,'prompt':'test','artifact':'result.txt','sha256':hashlib.sha256(b'correct').hexdigest(),'max_actions':4,'idle_seconds':5,'timeout':10}
        i,_=r.enqueue(spec)
        with patch.object(h,'CLI',str(fake)):
            res=h.run(r,i,spec)
        return res,r.base/i
    def test_invalid_thread_missing_completion_or_artifact(self):
        uid='12345678-1234-4234-8234-1234567890ab'
        start={'type':'thread.started','thread_id':uid}
        turn={'type':'turn.started'}
        complete={'type':'turn.completed'}
        cases=[
            ('malformed-thread',[dict(start,thread_id='-'*36),turn,complete],b'correct','INVALID_THREAD_PROOF'),
            ('missing-thread',[turn,complete],b'correct','INVALID_TURN_PROOF'),
            ('missing-finish',[start,turn],b'correct','MISSING_LIVE_PROOF'),
            ('finish-without-turn',[start,complete],b'correct','INVALID_TURN_PROOF'),
            ('second-thread',[start,turn,start,complete],b'correct','INVALID_THREAD_PROOF'),
            ('missing-artifact',[start,turn,complete],None,'ARTIFACT_FAILED'),
        ]
        for key,events,artifact,want in cases:
            with self.subTest(key=key):
                result,_=self.fake_run(key,events,artifact)
                self.assertEqual((result['status'],result['result']['reason']),('FAIL',want))
    def test_intermediate_error_is_redacted_even_on_live_pass(self):
        start={'type':'thread.started','thread_id':'12345678-1234-4234-8234-1234567890ab'}
        evt={'type':'item.completed','item':{'type':'error','message':'connection interrupted secret-test-string'}}
        result,job=self.fake_run('intermediate',[start,{'type':'turn.started'},evt,{'type':'turn.completed'}],b'correct')
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(result['result']['event_error_codes'],{'TRANSPORT':1})
        log=(job/'events.jsonl').read_text()
        self.assertIn('TRANSPORT',log)
        self.assertNotIn('secret-test-string',log)
    def test_resume_rejects_different_thread(self):
        p=h.LiveProof('12345678-1234-4234-8234-1234567890ab')
        with self.assertRaisesRegex(ValueError,'INVALID_THREAD_PROOF'):
            p.observe({'type':'thread.started','thread_id':'12345678-1234-4234-9234-1234567890ab'})
    def test_fake_transport_good_and_bad_artifact(self):
        events=[{'type':'thread.started','thread_id':'12345678-1234-4234-8234-1234567890ab'},{'type':'turn.started'},{'type':'turn.completed','usage':{'input_tokens':42}}]
        result,job=self.fake_run('okay',events,b'correct')
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(len((job/'events.jsonl').read_text().splitlines()),3)
        result,_=self.fake_run('wrong-artifact',events,b'incorrect')
        self.assertEqual(result['result']['reason'],'ARTIFACT_FAILED')
    def test_fake_transport_limit_removes_no_external_process(self):
        result,job=self.fake_run('quota',[{'type':'turn.failed','error':{'message':'usage_limit_reached test-secret'}}])
        self.assertEqual((result['status'],result['result']['reason']),('BLOCKED','PROVIDER_LIMIT'))
        self.assertNotIn('test-secret',(job/'events.jsonl').read_text())
        self.assertTrue((job/'checkpoint.json').is_file())
    def test_fake_transport_loop(self):
        ev=[]
        for i in range(2):
            for t in ('item.started','item.completed'):
                ev.append({'type':t,'item':{'type':'command_execution','id':str(i),'command':'unchanged','exit_code':1}})
        result,_=self.fake_run('loop',ev)
        self.assertEqual(result['result']['reason'],'REPEAT_FAILED')

if __name__=='__main__':unittest.main()
