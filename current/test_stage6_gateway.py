import hashlib,json,os,tempfile,unittest
import subprocess
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch
from pathlib import Path
from stage6_gateway import Gateway,load_cfg
from stage6_checks import run_check,list_checks

class Stage6(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.path=Path(self.t.name).resolve(); self.root=self.path/'isolated';self.root.mkdir()
        self.exe=self.root/'safecheck'
        self.exe.write_bytes(b'#!/bin/sh\nprintf "local acceptance pass\\n"\n'); self.exe.chmod(0o700)
        self.sha=hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.config={'projects':{'local-qa':{'root':str(self.root),'spec':'v1','workspaces':{'mac':'local'},'allowed_workflows':[]}}}
        self.side=self.path/'checks.json'
        self.row={'binary':'safecheck','sha256':self.sha,'argv':[],'title':'Independent fixture','marker':'local acceptance pass','timeout_seconds':10}
        self.side.write_text(json.dumps({'projects':{'local-qa':{'check':self.row}}}))
    def tearDown(self):self.t.cleanup()
    def test_pinned_check_and_idempotence(self):
        d=self.path/'state'
        a=run_check('local-qa','check','local-nonce',d,self.config,self.side)
        self.assertEqual(a['status'],'PASS',a); self.assertTrue(a['executed'])
        b=run_check('local-qa','check','local-nonce',d,self.config,self.side)
        self.assertTrue(b['reused']);self.assertFalse(b['executed'])
    def check(self,nonce):
        return run_check('local-qa','check',nonce,self.path/'state',self.config,self.side)
    def test_pass_alias_and_changed_build(self):
        with patch('stage6_checks.subprocess.run',wraps=subprocess.run) as runs:
            first=self.check('first')
            self.assertEqual(first['status'],'PASS')
            self.assertEqual(self.check('alias'),dict(first,reused=True,executed=False))
            self.assertEqual(runs.call_count,1)
            self.exe.write_bytes(self.exe.read_bytes()+b'# new build\n')
            self.assertEqual(self.check('fresh')['reason'],'UNAPPROVED_OR_CHANGED_BUILD')
            self.row['sha256']=hashlib.sha256(self.exe.read_bytes()).hexdigest()
            self.side.write_text(json.dumps({'projects':{'local-qa':{'check':self.row}}}))
            changed=self.check('fresh')
            self.assertEqual(changed['status'],'PASS')
            self.assertTrue(changed['executed'])
            for nonce in ('first','alias'):
                self.assertEqual(self.check(nonce)['reason'],'NONCE_CONFLICT')
            self.assertEqual(self.check('again'),dict(changed,reused=True,executed=False))
            self.assertEqual(runs.call_count,2)
    def test_in_flight_excludes_fresh_nonce(self):
        entered,release=Event(),Event()
        real_run=subprocess.run
        def delayed_run(*args,**kwargs):
            entered.set()
            self.assertTrue(release.wait(10))
            return real_run(*args,**kwargs)
        with patch('stage6_checks.subprocess.run',side_effect=delayed_run) as runs, ThreadPoolExecutor(1) as pool:
            future=pool.submit(self.check,'first')
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(self.check('second'),dict(status='BLOCKED',executed=False,
                                 reason='UNKNOWN_ATTEMPT_RECONCILE_NO_REPEAT'))
                self.assertEqual(runs.call_count,1)
            finally:
                release.set()
            first=future.result()
            self.assertEqual(first['status'],'PASS')
            self.assertEqual(self.check('third'),dict(first,reused=True,executed=False))
            self.assertEqual(runs.call_count,1)
    def test_bound_and_secretless(self):
        self.assertEqual(list_checks('unknown',self.config,self.side)['status'],'BLOCKED')
        self.assertNotIn(str(self.root),json.dumps(list_checks('local-qa',self.config,self.side)))
        self.exe.write_bytes(b'not expected')
        o=run_check('local-qa','check','unsafe-nonce',self.path/'state',self.config,self.side)
        self.assertEqual(o['reason'],'UNAPPROVED_OR_CHANGED_BUILD')
        self.assertFalse((self.path/'state').exists())
    def test_symlink_and_injected_arguments(self):
        self.exe.unlink()
        (self.path/'wrong').write_bytes(b'#!/bin/sh\nprintf "local acceptance pass\\n"\n')
        (self.path/'wrong').chmod(0o700);self.exe.symlink_to(self.path/'wrong')
        self.assertEqual(run_check('local-qa','check','link-nonce',self.path/'state',self.config,self.side)['reason'],'UNSAFE_READY_TOOL')
        gw=Gateway(self.path/'state',self.config)
        x=gw.call('run_project_check',{'project_id':'local-qa','check_id':'check','nonce':'nonce','argv':['bad']})
        self.assertEqual(x['reason'],'INVALID_TYPED_ARGUMENTS')
    def test_rpc_requires_initialize_and_returns_tools(self):
        g=Gateway(self.path/'state',self.config)
        self.assertIn('error',g.rpc({'jsonrpc':'2.0','id':1,'method':'tools/list'}))
        x=g.rpc({'jsonrpc':'2.0','id':2,'method':'initialize','params':{'protocolVersion':'2025-03-26'}})
        self.assertEqual(x['result']['protocolVersion'],'2025-03-26')
        self.assertIsNone(g.rpc({'jsonrpc':'2.0','method':'notifications/initialized'}))
        tools=g.rpc({'jsonrpc':'2.0','id':3,'method':'tools/list'})['result']['tools']
        self.assertEqual(len(tools),7);self.assertEqual({x['name'] for x in tools}&{'run_shell','execute_json'},set())
        unknown=g.rpc({'jsonrpc':'2.0','id':4,'method':'tools/call','params':{'name':'run_shell','arguments':{'cmd':'pwd'}}})
        self.assertTrue(unknown['result']['isError'])
if __name__=='__main__':unittest.main()
