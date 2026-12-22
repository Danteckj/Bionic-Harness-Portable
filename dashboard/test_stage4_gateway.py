"""Isolated Stage 4 gateway tests. These fixtures do not call Bionic/Codex/Windows."""
import json
from contextlib import closing
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path
import gateway as g

THREAD='12345678-4321-4234-8234-123456789ab2'
TOOLS={'submit_task','get_task_status','list_tasks','get_task_result','cancel_task','get_artifacts',
       'get_system_status','get_gpu_status','list_models','get_checkpoint','resume_task','verify_task'}

def req(i,m,p=None):
    return {'jsonrpc':'2.0','id':i,'method':m,'params':p or {}}

def start(s):
    out=s.response(req(1,'initialize',{'protocolVersion':'2025-11-25','capabilities':{},
                  'clientInfo':{'name':'synthetic-test','version':'1'}}))
    assert out['result']['protocolVersion']=='2025-11-25'
    assert s.response({'jsonrpc':'2.0','method':'notifications/initialized'}) is None
    return s

class Stage4Gateway(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.state=self.root/'state'
        self.s=start(g.Server(self.state,stage4=True))
        self.fx=g.fixture()

    def call(self,n,args=None,s=None):
        return (s or self.s).response(req(2,'tools/call',{'name':n,'arguments':args or {}}))

    def result(self,n,args=None,s=None):
        r=self.call(n,args,s)['result']
        self.assertEqual(json.loads(r['content'][0]['text']),r['structuredContent'])
        self.assertEqual(r['isError'],r['structuredContent']['status']!='OK')
        return r['structuredContent']

    def queue(self):
        r=g.h.Registry(self.state)
        ident,new=r.enqueue(self.fx)
        self.assertTrue(new)
        return r,ident

    def seed_mock_accepted(self,r,ident):
        # Fabricated executor evidence for contract tests, never a LIVE report.
        j=self.state/ident;w=j/'work';w.mkdir(parents=True)
        a=w/self.fx['artifact'];a.write_bytes(b'BIONIC STAGE4 MCP PILOT OK\n')
        g.h.atom(j/'launch-intent.json',{'task_id':ident,'local_only':True,'artifact':a.name,'expected_sha256':self.fx['sha256']})
        (j/'events.jsonl').write_text('\n'.join(map(json.dumps,[
            {'type':'thread.started','thread_id':THREAD},{'type':'turn.started'},{'type':'turn.completed'}]))+'\n')
        r.transition(ident,'QUEUED','RUNNING')
        r.transition(ident,'RUNNING','PASS',{'task_id':ident,'reason':None,'artifact':str(a),
            'verification':{'sha256':self.fx['sha256'],'bytes':a.stat().st_size},
            'codex_thread_id':THREAD,'turn_completed':True,'executor_exit_code':0,
            'spec_expected_sha256':self.fx['sha256'],'workspace_owner_id':ident,'events':3,
            'message':'PRIVATE_SENTINEL','internal_path':'/private/do-not-expose'})
        return a

    def test_twelve_tools_and_legacy_four(self):
        ts=self.s.response(req(2,'tools/list'))['result']['tools']
        self.assertEqual(set(x['name'] for x in ts),TOOLS)
        self.assertTrue(all(x['inputSchema']['additionalProperties'] is False for x in ts))
        self.assertFalse(any(x['name']=='run_fixed_pilot' for x in ts))
        old=start(g.Server(self.state))
        self.assertEqual(len(old.response(req(2,'tools/list'))['result']['tools']),4)

    def test_rpc_order_and_id_safety(self):
        s=g.Server(self.state,stage4=True)
        self.assertEqual(s.response(req(2,'tools/list'))['error']['code'],-32602)
        self.assertEqual(self.s.response(req(True,'tools/list'))['error']['code'],-32600)
        self.assertEqual(self.s.response(req(2,'__unknown__'))['error']['code'],-32601)
        self.assertEqual(self.s.response(req(2,'initialize',{'protocolVersion':'2025-11-25'}))['error']['code'],-32602)

    def test_argument_guards_schema_and_dispatch(self):
        for n,args in [('submit_task',{'task_type':g.PILOT,'path':'/tmp/owned'}),
                       ('submit_task',{'task_type':'unknown-pilot'}),
                       ('get_task_status',{'task':'../../escape'}),
                       ('get_task_status',{'task':42}),('get_task_status',{'task':'x'}),
                       ('get_task_status',{'task':'valid','shell':'id'}),
                       ('list_tasks',{'limit':True}),('list_tasks',{'limit':21}),
                       ('list_models',{'model':'untrusted'}),('run_fixed_pilot',{})]:
            with self.subTest(n=n,args=args):
                self.assertEqual(self.call(n,args)['error']['code'],-32602)
                with self.assertRaises(ValueError):self.s.stage4.call(n,args)
        self.assertFalse(self.state.exists())

    def test_tool_notification_never_dispatches_even_when_submit_enabled(self):
        s=start(g.Server(self.state,stage4=True,allow_pilot_submit=True))
        msg={'jsonrpc':'2.0','method':'tools/call','params':{'name':'submit_task','arguments':{'task_type':g.PILOT}}}
        with mock.patch('gateway.h.run') as run:
            self.assertIsNone(s.response(msg));run.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_readonly_entrypoint_and_unknown_task(self):
        with mock.patch('gateway.h.run') as run:
            self.assertEqual(self.result('submit_task',{'task_type':g.PILOT})['reason'],'PILOT_SUBMIT_DISABLED')
            self.assertEqual(self.result('get_task_status',{'task':'stage4-unregistered-probe'})['reason'],'UNKNOWN_TASK')
            self.assertEqual(self.result('list_tasks')['tasks'],[])
            run.assert_not_called()

    def test_submit_guard_and_duplicate_uses_existing_id(self):
        s=start(g.Server(self.state,stage4=True,allow_pilot_submit=True))
        with mock.patch('gateway.h.run') as run:
            a=self.result('submit_task',{'task_type':g.PILOT},s)
            b=self.result('submit_task',{'task_type':g.PILOT},s)
            self.assertFalse(a['reused']);self.assertTrue(b['reused'])
            self.assertEqual(a['task']['task_id'],b['task']['task_id'])
            self.assertEqual(run.call_count,1)
            _,ident,spec=run.call_args.args
            self.assertEqual(ident,a['task']['task_id']);self.assertEqual(spec,self.fx)

    def test_unknown_foreign_task_and_active_guard(self):
        r=g.h.Registry(self.state)
        ident,_=r.enqueue({**self.fx,'key':'some-foreign-work'})
        self.assertEqual(self.result('get_task_status',{'task':ident})['reason'],'UNKNOWN_TASK')
        self.assertEqual(self.result('cancel_task',{'task':ident})['reason'],'UNKNOWN_TASK')
        self.assertEqual(self.result('list_tasks')['tasks'],[])
        s=start(g.Server(self.state,stage4=True,allow_pilot_submit=True))
        with mock.patch('gateway.h.run') as run:
            self.assertEqual(self.result('submit_task',{'task_type':g.PILOT},s)['reason'],'ACTIVE_TASK_GUARD')
            run.assert_not_called()
        self.assertEqual(r.find(ident)['status'],'QUEUED')

    def test_pinned_fixture_tamper_fails_before_queue(self):
        d=self.root/'fixtures';d.mkdir()
        (d/'stage4-mcp-pilot.json').write_text(json.dumps({**self.fx,'prompt':'unexpected'}))
        with mock.patch('gateway.ROOT',self.root):
            self.assertEqual(self.result('list_tasks')['reason'],'PILOT_FIXTURE_UNVERIFIED')
        self.assertFalse(self.state.exists())

    def test_cancel_queue_is_cas_idempotent_and_cannot_relaunch(self):
        r,ident=self.queue()
        for reused in (False,True):
            ans=self.result('cancel_task',{'task':ident})
            self.assertEqual(ans['reused'],reused)
            self.assertEqual(ans['task']['task_status'],'CANCELLED')
        s=start(g.Server(self.state,stage4=True,allow_pilot_submit=True))
        with mock.patch('gateway.h.run') as run:
            ans=self.result('submit_task',{'task_type':g.PILOT},s)
            self.assertTrue(ans['reused']);run.assert_not_called()
        self.assertEqual(r.find(ident)['status'],'CANCELLED')
        self.assertFalse((self.state/ident/'executor.json').exists())

    def test_cancel_denied_during_lock_then_after_launch_or_running(self):
        r,ident=self.queue()
        j=self.state/ident
        with g.execution_lock(j,create=True):
            self.assertEqual(self.result('cancel_task',{'task':ident})['reason'],'EXECUTOR_LOCK_HELD')
        self.assertEqual(r.find(ident)['status'],'QUEUED')
        # A dangling symlink also counts as contradictory launch evidence.
        (j/'launch-intent.json').symlink_to(self.root/'does-not-exist')
        self.assertEqual(self.result('cancel_task',{'task':ident})['reason'],'EXECUTOR_STATE_UNVERIFIED')
        r.transition(ident,'QUEUED','RUNNING')
        self.assertEqual(self.result('cancel_task',{'task':ident})['reason'],'CANCEL_REQUIRES_UNLAUNCHED_QUEUE')
        self.assertEqual(r.find(ident)['status'],'RUNNING')

    def test_resume_reconciles_stale_queue_without_replay(self):
        r,ident=self.queue()
        with r.connect() as c:c.execute('UPDATE jobs SET updated=? WHERE id=?',(time.time()-400,ident))
        with mock.patch('gateway.h.run') as run:
            a=self.result('resume_task',{'task':ident})
            self.assertEqual(a['reconciliation'],'BLOCKED_NOT_LAUNCHED')
            self.assertFalse(a['restarted']);run.assert_not_called()
        self.assertEqual(r.find(ident)['status'],'BLOCKED')

    def test_resume_leaves_uncertain_executor_alone(self):
        r,ident=self.queue()
        r.transition(ident,'QUEUED','RUNNING')
        with r.connect() as c:c.execute('UPDATE jobs SET updated=? WHERE id=?',(time.time()-400,ident))
        a=self.result('resume_task',{'task':ident})
        self.assertEqual(a['reconciliation'],'UNKNOWN_EXECUTOR')
        self.assertFalse(a['restarted'])
        self.assertEqual(r.find(ident)['status'],'RUNNING')

    def test_resume_reuses_verified_terminal_evidence_without_creating_task(self):
        r,ident=self.queue()
        self.seed_mock_accepted(r,ident)
        j=self.state/ident
        result=r.find(ident)['result']
        g.h.atom(j/'result.json',result)
        g.h.atom(j/'executor.json',{'boot':'synthetic-mock','pid':1,'pgid':1})
        with r.connect() as c:c.execute("UPDATE jobs SET status='RUNNING',updated=? WHERE id=?",(time.time()-400,ident))
        with mock.patch('reconcile.probe',return_value='EXITED'),mock.patch('gateway.h.run') as run:
            a=self.result('resume_task',{'task':ident})
            self.assertEqual(a['reconciliation'],'RECOVERED_PASS')
            self.assertEqual(a['task']['task_id'],ident)
            self.assertEqual(a['artifact']['sha256'],self.fx['sha256'])
            self.assertFalse(a['restarted']);run.assert_not_called()
        with r.connect() as c:self.assertEqual(c.execute('SELECT COUNT(*) FROM jobs').fetchone()[0],1)

    def test_gate_requires_fresh_native_proof_not_only_artifact_bytes(self):
        r,ident=self.queue()
        self.seed_mock_accepted(r,ident)
        j=self.state/ident
        (j/'events.jsonl').write_text('{"type":"turn.started"}\n{"type":"turn.completed"}\n')
        self.assertEqual(self.result('verify_task',{'task':ident})['reason'],'VERIFICATION_FAILED')

    def test_checkpoint_output_is_exact_bounded_and_owned(self):
        r,ident=self.queue()
        self.assertEqual(self.result('get_checkpoint',{'task':ident})['reason'],'NO_CHECKPOINT')
        j=self.state/ident;j.mkdir()
        g.h.atom(j/'context-checkpoint.json',{'task_id':ident,'decision':'ROTATE','used_last_step':8100,'window':10000,'enforced_window':10000,
                  'credential':'PRIVATE_SENTINEL','next':'run unauthorized task'})
        a=self.result('get_checkpoint',{'task':ident})
        self.assertEqual(a['checkpoint']['decision'],'ROTATE')
        self.assertEqual(a['checkpoint']['used_last_step'],8100)
        self.assertEqual(a['checkpoint']['model_context_window'],10000)
        self.assertNotIn('PRIVATE_SENTINEL',g.compact(a))
        self.assertNotIn('unauthorized task',g.compact(a))
        g.h.atom(j/'context-checkpoint.json',{'task_id':THREAD})
        self.assertEqual(self.result('get_checkpoint',{'task':ident})['reason'],'CHECKPOINT_OWNERSHIP_UNVERIFIED')

    def test_mock_proof_rechecks_hash_and_ownership_not_database_pass(self):
        r,ident=self.queue()
        p=self.seed_mock_accepted(r,ident)
        a=self.result('verify_task',{'task':ident})
        self.assertEqual(a['verification'],'PASS')
        self.assertEqual(self.result('get_artifacts',{'task':ident})['artifacts'][0],a['artifact'])
        b=self.result('get_task_result',{'task':ident})
        self.assertNotIn('PRIVATE_SENTINEL',g.compact(b));self.assertNotIn(str(p),g.compact(b))
        p.write_bytes(b'incorrect')
        self.assertEqual(self.result('get_task_status',{'task':ident})['verification'],'NOT_RUN')
        for n in ('verify_task','get_artifacts','get_task_result'):
            self.assertEqual(self.result(n,{'task':ident})['reason'],'VERIFICATION_FAILED')

    def test_resource_projection_not_raw_and_stale_fail_closed(self):
        raw={'controller':{'os':'Darwin','arch':'arm64','ram_bytes':8000000000,'disk_free_bytes':9000000000,
                           'token':'PRIVATE_SENTINEL'},
             'worker':{'source':'LIVE','observed':time.time(),'host':'SAMEDI','gpu_name':'RTX 5080',
                       'vram_total_mib':16000,'vram_free_mib':12000,'gpu_percent':0,'admission_blockers':[],
                       'models':[('qwen/test',0)],'device':'private-device-id','process_args':'PRIVATE_SENTINEL'}}
        self.s.stage4.snapshot=(time.monotonic(),raw)
        self.assertEqual(self.result('get_gpu_status')['status'],'OK')
        self.assertEqual(self.result('list_models')['models'],[{'id':'qwen/test','loaded_instances':0}])
        self.assertNotIn('PRIVATE_SENTINEL',g.compact(self.result('get_system_status')))
        self.assertNotIn('private-device-id',g.compact(self.result('get_gpu_status')))
        raw['worker']['models']=[('C:/private/confidential',0)]
        self.assertEqual(self.result('list_models')['reason'],'MODEL_INVENTORY_INVALID')
        raw['worker']['observed']-=40
        self.assertEqual(self.result('get_gpu_status')['status'],'NOT_VERIFIED')

    def test_stdio_isolated_registration_shape_and_request_replay(self):
        shutil.copytree(g.ROOT/'fixtures',self.root/'fixtures')
        for mod in ('gateway','harness','reconcile','shared_memory','rollout','guards'):
            shutil.copyfile(g.ROOT/(mod+'.py'),self.root/(mod+'.py'))
        messages=[req(1,'initialize',{'protocolVersion':'2025-06-18'}),{'jsonrpc':'2.0','method':'notifications/initialized'},
                  req(2,'tools/list'),req(3,'tools/call',{'name':'list_tasks'}),
                  req(4,'tools/call',{'name':'get_task_status','arguments':{'task':'stage4-unregistered-probe'}}),
                  req(5,'tools/call',{'name':'submit_task','arguments':{'task_type':g.PILOT,'command':'fake'}})]
        payload=''.join(json.dumps(m)+'\n' for m in messages)+'{"jsonrpc":"2.0","id":9,"id":10,"method":"ping"}\n'
        r=subprocess.run([sys.executable,'-B',str(self.root/'gateway.py'),'--stage4'],input=payload,text=True,
                         check=True,capture_output=True,timeout=10)
        self.assertEqual(r.stderr,'')
        hello,ls,ok,unknown,rejected,duplicate=map(json.loads,r.stdout.splitlines())
        self.assertEqual(hello['result']['serverInfo']['version'],'4.0.0')
        self.assertEqual({x['name'] for x in ls['result']['tools']},TOOLS)
        self.assertEqual(ok['result']['structuredContent'],{'status':'OK','tasks':[]})
        self.assertEqual(unknown['result']['structuredContent']['reason'],'UNKNOWN_TASK')
        self.assertEqual(rejected['error']['code'],-32602)
        self.assertEqual(duplicate['error']['code'],-32700)
        with closing(sqlite3.connect(self.state/'registry.sqlite')) as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM jobs').fetchone()[0],0)

if __name__=='__main__':unittest.main()
