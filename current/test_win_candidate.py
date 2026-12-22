"""No production data; Windows fixture requires pre-provisioned private NTFS parent."""
import json,os,unittest,sys,hashlib,uuid,shutil
from pathlib import Path
from unittest.mock import patch
import win_security as ws

class Paths(unittest.TestCase):
    def test_owner_policy(self):
        admin=ws.ADMIN_SID;user='S-1-5-21-EXAMPLE-1001';other='S-1-5-21-EXAMPLE-1002'
        self.assertTrue(ws.owner_allowed(user,user,user,False))
        self.assertTrue(ws.owner_allowed(admin,user,admin,True))
        self.assertFalse(ws.owner_allowed(admin,user,admin,False))
        self.assertFalse(ws.owner_allowed(admin,user,user,True))
        self.assertFalse(ws.owner_allowed(other,user,other,True))
        self.assertFalse(ws.owner_allowed('S-1-5-18',user,'S-1-5-18',True))

    def test_local_and_devices(self):
        for p in (r'\\host\share\file',r'\\?\C:\a',r'C:\foo\..\bar',r'C:\a\CON.txt',
                  r'C:\a\file:stream',r'C:\a\foo. ',r'C:foo',r'C:\a\COM¹.txt'):
            with self.subTest(p=p),self.assertRaises(ValueError):ws.path_parts(p)
        self.assertEqual(str(ws.path_parts(r'E:\folder\file.py')),r'E:\folder\file.py')

@unittest.skipUnless(os.name=='nt','real Windows required')
class Native(unittest.TestCase):
    def setUp(self):
        from stage6_gateway import Gateway
        base=Path(os.environ['H321_TEST_DIR']).resolve()
        ws.assert_private(base,directory=True)
        # Python 3.15 on Windows applies a special DACL to mode=0o700
        # (including tempfile.mkdtemp). Use an exclusive ordinary mkdir under
        # the proven private inheritable fixture ACL; never accept OWNER RIGHTS.
        self.base=base/("fixture-"+uuid.uuid4().hex)
        with ws.open_chain(base,directory=True,private=True):
            self.base.mkdir(exist_ok=False)
        def clean():
            ws.assert_private(self.base,directory=True)
            shutil.rmtree(self.base)
        self.addCleanup(clean)
        ws.assert_private(self.base,directory=True)
        self.root=self.base/'project';self.state=self.base/'state'
        with ws.open_chain(self.base,directory=True,private=True):
            self.root.mkdir(exist_ok=False);self.state.mkdir(exist_ok=False)
        ws.assert_private(self.root,directory=True)
        (self.root/'spec.md').write_text('# B1\nDo the work\n',encoding='utf-8')
        ws.assert_private(self.state,directory=True)
        (self.root/'numbers.csv').write_bytes(b'label,value\na,2\nb,-3\nc,5\n')
        self.config={'projects':{'demo':{'root':str(self.root),'spec':'v1','mode':'OFFLINE',
                    'workspaces':{'mac':'demo-local','samedi':'win-scope'},'allowed_workflows':['windows.csv_stats'],
                    'inputs':{'numbers.csv':'numbers.csv'}}}}
        cfg=self.base/'runtime.json';cfg.write_text(json.dumps(self.config),encoding='utf-8')
        import stage6_gateway as gateway
        self.assertEqual(gateway.load_cfg(cfg),self.config)
        self.gateway=Gateway(self.state,self.config,adaptive=True)
        self.gateway.rpc({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-03-26'}})
        self.gateway.rpc({'jsonrpc':'2.0','method':'notifications/initialized'})
    def rpc(self,name,args):
        out=self.gateway.rpc({'jsonrpc':'2.0','id':4,'method':'tools/call','params':{'name':name,'arguments':args}})
        v=json.loads(out['result']['content'][0]['text'])
        self.assertNotIn('observation_record',v)
        return v
    def adaptive(self,name,data):
        return self.rpc(name,{'project_id':'demo','data':json.dumps(data)})
    def test_mcp_and_guards(self):
        from stage6_gateway import TOOLS,ADAPTIVE_TOOLS
        from supervisor_operator import SupervisorOperator
        from stage6_intake import sha
        tools=self.gateway.rpc({'jsonrpc':'2.0','id':2,'method':'tools/list'})['result']['tools']
        self.assertEqual({x['name'] for x in tools},set(TOOLS)|set(ADAPTIVE_TOOLS)|{'supervisor_task'})
        self.assertEqual(len(tools),16)
        self.assertEqual(self.rpc('harness_capabilities',{})['adaptive_version'],'3.2.1')
        self.assertEqual(self.rpc('harness_projects',{})['projects'],['demo'])
        with ws.open_chain(self.base,directory=True,private=True):
            (self.base/'config').mkdir(exist_ok=False)
        ws.assert_private(self.base/'config',directory=True)
        (self.base/'config'/'checks.json').write_text(json.dumps({'projects':{'demo':{}}}),encoding='utf-8')
        with patch('stage6_gateway.ROOT',self.base):
            self.assertEqual(self.rpc('project_checks',{'project_id':'demo'})['status'],'OK')
            self.assertEqual(self.rpc('run_project_check',{'project_id':'demo','check_id':'check','nonce':'nonce'})['reason'],'WINDOWS_APPROVED_CHECK_EXECUTION_UNVERIFIED')
        init={'nonce':'mission','goal':'Add overview','criteria':[{'id':'one','description':'Show worker','mode':'OFFLINE'}],
              'family':'simple','configuration':'Fixture only','constraints':'No production','next_action':'Read spec'}
        a=self.adaptive('mission_open',init);self.assertEqual(a['status'],'OK',a)
        self.assertEqual(self.adaptive('mission_open',init)['request_id'],a['request_id'])
        q={'request_id':a['request_id']}
        self.assertEqual(self.adaptive('mission_status',q)['status'],'OK')
        self.assertEqual(len(self.adaptive('mission_list',{})['missions']),1)
        cp=self.adaptive('mission_checkpoint',{**q,'revision':1,'next_action':'Read next','last_verified':'A','refs':['spec.md']})
        self.assertEqual(cp['revision'],2)
        self.assertEqual(self.adaptive('context_budget',{'window':160000,'used':1000,'source':'engine'})['status'],'OK')
        self.assertEqual(self.adaptive('project_assist',{'family':'simple','files':['spec.md']})['status'],'OK')
        self.assertEqual(self.adaptive('experience_recall',{})['status'],'OK')
        self.assertEqual(self.adaptive('read_project_batch',{'files':[{'path':'spec.md'}]})['files'][0]['state'],'READ')
        old=self.rpc('submit_request',{'project_id':'demo','text':'На Windows посчитай сумму и количество положительных чисел из CSV. Собери итоговый отчёт.','nonce':'legacy'})
        self.assertEqual(old['status'],'PLANNED',old);self.assertFalse(old['dispatch_allowed'])
        self.assertIn('request_id',self.rpc('get_request_status',{'project_id':'demo','request_id':old['request_id']}))
        self.assertIsInstance(self.rpc('continue_request',{'project_id':'demo','request_id':old['request_id']}),dict)
        op=SupervisorOperator(self.state,self.config)
        c={'task_id':'EXAMPLE-A1','goal':'Add overview','requirements':[{'id':'B1','description':'Show worker','source':'spec.md#B1'}],
           'files':[{'path':'spec.md','start_line':1,'line_count':2}],'symbols':[],'criteria':[{'id':'C1','description':'Show worker'}],
           'checks':['python -m unittest test_demo'],'artifacts':['overview.md'],'last_verified':'Existing overview absent',
           'constraints':['No production changes'],'next_action':'Implement overview'}
        g={'task_id':'EXAMPLE-A1','project_id':'demo','goal':c['goal'],'spec_sha256':op.spec_pin('demo',['spec.md']),
           'constraints':c['constraints'],'criteria':[{'id':'C1','description':'Show worker','mode':'OFFLINE'}],
           'artifacts':[{'id':'A1','path':'overview.md'}],'tests':[{'id':'T1','mode':'OFFLINE','command_sha256':sha(['python','-m','unittest','test_demo'])}]}
        p=op.prepare('demo',{'context':c,'contract':g,'spec_refs':['spec.md']})
        v=self.rpc('supervisor_task',{'project_id':'demo','task_id':'EXAMPLE-A1'})
        self.assertEqual(v['status'],'OK',v);self.assertEqual(v['packet_sha256'],p['packet']['packet_sha256'])
        self.assertEqual(self.rpc('supervisor_task',{'project_id':'other','task_id':'EXAMPLE-A1'})['status'],'BLOCKED')
        # The observations are metadata only; no prompts or content.
        rows=(self.state/'mcp-observed.jsonl').read_text(encoding='ascii').splitlines()
        self.assertGreaterEqual(len(rows),16)
        self.assertTrue(all(set(json.loads(r))=={'ts','tool','status','executed','reused'} for r in rows))
    def test_explicit_pinned_python_check(self):
        from stage6_checks import run_check
        script=self.root/'safecheck.py';script.write_text('print("local acceptance pass")\n',encoding='utf-8')
        python=Path(sys.executable).resolve()
        sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
        row={'binary':str(python),'sha256':sha(python),'script':'safecheck.py','script_sha256':sha(script),
             'argv':[],'title':'Independent fixture','marker':'local acceptance pass','timeout_seconds':10}
        side=self.base/'checks.json';side.write_text(json.dumps({'projects':{'demo':{'check':row}}}),encoding='utf-8')
        a=run_check('demo','check','fresh',self.state,self.config,side)
        self.assertEqual(a['status'],'PASS',a);self.assertTrue(a['executed'])
        b=run_check('demo','check','alias',self.state,self.config,side)
        self.assertTrue(b['reused']);self.assertFalse(b['executed'])
        script.write_text('print("changed")\n',encoding='utf-8')
        self.assertEqual(run_check('demo','check','new',self.state,self.config,side)['reason'],'UNAPPROVED_OR_CHANGED_BUILD')
    def test_hardlink_rejected_and_cap(self):
        file=self.root/'spec.md';link=self.root/'alias.md'
        os.link(file,link)
        with self.assertRaises((OSError,ValueError)):ws.safe_read(file,1024)
        link.unlink()
        with self.assertRaises((OSError,ValueError)):ws.safe_read(file,1)
        self.assertEqual(ws.safe_read(file,1024),file.read_bytes())
