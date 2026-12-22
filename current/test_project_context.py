"""Offline regression tests for the existing Harness 3.2 operator Context Builder."""
import copy
import hashlib
import json
from pathlib import Path, PureWindowsPath, PurePosixPath
import tempfile
import unittest
import os,sys,subprocess,uuid,shutil
from unittest.mock import patch,call
from contextlib import nullcontext
from project_context import ContextBuilder, GraphQueryError, _md5, _default_graphify_executable, _graphify_environment, _run_windows_local


class ContextBuilderTests(unittest.TestCase):
    def setUp(self):
        if os.name=='nt':
            from win_security import assert_private,open_chain
            fixture=os.environ.get('H321_TEST_DIR')
            if not fixture:self.skipTest('Windows test requires pre-provisioned private NTFS H321_TEST_DIR')
            parent=Path(fixture).resolve();assert_private(parent,directory=True)
            base=parent/('context-fixture-'+uuid.uuid4().hex)
            with open_chain(parent,directory=True,private=True):base.mkdir(exist_ok=False)
            def cleanup():
                assert_private(base,directory=True);shutil.rmtree(base)
            self.addCleanup(cleanup);assert_private(base,directory=True)
            (base/'state').mkdir(exist_ok=False);assert_private(base/'state',directory=True)
        else:
            self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
            base=Path(self.tmp.name).resolve()
        self.root=base/'project';self.root.mkdir()
        (self.root/'app').mkdir();(self.root/'tests').mkdir();(self.root/'graphify-out').mkdir()
        (self.root/'app/main.py').write_text('def worker_health():\n    return True\n',encoding='utf-8')
        (self.root/'tests/test_main.py').write_text('def test_worker_health():\n    assert True\n',encoding='utf-8')
        (self.root/'app/private.py').write_text('private data',encoding='utf-8')
        self.config={'projects':{'demo':{'root':str(self.root),'spec':'v1','workspaces':{'mac':'demo-local'},'allowed_workflows':[]}}}
        self.calls=[]
        def runner(exe,root,q):
            self.calls.append((exe,root,q))
            return ('NODE worker_health [src=app/main.py loc=L1 community=demo]\n'
                    'NODE test_worker_health [src=tests/test_main.py loc=L1 community=demo]\n'
                    'NODE private [src=app/private.py loc=L1 community=demo]\n'
                    'EDGE test_worker_health --calls [EXTRACTED]--> worker_health at=tests/test_main.py:L2\n'
                    'EDGE private --calls [INFERRED]--> worker_health at=app/private.py:L1\n')
        self.builder=ContextBuilder(base/'state',self.config,sys.executable if os.name=='nt' else '/usr/bin/true',runner)
        self.data={'task_id':'task-example-a1','goal':'Add overview','requirements':[{'id':'B1','description':'Show worker health','source':'spec.md#B1'}],
                   'files':[{'path':'app/main.py','start_line':1,'line_count':2,'symbols':['worker_health']},
                            {'path':'tests/test_main.py','optional':True,'symbols':['test_worker_health']}],
                   'symbols':['worker_health'],'criteria':['Show actual worker result'],
                   'checks':['python3 -m unittest'],'artifacts':['app/main.py'],'last_verified':'Previous checkpoint verified',
                   'constraints':['No production changes'],'next_action':'Implement overview'}
        self.refresh()

    def refresh(self):
        manifest={p:{'ast_hash':_md5((self.root/p).read_bytes())} for p in ('app/main.py','tests/test_main.py')}
        (self.root/'graphify-out/manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
        (self.root/'graphify-out/graph.json').write_text('{}',encoding='utf-8')

    def test_build_scoped_and_optional_and_reuse(self):
        result=self.builder.build('demo',self.data)
        self.assertEqual(result['revision'],1);self.assertEqual(result['status'],'OK')
        self.assertEqual(result['mandatory']['files'][0]['text'],'def worker_health():\n    return True\n')
        self.assertNotIn('text',result['optional']['files'][0])
        self.assertEqual(result['mandatory']['graphify']['freshness']['app/main.py'],'FRESH')
        self.assertNotIn('app/private.py',json.dumps(result))
        self.assertTrue(result['mandatory']['graphify']['dependencies'])
        self.assertEqual([x[-1] for x in self.calls],['worker_health','test_worker_health'])
        self.assertFalse(result['dispatch']);self.assertIsNone(result['engine_input_tokens'])
        again=self.builder.build('demo',self.data)
        self.assertTrue(again['reused']);self.assertEqual(again['packet_sha256'],result['packet_sha256']);self.assertEqual(len(self.calls),2)
        self.assertEqual(self.builder.get('demo','task-example-a1')['packet_sha256'],result['packet_sha256'])

    def test_changed_source_marks_graph_stale_and_revision(self):
        one=self.builder.build('demo',self.data)
        (self.root/'app/main.py').write_text('def worker_health():\n    return False\n')
        with self.assertRaisesRegex(ValueError,'CONTEXT_REVISION_CONFLICT'):self.builder.build('demo',self.data)
        d=copy.deepcopy(self.data);d['expected_revision']=1
        two=self.builder.build('demo',d)
        self.assertEqual(two['revision'],2);self.assertEqual(two['mandatory']['graphify']['freshness']['app/main.py'],'STALE')
        self.assertNotIn('worker_health',[n['label'] for n in two['mandatory']['graphify']['navigation']])
        self.assertFalse(two['mandatory']['graphify']['dependencies'])
        self.assertEqual(self.builder.get('demo','task-example-a1',1)['packet_sha256'],one['packet_sha256'])
        self.refresh();d['expected_revision']=2
        self.assertEqual(self.builder.build('demo',d)['mandatory']['graphify']['freshness']['app/main.py'],'FRESH')

    def test_goal_immutable(self):
        self.builder.build('demo',self.data)
        d=copy.deepcopy(self.data);d['goal']='Alternative target';d['expected_revision']=1
        with self.assertRaisesRegex(ValueError,'CONTEXT_GOAL_IMMUTABLE'):self.builder.build('demo',d)

    def test_unavailable_graph_explicit(self):
        (self.root/'graphify-out/graph.json').unlink()
        r=self.builder.build('demo',self.data)
        self.assertEqual(r['graphify_log']['index']['state'],'UNAVAILABLE')
        self.assertEqual(r['graphify_log']['queries'][0]['state'],'INDEX_UNAVAILABLE')
        self.assertEqual(self.calls,[])

    def test_missing_symbol_for_code_declared(self):
        d=copy.deepcopy(self.data);d['symbols']=[]
        for f in d['files']:f.pop('symbols')
        with self.assertRaisesRegex(ValueError,'GRAPHIFY_SYMBOL_REQUIRED'):self.builder.build('demo',d)

    def test_traversal_symlink_and_sensitive_blocked(self):
        d=copy.deepcopy(self.data);d['files'][0]['path']='../outside.py'
        with self.assertRaises(ValueError):self.builder.build('demo',d)
        try:(self.root/'app/link.py').symlink_to(self.root/'app/main.py')
        except OSError:
            if os.name!='nt':raise
        else:
            d['files'][0]['path']='app/link.py'
            with self.assertRaises((OSError,ValueError) if os.name=='nt' else OSError):self.builder.build('demo',d)
        (self.root/'app/main.py').write_text('password = example_password_1234\n')
        with self.assertRaisesRegex(ValueError,'SENSITIVE_TEXT'):self.builder.build('demo',self.data)
        d=copy.deepcopy(self.data);d['symbols']=['--help']
        with self.assertRaisesRegex(ValueError,'INVALID_GRAPH_QUERY'):self.builder.build('demo',d)

    def test_memory_latest_approved_and_archive_and_isolation(self):
        d={'section':'decisions','name':'routing','kind':'approved','payload':{'choice':'route A','reason':'owner approval'},
           'refs':['spec.md#rule'],'expected_revision':0}
        one=self.builder.record_memory('demo',d)
        d['expected_revision']=1;d['payload']['choice']='route B';two=self.builder.record_memory('demo',d)
        self.assertEqual((one['revision'],two['revision']),(1,2))
        d['kind']='fact';d['expected_revision']=0;d['payload']['choice']='unapproved route C';self.builder.record_memory('demo',d)
        snap=self.builder.memory_snapshot('demo')
        self.assertEqual(snap['sections']['decisions'][0]['payload']['choice'],'route B')
        with self.builder._store().conn() as c:
            # Prior revisions are retained in existing ProjectMemory DB, not intake.
            self.assertEqual(c.execute('SELECT count(*) FROM h32_context_packets').fetchone()[0],0)
        from stage4_memory import ProjectMemory, Scope
        m=ProjectMemory(self.builder._store().base)
        with m.store.conn() as c:self.assertEqual(c.execute('SELECT count(*) FROM records').fetchone()[0],3)

    def test_input_changed_during_query_detected(self):
        def runner(*_):
            (self.root/'app/main.py').write_text('def worker_health():\n    return False\n')
            return ''
        self.builder.runner=runner
        with self.assertRaisesRegex(ValueError,'CONTEXT_SOURCE_CHANGED'):self.builder.build('demo',self.data)
        with self.builder._store().conn() as c:
            self.assertEqual(c.execute('SELECT status FROM h32_context_attempts').fetchone()[0],'CONTEXT_SOURCE_CHANGED')

    def test_query_outcomes(self):
        def runner(*_):raise GraphQueryError('QUERY_AMBIGUOUS')
        self.builder.runner=runner
        result=self.builder.build('demo',self.data)
        self.assertEqual(result['graphify_log']['queries'][0]['state'],'QUERY_AMBIGUOUS')
        self.assertEqual(result['mandatory']['graphify']['navigation'],[])

    def test_integrity_on_read(self):
        self.builder.build('demo',self.data)
        with self.builder._store().conn(write=True) as c:c.execute("UPDATE h32_context_packets SET body='{}'")
        with self.assertRaisesRegex(ValueError,'CONTEXT_PACKET_INTEGRITY'):self.builder.get('demo','task-example-a1')


class GraphifyPlatformTests(unittest.TestCase):
    def test_native_uv_launcher_and_posix_default(self):
        wh=PureWindowsPath(r"C:\Users\Fixture")
        self.assertEqual(_default_graphify_executable(wh,True),wh/".local/bin/graphify.exe")
        ph=PurePosixPath("/home/fixture")
        self.assertEqual(_default_graphify_executable(ph,False),ph/".local/bin/graphify")

    def test_posix_allowlisted_environment_unchanged(self):
        exe=PurePosixPath("/home/fixture/.local/bin/graphify")
        env=_graphify_environment(exe,windows=False,environ={"HOME":"/home/fixture","PATH":"unsafe","SECRET":"fixture"})
        self.assertEqual(env,{"HOME":"/home/fixture","PATH":"/home/fixture/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin"})

    def test_windows_allowlisted_environment_and_separator(self):
        exe=PureWindowsPath(r"C:\Users\Fixture\.local\bin\graphify.exe")
        inherited={"USERPROFILE":r"C:\Users\Fixture","LOCALAPPDATA":"local","APPDATA":"app","TEMP":"temp",
                   "PATH":"unsafe","ANTHROPIC_API_KEY":"synthetic-not-a-secret","COMSPEC":"untrusted","PYTHONPATH":"untrusted"}
        env=_graphify_environment(exe,windows=True,system_dir=r"C:\Windows",environ=inherited)
        self.assertEqual(env["PATH"],str(exe.parent)+r";C:\Windows\System32;C:\Windows")
        self.assertEqual(env["SystemRoot"],r"C:\Windows")
        self.assertEqual(env["PYTHONUTF8"],"1")
        self.assertNotIn("ANTHROPIC_API_KEY",env);self.assertNotIn("COMSPEC",env);self.assertNotIn("PYTHONPATH",env)
        with self.assertRaisesRegex(ValueError,"GRAPHIFY_WINDOWS_SYSTEM_DIRECTORY_UNAVAILABLE"):
            _graphify_environment(exe,windows=True,system_dir=r"\\other\share",environ=inherited)

    def test_windows_native_path_pinned_and_no_shell(self):
        exe=PureWindowsPath(r"C:\Users\Fixture\.local\bin\graphify.exe")
        root=PureWindowsPath(r"E:\Approved\Project")
        with patch("win_security.open_chain",create=True,side_effect=lambda *a,**k:nullcontext()) as handles,patch("win_security.system_dir",return_value=r"C:\Windows"),patch("project_context.subprocess.run",return_value=subprocess.CompletedProcess([],0,b"result",b"")) as proc:
            self.assertEqual(_run_windows_local(exe,root,"symbol"),"result")
            self.assertEqual(handles.call_args_list,[call(exe,read=True),call(root,directory=True)])
            self.assertEqual(proc.call_args.args[0],[str(exe),"query","symbol","--depth","1","--budget","500"])
            self.assertFalse(proc.call_args.kwargs["shell"])
            self.assertEqual(proc.call_args.kwargs["cwd"],str(root))
            with self.assertRaisesRegex(ValueError,"GRAPHIFY_NATIVE_LAUNCHER_REQUIRED"):
                _run_windows_local(exe.with_suffix(".cmd"),root,"symbol")
            self.assertEqual(proc.call_count,1)

if __name__=='__main__':unittest.main()
