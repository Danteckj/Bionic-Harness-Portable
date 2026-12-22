import json, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import bootstrap as b

class MacInstall(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.home=Path(self.t.name).resolve(); self.repo=self.home/'repo'; self.project=self.home/'project';self.project.mkdir()
        for p in (self.repo/'current/config',self.repo/'shared',self.home/'Library/Application Support',self.home/'.lmstudio/apps/bionic/.internal',self.home/'.lmstudio/skills'):
            p.mkdir(parents=True)
        for n in ('current/stage6_gateway.py','current/stage6_intake.py','current/adaptive_runtime.py','shared/session_analytics.py'):
            (self.repo/n).write_text('# isolated fixture\n')
        (self.repo/'current/config/checks.json').write_text('{"projects":{}}')
        for n in b.SKILLS:
            p=self.repo/'skills'/n;p.mkdir(parents=True);(p/'SKILL.md').write_text('# test fixture')
        self.mcp=self.home/'.lmstudio/apps/bionic/.internal/ng-mcp.json'; self.original={'servers':[{'name':'other','enabled':True,'id':'other-id','connection':{'type':'stdio','command':'other','args':[],'env':{'TEST_VALUE':'fixture'}}}],'extra':'preserve'}
        self.mcp.write_bytes(b.encode(self.original));self.install=self.home/'Library/Application Support'/b.INSTALL_NAME
        self.a=SimpleNamespace(repo=str(self.repo),project_root=str(self.project),project_id='demo',spec_id='demo-spec',python='/usr/bin/python3',install_skills=True,confirm_idle=True)
    def plan(self):return b.make_plan(self.home,self.a)
    def test_dry_run_no_write(self):
        before=self.mcp.read_bytes();p=self.plan();r=b.report(p)
        self.assertEqual(r['status'],'DRY_RUN'); self.assertEqual(self.mcp.read_bytes(),before); self.assertFalse(self.install.exists());self.assertEqual(list((self.home/'.lmstudio/skills').iterdir()),[])
    def test_apply_and_rollback_preserve_unrelated(self):
        p=self.plan();out=b.apply(p);self.assertEqual(out['status'],'CONFIGURED');self.assertFalse(out['live_pass'])
        v=b.registry(self.mcp)[1];self.assertEqual(v['servers'][0],self.original['servers'][0]);self.assertEqual(v['extra'],'preserve');self.assertEqual(len(v['servers']),2)
        self.assertEqual(b.get_json(self.install/'runtime.json',private=True)[1]['projects']['demo']['allowed_workflows'],[])
        unrelated={'name':'newer','id':'new-id','enabled':False};v['servers'].append(unrelated);self.mcp.write_bytes(b.encode(v));
        r=b.rollback(self.home);self.assertEqual(r['status'],'UNREGISTERED');self.assertEqual(b.registry(self.mcp)[1]['servers'],[self.original['servers'][0],unrelated]);self.assertTrue((self.install/'state').is_dir());self.assertEqual(list((self.home/'.lmstudio/skills').iterdir()),[])
    def test_duplicate_current_blocked(self):
        x=dict(self.original); x['servers']=[*x['servers'],{'name':b.NAME,'id':'another'}];self.mcp.write_bytes(b.encode(x))
        with self.assertRaisesRegex(ValueError,'HARNESS_ALREADY_REGISTERED'):self.plan()
        self.assertFalse(self.install.exists())
    def test_alias_stage6_registration_blocked(self):
        x=dict(self.original); x['servers']=[*x['servers'],{'name':'custom name','id':'another','connection':{'args':['stage6_gateway.py']}}];self.mcp.write_bytes(b.encode(x))
        with self.assertRaisesRegex(ValueError,'HARNESS_ALREADY_REGISTERED'):self.plan()
        self.assertFalse(self.install.exists())
    def test_existing_skill_blocked_no_write(self):
        x=self.home/'.lmstudio/skills'/b.SKILLS[0];x.mkdir();(x/'SKILL.md').write_text('existing')
        with self.assertRaisesRegex(ValueError,'SKILL_NAME_ALREADY_EXISTS'):self.plan()
        self.assertEqual((x/'SKILL.md').read_text(),'existing');self.assertFalse(self.install.exists())
    def test_registry_change_before_apply(self):
        p=self.plan();altered={'servers':[],'changed':True};self.mcp.write_bytes(b.encode(altered))
        with self.assertRaisesRegex(ValueError,'MCP_REGISTRY_CHANGED'):b.apply(p)
        self.assertEqual(b.registry(self.mcp)[1],altered);self.assertTrue((self.install/'receipt.json').is_file());self.assertFalse(b.rollback(self.home)['removed_mcp_entry'])
    def test_modified_entry_rollback_blocked(self):
        b.apply(self.plan());v=b.registry(self.mcp)[1];v['servers'][-1]['enabled']=False;self.mcp.write_bytes(b.encode(v))
        with self.assertRaisesRegex(ValueError,'MCP_ENTRY_CHANGED'):b.rollback(self.home)
        self.assertEqual(b.registry(self.mcp)[1],v)
    def test_idle_gate(self):
        self.a.confirm_idle=False
        with self.assertRaisesRegex(ValueError,'CONFIRM_ALL'):b.idle_attestation(self.a)
        self.a.confirm_idle=True
        with patch('subprocess.run',return_value=SimpleNamespace(returncode=0)):
            with self.assertRaisesRegex(ValueError,'BIONIC_RUNNING'):b.idle_attestation(self.a)
        with patch('subprocess.run',return_value=SimpleNamespace(returncode=1)):b.idle_attestation(self.a)
    def test_symlink_registry_blocked(self):
        orig=self.mcp.with_name('actual');self.mcp.rename(orig);self.mcp.symlink_to(orig)
        with self.assertRaisesRegex(ValueError,'SYMLINK'):self.plan()
        self.assertFalse(self.install.exists())

if __name__=='__main__':unittest.main()
