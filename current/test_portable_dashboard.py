import os,plistlib,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import portable_dashboard as d

class Dashboard(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.base=Path(t.name).resolve();self.root=self.base/'dashboard';self.root.mkdir(mode=0o700)
  self.render=self.root/'stage4_dashboard.py';self.render.write_text('import sys\nassert sys.argv[1:]==["--evidence-only","--refresh","30"]\nprint("<!doctype html><h1>Project Supervisor 3.2</h1><p>fixture</p>")\n')
  (self.root/'supervisor_progress.py').write_text('# test fixture')
 def test_no_write_before_init_and_repeat_publish(self):
  self.assertFalse((self.root/'evidence').exists())
  with self.assertRaises((ValueError,OSError)):d.publish(self.root)
  self.assertFalse((self.root/'evidence').exists());a=d.initialize(self.root);self.assertEqual(a['status'],'CONFIGURED');self.assertFalse(a['live_pass'])
  f=self.root/d.HTML_REL;self.assertIn(b'OFFLINE',f.read_bytes());self.assertEqual(f.stat().st_mode&0o777,0o600)
  before=f.read_bytes();self.assertEqual(d.initialize(self.root)['status'],'ALREADY_INITIALIZED');self.assertEqual(f.read_bytes(),before)
  self.assertEqual(d.publish(self.root),f);self.assertIn(b'fixture',f.read_bytes());self.assertEqual(d.publish(self.root),f)
 def test_renderer_failure_preserves_page(self):
  d.initialize(self.root);f=self.root/d.HTML_REL;prior=f.read_bytes();self.render.write_text('print("wrong")')
  with self.assertRaisesRegex(ValueError,'INVALID_DASHBOARD_RENDER'):d.publish(self.root)
  self.assertEqual(f.read_bytes(),prior)
 def test_symlink_and_hardlink_rejected(self):
  d.initialize(self.root);f=self.root/d.HTML_REL;t=self.base/'target';f.rename(t);f.symlink_to(t)
  with self.assertRaisesRegex(ValueError,'CANONICAL'):d.publish(self.root)
  f.unlink();os.link(t,f)
  with self.assertRaisesRegex(ValueError,'UNSAFE_FILE'):d.publish(self.root)
 def test_existing_unowned_shape_not_overwritten(self):
  d.initialize(self.root);f=self.root/d.HTML_REL;f.write_bytes(b'other html');before=f.read_bytes()
  with self.assertRaisesRegex(ValueError,'IDENTITY'):d.initialize(self.root)
  self.assertEqual(f.read_bytes(),before)
 def test_private_dirs_required(self):
  d.initialize(self.root);(self.root/'evidence').chmod(0o755)
  with self.assertRaisesRegex(ValueError,'PRIVATE_DIRECTORY'):d.publish(self.root)
 def test_generate_unloaded_plist_explicit_scope(self):
  d.initialize(self.root);state=self.base/'state';state.mkdir(mode=0o700)
  c=state/'runtime.json';t=state/'supervisor-active.json';c.write_text('{}');t.write_text('{}');c.chmod(0o600);t.chmod(0o600)
  dest=state/'monitor.plist'
  with patch('subprocess.run') as run:
   answer=d.generate_plist(self.root,state,c,t,'demo',dest,True);run.assert_not_called()
  self.assertEqual(answer['status'],'PLIST_GENERATED_NOT_LOADED');self.assertFalse(answer['dispatch']);x=plistlib.loads(dest.read_bytes());self.assertFalse(x['RunAtLoad']);self.assertIn('--skip-resource-probe',x['ProgramArguments']);self.assertIn('--recovery-monitor',x['ProgramArguments']);self.assertIn(str(self.root/d.PROGRESS_REL),x['ProgramArguments'])
  with self.assertRaises(FileExistsError):d.generate_plist(self.root,state,c,t,'demo',dest)
  with self.assertRaisesRegex(ValueError,'PRIVATE_STATE'):d.generate_plist(self.root,state,c,t,'demo',self.base/'x.plist')
 def test_default_checkout_relative(self):
  self.assertEqual(d.DEFAULT_ROOT,d.ROOT.parent/'dashboard')

if __name__=='__main__':unittest.main()
