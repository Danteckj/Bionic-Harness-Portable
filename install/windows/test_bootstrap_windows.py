import copy,json,tempfile,unittest,contextlib
from pathlib import Path
import bootstrap_windows as b


class FakeNative:
 def __init__(self):self.ws=self;self.fail_key=None
 def assert_private(self,path,directory=False):
  if not (path.is_dir() if directory else path.is_file()):raise ValueError("MISSING")
 def open_chain(self,*a,**kw):return contextlib.nullcontext()
 def reader(self,path):return path.read_bytes() if path.exists() else None
 def safe_read(self,path,*a,**kw):return path.read_bytes()
 def mkdir_root(self,path):path.mkdir(exist_ok=True)
 def private_dir(self,path):path.mkdir(exist_ok=True)
 def ensure(self,path,anchor):path.mkdir(parents=True,exist_ok=True)
 def atomic(self,path,data,expected):
  if self.reader(path)!=expected:raise ValueError("CHANGED")
  path.write_bytes(data)
  if path.name==self.fail_key:self.fail_key=None;raise ValueError("INJECTED_AFTER_WRITE")

class PortablePlanner(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);base=Path(self.tmp.name).resolve()
  self.repo=base/"repo";self.root=base/"installation";self.home=base/"fake-user"
  self.repo.mkdir();self.home.mkdir()
  self.manifest=self.repo/"manifest.json";self.runtime=base/"project.json";self.python=base/"python.exe"
  self.runtime.write_bytes(b.encode({"projects":{"demo":{"root":"E:\\Approved\\Project","spec":"v1","workspaces":{"mac":"fixture"},"allowed_workflows":[]}}}))
  self.mcp=self.home/".lmstudio/apps/bionic/.internal/ng-mcp.json";self.mcp.parent.mkdir(parents=True)
  self.unrelated={"name":"unrelated","enabled":False,"connection":{"type":"stdio","env":{"EXAMPLE":"fixture-only"}},"id":"unrelated-id"}
  self.mcp.write_bytes(b.encode({"servers":[self.unrelated]}))
  self.workspace=self.home/".lmstudio/apps/bionic/workspace/AGENTS.md";self.workspace.parent.mkdir(parents=True)
  self.workspace.write_bytes(b"User content remains exactly.\n")
  rels=set(b.REQUIRED)|b.SKILL_FILES|{"workspace/AGENTS.md",b.LEGACY_SKILL_SOURCE}
  hashes={}
  for rel in rels:
   p=self.repo/rel;p.parent.mkdir(parents=True,exist_ok=True);data=("fixture: "+rel+"\n").encode();p.write_bytes(data);hashes[rel]=b.sha(data)
  self.manifest.write_bytes(b.encode(hashes))
 def plan(self,**kw):
  return b.plan(self.repo,self.manifest,self.root,self.home,self.python,self.runtime,None,**kw)
 def commit_fixture(self,changes):
  for x in changes:
   x.path.parent.mkdir(parents=True,exist_ok=True);x.path.write_bytes(x.after)
 def test_dry_run_and_idempotent(self):
  changes=self.plan();self.assertFalse(self.root.exists());self.assertEqual(b.parse(self.mcp.read_bytes())["servers"],[self.unrelated])
  row=next(x for x in changes if x.key=="mcp")
  out=b.parse(row.after)["servers"];self.assertEqual(out[0],self.unrelated);self.assertEqual(len(out),2)
  self.assertEqual(out[1]["connection"]["command"],str(self.python))
  self.commit_fixture(changes)
  self.assertTrue(all(not x.changed() for x in self.plan()))
  self.assertTrue(self.workspace.read_bytes().startswith(b"User content remains exactly.\n"))
 def test_existing_unowned_and_edited_workspace_rejected(self):
  self.commit_fixture(self.plan())
  v=b.parse(self.mcp.read_bytes());v["servers"][1]["connection"]["command"]="changed";self.mcp.write_bytes(b.encode(v))
  with self.assertRaisesRegex(ValueError,"UNOWNED_MCP_CONFLICT"):self.plan()
 def test_config_preserved(self):
  self.commit_fixture(self.plan());v=b.parse(self.runtime.read_bytes());v["projects"]["demo"]["spec"]="v2";self.runtime.write_bytes(b.encode(v))
  with self.assertRaisesRegex(ValueError,"LOCAL_CONFIG_CONFLICT"):self.plan()
 def test_no_extra_owned_entry(self):
  self.commit_fixture(self.plan());v=b.parse(self.mcp.read_bytes());v["servers"].append(v["servers"][-1]);self.mcp.write_bytes(b.encode(v))
  with self.assertRaisesRegex(ValueError,"DUPLICATE_OWNED_MCP"):self.plan()
 def test_workspace_merge_update_preserves_unrelated(self):
  raw=b"User\n";a,h=b.merge_workspace(raw,b"first",{})
  modified=a+b"\nMore custom.\n"
  v,_=b.merge_workspace(modified,b"second",{"workspace_block_sha256":h})
  self.assertTrue(v.startswith(raw));self.assertTrue(v.endswith(b"\nMore custom.\n"));self.assertNotIn(b"first",v)
 def test_same_owned_entry_noop_and_named_change(self):
  self.commit_fixture(self.plan())
  with self.assertRaisesRegex(ValueError,"OWNED_MCP_NAME_CHANGED"):self.plan(mcp_name="Other Harness")
 def test_apply_backup_and_owned_rollback(self):
  old_mcp=self.mcp.read_bytes();old_ws=self.workspace.read_bytes();n=FakeNative()
  result=b.apply(n,self.plan(),self.root,self.home)
  self.assertEqual(result["status"],"CONFIGURED_NOT_LIVE")
  self.assertEqual(b.apply(n,self.plan(),self.root,self.home)["status"],"NO_CHANGE")
  receipt=Path(result["rollback_receipt"])
  self.assertTrue(receipt.is_file())
  self.assertEqual(b.rollback(n,receipt,self.root,self.home)["status"],"ROLLED_BACK_NOT_LIVE")
  self.assertEqual(self.mcp.read_bytes(),old_mcp);self.assertEqual(self.workspace.read_bytes(),old_ws)
  self.assertFalse((self.root/"current/stage6_gateway.py").exists())
  self.assertTrue((self.root/"state").is_dir())
 def test_post_write_failure_restores_exact_original(self):
  n=FakeNative();n.fail_key="ng-mcp.json";old_mcp=self.mcp.read_bytes();old_ws=self.workspace.read_bytes()
  with self.assertRaisesRegex(ValueError,"INJECTED_AFTER_WRITE"):b.apply(n,self.plan(),self.root,self.home)
  self.assertEqual(self.mcp.read_bytes(),old_mcp);self.assertEqual(self.workspace.read_bytes(),old_ws)
  self.assertFalse((self.root/"current/stage6_gateway.py").exists())
 def test_skill_reference_allowlist_and_rollback(self):
  p=self.repo/"skills/bionic-workflow-discipline/references/unapproved.md";p.write_text("not approved")
  m=b.parse(self.manifest.read_bytes());m[str(p.relative_to(self.repo))]=b.sha(p.read_bytes());self.manifest.write_bytes(b.encode(m))
  plan=self.plan();keys={x.key for x in plan}
  self.assertTrue(b.SKILL_FILES|{b.LEGACY_SKILL_SOURCE}<=keys);self.assertNotIn(str(p.relative_to(self.repo)),keys)
  n=FakeNative();r=b.apply(n,plan,self.root,self.home)
  for key in b.SKILL_FILES:self.assertTrue((self.home/".lmstudio"/key).is_file())
  self.assertTrue((self.root/b.LEGACY_SKILL_SOURCE).is_file())
  b.rollback(n,Path(r["rollback_receipt"]),self.root,self.home)
  self.assertFalse((self.root/b.LEGACY_SKILL_SOURCE).exists())
  for key in b.SKILL_FILES:self.assertFalse((self.home/".lmstudio"/key).exists())
 def test_manifest_corruption_refused(self):
  p=self.repo/"current/stage6_gateway.py";p.write_text("changed")
  with self.assertRaisesRegex(ValueError,"SOURCE_HASH_MISMATCH"):self.plan()

if __name__=="__main__":unittest.main()
