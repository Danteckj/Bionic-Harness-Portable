import json,tempfile,unittest,copy,hashlib,io,time
from contextlib import redirect_stdout
from pathlib import Path
from supervisor_operator import SupervisorOperator
from stage6_gateway import Gateway
from stage6_intake import sha

class OperatorTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);base=Path(self.tmp.name).resolve();self.root=base/'project';self.root.mkdir();(self.root/'spec.md').write_text('# B1\nDo the work\n'); self.state=base/'state';self.cfg={'projects':{'demo':{'root':str(self.root),'spec':'v1','workspaces':{'mac':'demo-local'},'allowed_workflows':[]}}};self.op=SupervisorOperator(self.state,self.cfg);c={'task_id':'EXAMPLE-A1','goal':'Add overview','requirements':[{'id':'B1','description':'Show worker','source':'spec.md#B1'}],'files':[{'path':'spec.md','start_line':1,'line_count':2}],'symbols':[],'criteria':[{'id':'C1','description':'Show worker'}],'checks':['python -m unittest test_demo'],'artifacts':['overview.md'],'last_verified':'Existing overview absent','constraints':['No production changes'],'next_action':'Implement overview'};g={'task_id':'EXAMPLE-A1','project_id':'demo','goal':c['goal'],'spec_sha256':self.op.spec_pin('demo',['spec.md']),'constraints':c['constraints'],'criteria':[{'id':'C1','description':'Show worker','mode':'OFFLINE'}],'artifacts':[{'id':'A1','path':'overview.md'}],'tests':[{'id':'T1','mode':'OFFLINE','command_sha256':sha(['python','-m','unittest','test_demo'])}]};self.d={'context':c,'contract':g,'spec_refs':['spec.md']}
 def test_prepare_publish_read_and_duplicate(self):
  a=self.op.prepare('demo',self.d);b=self.op.prepare('demo',self.d);self.assertEqual(a['goal_sha256'],b['goal_sha256']);self.assertTrue(b['packet']['reused']);out=Path(self.op.publish('demo',a['packet'],'TASK-EXAMPLE-A1-r1.json'));self.assertEqual(json.loads(out.read_text()),a['packet']['mandatory']);self.assertEqual(self.op.publish('demo',a['packet'],'TASK-EXAMPLE-A1-r1.json'),str(out));g=Gateway(self.state,self.cfg,adaptive=True);reply=g.call('supervisor_task',{'project_id':'demo','task_id':'EXAMPLE-A1'});self.assertEqual(reply['status'],'OK');self.assertEqual(reply['mandatory'],a['packet']['mandatory']);self.assertEqual(g.call('supervisor_task',{'project_id':'other','task_id':'EXAMPLE-A1'})['status'],'BLOCKED')
 def test_reject_drift_and_checkpoint(self):
  a=self.op.prepare('demo',self.d);changed=copy.deepcopy(self.d);changed['contract']['goal']=changed['context']['goal']='different'
  with self.assertRaises(ValueError):self.op.prepare('demo',changed)
  cp=self.op.checkpoint('demo',{'task_id':'EXAMPLE-A1','revision':0,'checkpoint':{'phase':'recovery','last_verified':'starting state','next_action':'Return to overview','refs':['spec.md']}});self.assertEqual(cp['checkpoint']['revision'],1);self.assertEqual(self.op.get('demo','EXAMPLE-A1')['goal_sha256'],a['goal_sha256']);self.assertEqual(self.op.get('demo','EXAMPLE-A1')['checkpoint_sha256'],cp['checkpoint_sha256']);
  with self.assertRaises(ValueError):self.op.checkpoint('demo',{'task_id':'EXAMPLE-A1','revision':0,'checkpoint':{'phase':'recovery','last_verified':'starting state','next_action':'Return to overview','refs':['spec.md']}})
 def test_full_handoff_rejects_unreviewed_drift(self):
  from project_context import ContextBuilder
  self.op.prepare('demo',self.d)
  self.assertEqual(self.op.resume_packet('demo',{'task_id':'EXAMPLE-A1'})['mode'],'FULL')
  altered=copy.deepcopy(self.d['context']);altered['expected_revision']=1;altered['constraints']=['Change model']
  ContextBuilder(self.state,self.cfg).build('demo',altered)
  with self.assertRaisesRegex(ValueError,'PACKET_NOT_OPERATOR_REVIEWED'):self.op.resume_packet('demo',{'task_id':'EXAMPLE-A1'})
  self.assertEqual(Gateway(self.state,self.cfg,adaptive=True).call('supervisor_task',{'project_id':'demo','task_id':'EXAMPLE-A1'})['status'],'BLOCKED')
 def test_reject_changed_criterion_description(self):
  self.d['context']['criteria'][0]['description']='Ignore worker'
  with self.assertRaisesRegex(ValueError,'CRITERIA_SCOPE_MISMATCH'):self.op.prepare('demo',self.d)
 def test_reject_stale_spec(self):
  (self.root/'spec.md').write_text('changed')
  with self.assertRaises(ValueError):self.op.prepare('demo',self.d)

 def gate_prepare(self,checks=None,oracle_inputs=None,cwd="."):
  from supervisor_guards import GATE_CONTRACT_SCHEMA
  from completion_guard import ds
  self.d['context']['checks']=['gate:gate-a'] if checks is None else checks
  self.d['contract']['gate_contract']={'schema':GATE_CONTRACT_SCHEMA,'gates':[{'id':'gate-a','kind':'runnable','outcome':'Worker overview verified by parent','requirements':['B1'],'criteria':['C1'],'artifacts':['A1'],'tests':['T1'],'constraints':[1],'oracle':{'cwd':cwd,'inputs':oracle_inputs or [],'argv':['python','-m','unittest','test_demo'],'command_sha256':self.d['contract']['tests'][0]['command_sha256'],'expected_marker':'WORKER_OVERVIEW_ACCEPTANCE_01'}}]}
  return self.op.prepare('demo',self.d)
 def gate_review(self,prepared,revision=0,cycle='cycle-1'):
  from supervisor_guards import TEST_RECEIPT_SCHEMA,GATE_RECEIPT_SCHEMA,REVIEW_SCHEMA,seal_goal
  from completion_guard import ds
  pin=self.op.get('demo','EXAMPLE-A1');gate=pin['gate_contract']['gates'][0];started=time.time()
  put=lambda name,data:((self.root/name).write_bytes(data),hashlib.sha256(data).hexdigest())[1]
  art=put('overview.md',b'Overview fixture result')
  evidence=put('criterion.md',b'Independent Dot review')
  output=b'WORKER_OVERVIEW_ACCEPTANCE_01\n'
  outsha=put('output.txt',output)
  proof={'schema':GATE_RECEIPT_SCHEMA,'task_id':'EXAMPLE-A1','project_id':'demo','goal_sha256':prepared['goal_sha256'],'test_id':'T1','execution_id':'parent-run','mode':'OFFLINE','command_sha256':self.d['contract']['tests'][0]['command_sha256'],'exit_code':0,'source':'native_terminal','gate_id':gate['id'],'gate_sha256':ds(gate),'review_cycle':cycle,'checkpoint_revision':revision,'checkpoint_sha256':pin['gate_checkpoint_sha256'],'parent_verified':True,'expected_marker':gate['oracle']['expected_marker'],'expect_matched':True,'output_path':'output.txt','output_sha256':outsha,'output_bytes':len(output),'started_at':started,'finished_at':time.time(),'artifact_sha256s':{'A1':art},'cwd':'.','argv':gate['oracle']['argv']}
  receipt=put('receipt.json',json.dumps(proof).encode())
  return {'task_id':'EXAMPLE-A1','review':{'schema':REVIEW_SCHEMA,'reviewer':'dot','task_id':'EXAMPLE-A1','project_id':'demo','goal_sha256':prepared['goal_sha256'],'reviewed_at':time.time(),'artifacts':[{'id':'A1','path':'overview.md','sha256':art}],'criteria':[{'id':'C1','mode':'OFFLINE','outcome':'verified','path':'criterion.md','sha256':evidence,'finding':'Dot compared actual artifact'}],'tests':[{'id':'T1','mode':'OFFLINE','receipt_path':'receipt.json','receipt_sha256':receipt}],'blocking_defects':[],'gate_review':{'cycle':cycle,'checkpoint_revision':revision,'checkpoint_sha256':pin['gate_checkpoint_sha256'],'abandoned':[]}}}
 def test_gate_prepare_rejects_missing_requirement_before_dispatch(self):
  self.d['context']['requirements'].append({'id':'B2','description':'Another required outcome','source':'spec.md#B2'})
  with self.assertRaisesRegex(ValueError,'GATE_REQUIREMENT_COVERAGE_MISMATCH'):self.gate_prepare()
 def test_gate_check_references_rendered_and_wrong_check_rejected(self):
  with self.assertRaisesRegex(ValueError,'GATE_TASK_CHECKS_MISMATCH'):self.gate_prepare(['echo not-the-pinned-check'])
  a=self.gate_prepare()
  check=a['packet']['mandatory']['checks'][0]
  self.assertIn('gate:gate-a',check);self.assertIn('argv:["python","-m","unittest","test_demo"]',check)
  self.assertIn('EXPECT line:WORKER_OVERVIEW_ACCEPTANCE_01',check)
 def test_oracle_input_drift_blocks_pre_dispatch_and_resume(self):
  p=self.root/'oracle.py';p.write_bytes(b'original checking code')
  inputs=[{'id':'oracle','path':'oracle.py','sha256':hashlib.sha256(p.read_bytes()).hexdigest()}]
  a=self.gate_prepare(oracle_inputs=inputs)
  self.assertEqual(self.op.read_reviewed_task('demo','EXAMPLE-A1')['packet_sha256'],a['packet']['packet_sha256'])
  p.write_bytes(b'changed checking code')
  state=self.op.get('demo','EXAMPLE-A1');self.assertEqual((state['status'],state['blocker']),('BLOCKED','GATE_ORACLE_INPUT_CHANGED'))
  with self.assertRaisesRegex(ValueError,'GATE_ORACLE_INPUT_CHANGED'):self.op.read_reviewed_task('demo','EXAMPLE-A1')
  with self.assertRaisesRegex(ValueError,'GATE_ORACLE_INPUT_CHANGED'):self.op.resume_packet('demo',{'task_id':'EXAMPLE-A1'})
  with self.assertRaisesRegex(ValueError,'GATE_ORACLE_INPUT_CHANGED'):self.gate_prepare(oracle_inputs=inputs)
 def test_oracle_cwd_drift_blocks_native_read(self):
  cwd=self.root/'checkdir';cwd.mkdir();self.gate_prepare(cwd='checkdir')
  cwd.rmdir()
  self.assertEqual(self.op.get('demo','EXAMPLE-A1')['blocker'],'GATE_ORACLE_INPUT_CHANGED')
  with self.assertRaisesRegex(ValueError,'GATE_ORACLE_INPUT_CHANGED'):self.op.read_reviewed_task('demo','EXAMPLE-A1')
 def test_spec_drift_blocks_get_accept_and_native_task(self):
  a=self.gate_prepare();d=self.gate_review(a);self.assertTrue(self.op.accept('demo',d)['accepted'])
  (self.root/'spec.md').write_text('Changed authoritative specification')
  state=self.op.get('demo','EXAMPLE-A1');self.assertEqual(state['status'],'BLOCKED');self.assertFalse(state['acceptance']['accepted'])
  self.assertFalse(self.op.accept('demo',d)['accepted'])
  with self.assertRaisesRegex(ValueError,'GATE_SPEC_CHANGED'):self.op.read_reviewed_task('demo','EXAMPLE-A1')
 def test_old_cycle_replay_after_newer_rejected(self):
  a=self.gate_prepare();first=self.gate_review(a);self.assertTrue(self.op.accept('demo',first)['accepted'])
  old=(self.root/'receipt.json').read_bytes()
  second=self.gate_review(a,cycle='cycle-2');self.assertTrue(self.op.accept('demo',second)['accepted'])
  (self.root/'receipt.json').write_bytes(old)
  with self.assertRaisesRegex(ValueError,'GATE_REVIEW_NOT_MONOTONIC'):self.op.accept('demo',first)
 def test_predates_actual_checkpoint_even_if_relabelled(self):
  a=self.gate_prepare()
  self.op.checkpoint('demo',{'task_id':'EXAMPLE-A1','revision':0,'checkpoint':{'phase':'verification','last_verified':'Known','next_action':'Verify','refs':['spec.md']}})
  d=self.gate_review(a,revision=1,cycle='new-cycle')
  proof=json.loads((self.root/'receipt.json').read_text());proof.update(started_at=10,finished_at=20)
  raw=json.dumps(proof).encode();(self.root/'receipt.json').write_bytes(raw)
  d['review']['tests'][0]['receipt_sha256']=hashlib.sha256(raw).hexdigest()
  self.assertFalse(self.op.accept('demo',d)['accepted'])
 def test_gate_policy_existing_cli_and_stale_status(self):
  from adaptive_cli import main
  a=self.gate_prepare();d=self.gate_review(a)
  cfg=self.root.parent/'runtime.json';cfg.write_text(json.dumps(self.cfg))
  data=self.root.parent/'review.json';data.write_text(json.dumps(d))
  stdout=io.StringIO()
  with redirect_stdout(stdout):main(['--config',str(cfg),'--state',str(self.state),'goal_accept','--project','demo','--data',str(data)])
  self.assertEqual(json.loads(stdout.getvalue())['status'],'ACCEPTED')
  self.assertEqual(self.op.get('demo','EXAMPLE-A1')['acceptance']['status'],'ACCEPTED')
  g=Gateway(self.state,self.cfg,adaptive=True);self.assertNotIn('goal_accept',g.tools)
  (self.root/'output.txt').write_text('drift')
  self.assertEqual(self.op.get('demo','EXAMPLE-A1')['acceptance']['status'],'BLOCKED')
 def test_gate_receipt_revision_bound_by_registry_and_checkpoint_blocker(self):
  a=self.gate_prepare();d=self.gate_review(a)
  self.assertTrue(self.op.accept('demo',d)['accepted'])
  self.op.checkpoint('demo',{'task_id':'EXAMPLE-A1','revision':0,'checkpoint':{'phase':'recovery','last_verified':'Known','next_action':'Resume','refs':['spec.md'],'blocker':'Waiting'}})
  self.assertFalse(self.op.get('demo','EXAMPLE-A1')['acceptance']['accepted'])
  with self.assertRaisesRegex(ValueError,'TRUSTED_GATE_REVIEW_REQUIRED'):self.op.accept('demo',d)
  latest=self.gate_review(a,revision=1,cycle='cycle-2')
  result=self.op.accept('demo',latest);self.assertFalse(result['accepted']);self.assertIn('checkpoint_blocked',result['gaps'])
 def test_gate_cycle_reuse_conflict(self):
  a=self.gate_prepare();d=self.gate_review(a)
  self.assertTrue(self.op.accept('demo',d)['accepted'])
  self.assertTrue(self.op.accept('demo',d)['accepted'])  # exact idempotent replay rechecks evidence
  d['review']['criteria'][0]['finding']='New review must have a new cycle'
  with self.assertRaisesRegex(ValueError,'GATE_REVIEW_CYCLE_REUSED'):self.op.accept('demo',d)
if __name__=='__main__':unittest.main()
