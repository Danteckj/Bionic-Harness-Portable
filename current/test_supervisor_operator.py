import json,tempfile,unittest,copy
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
if __name__=='__main__':unittest.main()
