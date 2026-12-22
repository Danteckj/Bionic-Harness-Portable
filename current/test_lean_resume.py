import copy,json,tempfile,unittest
from pathlib import Path
from lean_resume import build_handoff, native_base_receipt
from adaptive_runtime import json_text,digest
from completion_guard import ds

class LeanResumeTests(unittest.TestCase):
 def setUp(self):
  self.base={'revision':1,'packet_sha256':'a'*64,'mandatory':{'project_id':'demo','task_id':'T1','goal':'Ship B1','constraints':['Keep permissions'],'criteria':[{'id':'C1','description':'Show worker'}],'requirements':[{'id':'R1','description':'Show worker'}],'files':[{'path':'a.py','sha256':'b'*64}],'last_verified':'Old','next_action':'Start'},'optional':{'files':[{'path':'notes.md','sha256':'c'*64,'excerpt':'Not mandatory'}]}}
  self.cur=copy.deepcopy(self.base);self.cur['revision']=2;self.cur['packet_sha256']='d'*64;self.cur['mandatory']['files'][0]['sha256']='e'*64;self.cur['mandatory']['last_verified']='Done';self.cur['mandatory']['next_action']='Fix';self.cp={'project_id':'demo','task_id':'T1','goal_sha256':'f'*64,'revision':1,'last_verified':'Done','next_action':'Fix','phase':'production','refs':['a.py'],'blocker':None};self.pin={'goal_sha256':'f'*64,'revision':1,'checkpoint_sha256':ds(self.cp),'checkpoint':{'checkpoint':self.cp,'checkpoint_sha256':ds(self.cp)}}
 def test_full_no_history(self):
  p=build_handoff(self.cur,self.pin);self.assertEqual(p['mode'],'FULL');msg=p['message'];self.assertIn('Keep permissions',msg);self.assertNotIn('Not mandatory',msg);self.assertTrue(msg.startswith('H321-TASK:'+'d'*64));self.assertIn('notes.md',msg)
 def test_graphify_handoff_fair_and_compact(self):
  g={'readiness':'FRESH_LISTED_INPUTS','fallback':'Exact paths','freshness':{'a.py':'FRESH'},'navigation':[],'dependencies':[]};self.cur['mandatory']['graphify']=g
  self.cur['graphify_log']={'queries':[{'nodes':[{'path':'a.py','label':'A','line':1,'fresh':True}],'edges':[]},{'nodes':[{'path':'b.py','label':'B','line':2,'fresh':True}],'edges':[]}]}
  d=json.loads(build_handoff(self.cur,self.pin)['message'].split('\n',1)[1]);self.assertEqual(d['mandatory']['graphify']['nodes_path_symbol_line'],[['a.py','A',1],['b.py','B',2]]);self.assertNotIn('freshness',d['mandatory']['graphify']);self.assertEqual(d['mandatory']['criteria'],self.cur['mandatory']['criteria'])
 def test_delta_preserves_pinned_scope(self):
  p=build_handoff(self.cur,self.pin,self.base,base_received=True);self.assertEqual(p['mode'],'DELTA');d=json.loads(p['message'].split('\n',1)[1]);self.assertEqual(d['changes']['files'][0]['sha256'],'e'*64);self.assertNotIn('constraints',d['changes']);self.assertEqual(d['checkpoint']['next_action'],'Fix');self.assertEqual(d['base_packet_sha256'],'a'*64);self.assertNotIn('Not mandatory',p['message'])
 def test_unverified_base_falls_back(self):
  self.assertEqual(build_handoff(self.cur,self.pin,self.base)['mode'],'FULL')
 def test_changed_immutable_rejected(self):
  self.cur['mandatory']['constraints']=['Change model'];self.assertRaises(ValueError,build_handoff,self.cur,self.pin,self.base,True)
 def test_tampered_checkpoint_rejected(self):
  self.cp['next_action']='Wrong';self.assertRaises(ValueError,build_handoff,self.cur,self.pin)
 def test_receipt_requires_exact_full_card(self):
  import sqlite3
  with tempfile.TemporaryDirectory() as t:
   root=Path(t).resolve();project='11111111-1111-4111-8111-111111111111';session='22222222-2222-4222-8222-222222222222';p=root/project/'.internal';p.mkdir(parents=True);db=sqlite3.connect(p/'ng-sessions.sqlite');db.executescript('CREATE TABLE chat_entries(id TEXT,entry_json TEXT,previous_id TEXT); CREATE TABLE sessions(session_id TEXT,committed_head_entry_id TEXT);');db.execute('INSERT INTO sessions VALUES(?,?)',(session,'e1'))
   def set_message(msg):
    db.execute('DELETE FROM chat_entries');db.execute('INSERT INTO chat_entries VALUES(?,?,?)',('e1',json.dumps({'message':{'role':'user','parts':[{'type':'text','text':msg}]}}),None));db.commit()
   msg=build_handoff(self.base,self.pin)['message'];set_message(msg);self.assertTrue(native_base_receipt(project,session,self.base,digest(msg.encode()),root));tampered=json.loads(msg.split('\n',1)[1]);tampered['goal_sha256']='0'*64;set_message(msg.split('\n',1)[0]+'\n'+json_text(tampered));self.assertFalse(native_base_receipt(project,session,self.base,digest(msg.encode()),root));set_message('H321-TASK:'+'a'*64+'\njust a reference');self.assertFalse(native_base_receipt(project,session,self.base,digest(msg.encode()),root));set_message(msg)
   for i in range(19):db.execute('INSERT INTO chat_entries VALUES(?,?,?)',(str(i),json.dumps({'message':{'role':'assistant','parts':[{'type':'text','text':msg}]}}),None))
   db.execute('INSERT INTO chat_entries VALUES(?,?,?)',('duplicate',json.dumps({'message':{'role':'user','parts':[{'type':'text','text':msg}]}}),None));db.commit();self.assertFalse(native_base_receipt(project,session,self.base,digest(msg.encode()),root));db.close()
if __name__=='__main__':unittest.main()
