"""OFFLINE fixtures: native evidence, durable exact claim, pointer replay; no live actions."""
import dataclasses, json, sqlite3, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch, Mock
from adaptive_runtime import digest, json_text
from completion_guard import ds
from stage6_intake import Store
from stage4_resources import Snapshot
from supervisor_live import write_atomic
from supervisor_native_handoff import (RecoveryHandoffs, NativeOperator, unique_marker, exact_native_message,
    reconcile_pointer, recovery_header, get_task, SCOPE, MAX_ENTRY)
from supervisor_recovery import RecoveryManager, RecoveryTask, Observation
from test_supervisor_recovery import Clock, Adapter
from test_host_profile import PROFILE, fixture_live

PROJECT='11111111-1111-4111-8111-111111111111'
OLD='22222222-2222-4222-8222-222222222222'
NEW='33333333-3333-4333-8333-333333333333'
KEY='c'*64

def checkpoint():return {'project_id':'demo','task_id':'T1','goal_sha256':'a'*64,'revision':1,'next_action':'Resume','last_verified':'Known'}
def task():return RecoveryTask('demo','T1',OLD,'a'*64,ds(checkpoint()),'model',1,395520)
def taskfile(rt):return dict(dataclasses.asdict(rt),project_uuid=PROJECT)
def proof(rt,phase='claim',sid=OLD,now=None):
    t=taskfile(rt);return dict({k:t[k] for k in SCOPE},phase=phase,source='DOT_NATIVE_UI',session_id=sid,other_active=0,observed_at=time.time() if now is None else now,session_active=False)
def full(rt):return 'H321-TASK:'+'b'*64+'\n'+json_text({'schema':'harness.lean-handoff/3.2.1','mode':'FULL','packet_sha256':'b'*64,'revision':1,'goal_sha256':rt.goal_sha256,'mandatory':{'project_id':rt.project_id,'task_id':rt.task_id,'goal':'Ship'},'checkpoint':checkpoint(),'optional_files':[]})
def native_fixture(root,session,message):
    p=root/PROJECT/'.internal';p.mkdir(parents=True,exist_ok=True);db=sqlite3.connect(p/'ng-sessions.sqlite');db.executescript('CREATE TABLE chat_entries(id TEXT,entry_json TEXT,previous_id TEXT); CREATE TABLE sessions(session_id TEXT,committed_head_entry_id TEXT);');db.execute('INSERT INTO sessions VALUES(?,?)',(session,'e1'))
    db.execute('INSERT INTO chat_entries VALUES(?,?,?)',('e1',entry(message),None));db.commit();return db

def entry(msg,role='user'):return json.dumps({'message':{'role':role,'parts':[{'type':'text','text':msg}]}})

class EvidenceTests(unittest.TestCase):
    def test_exact_hash_and_oversized_duplicate_fail_closed(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();marker='H32-RECOVER:'+KEY;msg=marker+'\nverified packet'
            db=native_fixture(root,NEW,msg)
            self.assertEqual(exact_native_message(PROJECT,NEW,marker,digest(msg.encode()),root),'e1')
            with self.assertRaisesRegex(ValueError,'NATIVE_HANDOFF_INTEGRITY'):exact_native_message(PROJECT,NEW,marker,digest(b'other'),root)
            db.execute('INSERT INTO chat_entries VALUES(?,?,?)',('oversized',entry(marker+'\n'+('x'*(MAX_ENTRY+1))),None));db.commit()
            with self.assertRaisesRegex(ValueError,'NATIVE_MARKER_CANDIDATE_OVERSIZE'):unique_marker(PROJECT,NEW,marker,root,exact_header=True)
            db.close()
    def test_saturated_marker_search_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();marker='H32-RECOVER:'+KEY;msg=marker+'\npacket';db=native_fixture(root,NEW,msg)
            for i in range(19):db.execute('INSERT INTO chat_entries VALUES(?,?,?)',(str(i),entry(msg,'assistant'),None))
            db.execute('INSERT INTO chat_entries VALUES(?,?,?)',('duplicate',entry(msg),None));db.commit()
            with self.assertRaisesRegex(ValueError,'NATIVE_MARKER_SEARCH_SATURATED'):unique_marker(PROJECT,NEW,marker,root,exact_header=True)
            db.close()
    def test_marker_header_not_quoted_and_not_wrong_session(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();marker='H32-RECOVER:'+KEY;msg='quote\n'+marker;db=native_fixture(root,NEW,msg)
            with self.assertRaisesRegex(ValueError,'NATIVE_MARKER_NOT_UNIQUE'):unique_marker(PROJECT,NEW,marker,root,exact_header=True)
            db.execute('UPDATE chat_entries SET entry_json=? WHERE id=?',(entry(marker+'\npacket'),'e1'));db.commit()
            with self.assertRaisesRegex(ValueError,'NATIVE_SESSION_UNAVAILABLE'):unique_marker(PROJECT,OLD,marker,root,exact_header=True)
            db.close()

class HandoffTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name).resolve();self.state=self.base/'state';Store(self.state);self.rt=task();self.h=RecoveryHandoffs(self.state)
    def test_exact_full_persisted_prior_to_export_and_no_reemit(self):
        r=self.h.prepare(self.rt,KEY,full(self.rt));self.assertEqual(r,self.h.get(self.rt,KEY));self.assertEqual(r['message_sha256'],digest(r['message'].encode()))
        self.assertEqual(r['message'].partition('\n')[0],recovery_header(self.rt,KEY))
        with self.assertRaisesRegex(ValueError,'RECOVERY_HANDOFF_ALREADY_PREPARED_NO_RESEND'):self.h.prepare(self.rt,KEY,full(self.rt))
    def test_changed_goal_and_checkpoint_rejected(self):
        v=json.loads(full(self.rt).split('\n',1)[1]);v['checkpoint']['next_action']='wrong';bad='H321-TASK:'+'b'*64+'\n'+json_text(v)
        with self.assertRaisesRegex(ValueError,'RECOVERY_FULL_SCOPE'):self.h.prepare(self.rt,KEY,bad)
        v=json.loads(full(self.rt).split('\n',1)[1]);v['goal_sha256']='d'*64;bad='H321-TASK:'+'b'*64+'\n'+json_text(v)
        with self.assertRaisesRegex(ValueError,'RECOVERY_FULL_SCOPE'):self.h.prepare(self.rt,KEY,bad)
    def test_native_claim_emits_only_durable_reviewed_full(self):
        op=Mock();op.get.return_value=dict(goal_sha256=self.rt.goal_sha256,checkpoint_sha256=self.rt.checkpoint_sha256,revision=1);op.resume_packet.return_value=dict(mode='FULL',message=full(self.rt),dispatch=False)
        n=NativeOperator(taskfile(self.rt),proof(self.rt),'claim',operator=op,handoffs=self.h)
        safe=Observation(time.time(),'LIVE',True,True,'CONNECTED','model','IDLE',0,395520,0,self.rt.session_id,self.rt.task_id,self.rt.goal_sha256,self.rt.checkpoint_sha256,'FAILED','PEER_KEEPALIVE_TIMEOUT',True)
        with patch.object(n,'observe',return_value=safe):receipt=n.resume(self.rt,KEY)
        self.assertEqual(receipt.result,'UNCERTAIN');self.assertEqual(n.prepared,self.h.get(self.rt,KEY))
        n2=NativeOperator(taskfile(self.rt),proof(self.rt),'claim',operator=op,handoffs=self.h)
        with patch.object(n2,'observe',return_value=safe),self.assertRaisesRegex(ValueError,'RECOVERY_HANDOFF_ALREADY_PREPARED_NO_RESEND'):n2.resume(self.rt,KEY)
        self.assertIsNone(n2.prepared)
    def test_pointer_replay_after_durable_adoption(self):
        clock=Clock();a=Adapter(clock,self.rt);a.model='model';a.link='CONNECTED';a.new_session=NEW
        m=RecoveryManager(self.state,a,allow_recovery=True,mode='MOCK');r=m.tick(self.rt,now=clock);key=r['action']['operation_key']
        h=self.h.prepare(self.rt,key,full(self.rt));clock.advance();r=m.tick(self.rt,now=clock);self.assertEqual(r['status'],'RECOVERED')
        original=taskfile(self.rt);path=self.base/'active.json';write_atomic(path,original)
        nr=self.base/'native';db=native_fixture(nr,NEW,h['message']);db.close()
        p=proof(self.rt,'reconcile',NEW)
        # Simulate crash before the task pointer was written; next tick normal OBSERVED.
        clock.advance();self.assertEqual(m.tick(self.rt,now=clock)['status'],'OBSERVED')
        r=reconcile_pointer(m,path,original,p,h,native_root=nr);self.assertEqual(r['status'],'ADOPTED');self.assertEqual(get_task(path)['session_id'],NEW)
        r=reconcile_pointer(m,path,get_task(path),p,h,native_root=nr);self.assertEqual(r['status'],'ALREADY_ADOPTED')
        self.assertEqual(len(a.calls),1)
    def test_pointer_never_updates_before_adoption_or_on_foreign_change(self):
        clock=Clock();a=Adapter(clock,self.rt);a.model='model';a.link='CONNECTED';a.new_session=NEW;m=RecoveryManager(self.state,a,allow_recovery=True,mode='MOCK')
        r=m.tick(self.rt,now=clock);key=r['action']['operation_key'];h=self.h.prepare(self.rt,key,full(self.rt));original=taskfile(self.rt);path=self.base/'active.json';write_atomic(path,original);nr=self.base/'native';db=native_fixture(nr,NEW,h['message']);db.close();p=proof(self.rt,'reconcile',NEW)
        with self.assertRaisesRegex(ValueError,'NATIVE_ADOPTION_NOT_DURABLE'):reconcile_pointer(m,path,original,p,h,native_root=nr)
        clock.advance();m.tick(self.rt,now=clock);changed=dict(original,expected_model='other-model');write_atomic(path,changed)
        with self.assertRaisesRegex(ValueError,'NATIVE_TASK_CHANGED'):reconcile_pointer(m,path,original,p,h,native_root=nr)
        self.assertEqual(get_task(path),changed)

class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(patch.stopall);patch('supervisor_native_handoff.load_host_profile',return_value=PROFILE).start()
        self.rt=task();self.t=taskfile(self.rt);self.p=proof(self.rt);self.s={'partial_chain':False,'queued_user_turns':0,'pending_tools':0,'head_type':'error','link_error':'PEER_KEEPALIVE_TIMEOUT'}
    def test_disconnected_cached_mac_model_never_substitutes_for_samedi_probe(self):
        n=NativeOperator(self.t,self.p,'claim')
        with patch('supervisor_native_handoff.session_observation',return_value=self.s),patch('supervisor_native_handoff.lms_status',return_value=({'peers':[{'deviceName':'samedi','status':'disconnected'}]},[{'identifier':'model','status':'idle','queued':0,'contextLength':395520}])),patch('supervisor_native_handoff.collect_snapshot',return_value=Snapshot('LIVE',time.time(),problem='SSH_OR_REMOTE_PROBE_FAILED')) as probe,patch('supervisor_native_handoff.bionic_running',return_value=True),patch('supervisor_native_handoff.subprocess.run') as cmd:
            o=n.observe(self.rt);self.assertEqual(probe.call_count,1);self.assertIsNone(o.samedi_online);self.assertIsNone(o.model_id)
            with self.assertRaisesRegex(ValueError,'REJOIN_NOT_SAFE'):n.rejoin(self.rt,KEY)
            cmd.assert_not_called()
    def test_expired_inventory_after_remote_probe_is_unknown_and_no_action(self):
        c=Clock();n=NativeOperator(self.t,proof(self.rt,now=c()),'claim')
        def remote(_profile):
            c.advance(31);return fixture_live(c(),instances=(('k','model','local','idle',0,395520),))
        with patch('supervisor_native_handoff.time.time',side_effect=c),patch('supervisor_native_handoff.session_observation',return_value=self.s),patch('supervisor_native_handoff.lms_status',return_value=({'peers':[{'deviceName':'samedi','status':'disconnected'}]},None)),patch('supervisor_native_handoff.collect_snapshot',side_effect=remote),patch('supervisor_native_handoff.bionic_running',return_value=True),patch('supervisor_native_handoff.subprocess.run') as cmd:
            o=n.observe(self.rt);self.assertFalse(o.session_inventory_verified);self.assertIsNone(o.bionic_online)
            with self.assertRaisesRegex(ValueError,'REJOIN_NOT_SAFE'):n.rejoin(self.rt,KEY)
            cmd.assert_not_called()
    def test_remote_proven_idle_rejoin_pair_mocked(self):
        n=NativeOperator(self.t,self.p,'claim');r=fixture_live(time.time(),instances=(('k','model','local','idle',0,395520),))
        with patch('supervisor_native_handoff.session_observation',return_value=self.s),patch('supervisor_native_handoff.lms_status',return_value=({'peers':[{'deviceName':'samedi','status':'disconnected'}]},None)),patch('supervisor_native_handoff.collect_snapshot',return_value=r) as probe,patch('supervisor_native_handoff.bionic_running',return_value=True),patch('supervisor_native_handoff.subprocess.run') as cmd,patch('supervisor_native_handoff.time.sleep'):
            self.assertEqual(n.rejoin(self.rt,KEY).result,'SUCCEEDED');self.assertEqual(probe.call_count,1)
            self.assertEqual([x.args[0][-2:] for x in cmd.call_args_list],[['link','disable'],['link','enable']])
    def test_reconcile_phase_cannot_issue_any_native_action(self):
        n=NativeOperator(self.t,proof(self.rt,'reconcile',NEW),'reconcile',KEY)
        with patch('supervisor_native_handoff.subprocess.run') as cmd:
            with self.assertRaisesRegex(ValueError,'RECONCILE_IS_READ_ONLY'):n.rejoin(self.rt,KEY)
            with self.assertRaisesRegex(ValueError,'RECONCILE_IS_READ_ONLY'):n.resume(self.rt,KEY)
            cmd.assert_not_called()
    def test_ambiguous_peer_never_rejoins(self):
        n=NativeOperator(self.t,self.p,'claim')
        with patch('supervisor_native_handoff.session_observation',return_value=self.s),patch('supervisor_native_handoff.lms_status',return_value=({'peers':[{'deviceName':'samedi','status':'disconnected'},{'deviceName':'SAMEDI','status':'connected'}]},None)),patch('supervisor_native_handoff.collect_snapshot') as probe,patch('supervisor_native_handoff.bionic_running',return_value=True),patch('supervisor_native_handoff.subprocess.run') as cmd:
            o=n.observe(self.rt);self.assertEqual(o.link_state,'UNKNOWN');probe.assert_not_called()
            with self.assertRaisesRegex(ValueError,'REJOIN_NOT_SAFE'):n.rejoin(self.rt,KEY)
            cmd.assert_not_called()

if __name__=='__main__':unittest.main()
