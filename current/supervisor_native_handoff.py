"""Trusted local boundary from Project Supervisor to Bionic's documented native UI.
No database writes to Bionic or UI scripting. A durable recovery claim and exact
reviewed FULL message are stored in the installed Harness registry BEFORE Dot
sends one native message. Reconcile checks SHA and unique committed ancestry.
The unattended monitor never claims UI actions without native inventory proof.
"""
from pathlib import Path
import argparse, json, os, sqlite3, time, subprocess, stat, re
from supervisor_live import SESSION_ROOT, session_observation, lms_status, bionic_running, valid_uuid, write_atomic
from supervisor_recovery import RecoveryTask, RecoveryManager, Observation, ActionReceipt
from stage4_resources import collect_snapshot, Snapshot, TTL, load_host_profile, matching_link_peer, verified_worker
from supervisor_operator import SupervisorOperator
from stage6_gateway import load_cfg
from stage6_intake import Store
from adaptive_runtime import digest
from completion_guard import hx

INVENTORY_TTL=30
MAX_ENTRY=1_048_576
MAX_NATIVE_HANDOFF=17000
SCOPE=('project_id','project_uuid','task_id','goal_sha256','checkpoint_sha256','checkpoint_revision')
TASK_FIELDS=('project_id','task_id','session_id','goal_sha256','checkpoint_sha256','expected_model','checkpoint_revision','expected_context')


def require(c,r):
    if not c:raise ValueError(r)


def get_task(path):
    p=Path(path).absolute();require(p.resolve()==p and p.is_file(),'UNSAFE_NATIVE_TASK')
    st=p.stat();require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and not st.st_mode&0o077 and st.st_size<=65536,'UNSAFE_NATIVE_TASK')
    t=json.loads(p.read_text());valid_uuid(t['project_uuid']);valid_uuid(t['session_id']);RecoveryTask(**{k:t[k] for k in TASK_FIELDS});return t


def confirm_inventory(path,t,phase):
    p=Path(path).absolute();st=p.stat();require(p.resolve()==p and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_mode&0o077 and st.st_uid==os.getuid() and st.st_size<=8192,'UNSAFE_NATIVE_INVENTORY')
    x=json.loads(p.read_text());require(x.get('source')=='DOT_NATIVE_UI' and all(x.get(k)==t[k] for k in SCOPE) and x.get('phase')==phase and type(x.get('other_active')) is int and x['other_active']==0,'NATIVE_INVENTORY_UNVERIFIED')
    require(type(x.get('observed_at')) in (int,float) and 0<=time.time()-x['observed_at']<=INVENTORY_TTL,'NATIVE_INVENTORY_STALE');valid_uuid(x['session_id']);return x


def _with_native_db(project_uuid,base):
    valid_uuid(project_uuid);p=Path(base)/project_uuid/'.internal/ng-sessions.sqlite';require(p.resolve()==p.absolute() and p.is_file(),'NATIVE_DB_UNAVAILABLE')
    db=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=1)
    try:
        db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
        return db
    except BaseException:db.close();raise


def _marker_entry(db,session_id,marker,exact_header):
    # Inspect candidate size first; filtering oversized entries would conceal a
    # duplicate committed marker. The bounded search must not truncate candidates.
    candidates=db.execute('SELECT id,length(entry_json) FROM chat_entries WHERE entry_json LIKE ? LIMIT 20',('%'+marker+'%',)).fetchall()
    require(len(candidates)<20,'NATIVE_MARKER_SEARCH_SATURATED')
    require(all(type(n) is int and 0<=n<=MAX_ENTRY for _,n in candidates),'NATIVE_MARKER_CANDIDATE_OVERSIZE')
    matches=[]
    for id_,_ in candidates:
        row=db.execute('SELECT entry_json FROM chat_entries WHERE id=? AND length(entry_json)<=?',(id_,MAX_ENTRY)).fetchone();require(row is not None,'NATIVE_MARKER_ENTRY_CHANGED')
        e=json.loads(row[0]);m=e.get('message')
        if not isinstance(m,dict) or m.get('role')!='user':continue
        hits=[str(x.get('text','')) for x in m.get('parts',[]) if type(x) is dict and x.get('type')=='text' and (str(x.get('text','')).partition('\n')[0]==marker if exact_header else marker in str(x.get('text','')))]
        # Multiple matching text parts in one entry are ambiguous too.
        matches.extend((id_,text) for text in hits)
    require(len(matches)==1,'NATIVE_MARKER_NOT_UNIQUE')
    h=db.execute('SELECT committed_head_entry_id FROM sessions WHERE session_id=?',(session_id,)).fetchone();require(h is not None,'NATIVE_SESSION_UNAVAILABLE');q=h[0];seen=set()
    for _ in range(256):
        if q==matches[0][0]:return matches[0]
        if q is None or q in seen:break
        seen.add(q);r=db.execute('SELECT previous_id FROM chat_entries WHERE id=?',(q,)).fetchone()
        if not r:break
        q=r[0]
    raise ValueError('NATIVE_MARKER_WRONG_SESSION')


def unique_marker(project_uuid,session_id,marker,base=SESSION_ROOT,*,exact_header=False):
    valid_uuid(session_id);db=_with_native_db(project_uuid,base)
    try:return _marker_entry(db,session_id,marker,exact_header)[0]
    finally:db.close()


def exact_native_message(project_uuid,session_id,marker,expected_sha256,base=SESSION_ROOT):
    """One read transaction proves unique first-line marker AND exact message bytes."""
    valid_uuid(session_id);require(hx(expected_sha256),'INVALID_MESSAGE_SHA');db=_with_native_db(project_uuid,base)
    try:
        ref,text=_marker_entry(db,session_id,marker,True)
        require(digest(text.encode('utf-8'))==expected_sha256,'NATIVE_HANDOFF_INTEGRITY')
        return ref
    finally:db.close()


def recovery_header(rt,key):
    require(hx(key),'INVALID_RECOVERY_KEY')
    return 'H32-RECOVER:'+key+' TASK:'+rt.task_id+' GOAL:'+rt.goal_sha256+' CHECKPOINT:'+rt.checkpoint_sha256


class RecoveryHandoffs:
    """Exact approved payloads in installed intake registry; no new DB/server.
    A prepared message is exported only to the initial trusted claim invocation.
    If that invocation dies before delivery, fail closed: do not re-emit on retry.
    """
    def __init__(self,state):
        self.store=Store(state,create=False)
        with self.store.conn(write=True) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS h321_recovery_handoffs(
                project TEXT NOT NULL,task TEXT NOT NULL,operation_key TEXT NOT NULL,
                source_session TEXT NOT NULL,goal_sha TEXT NOT NULL,checkpoint_sha TEXT NOT NULL,
                checkpoint_revision INTEGER NOT NULL,message_sha TEXT NOT NULL,message TEXT NOT NULL,
                created REAL NOT NULL,PRIMARY KEY(project,task,operation_key))''')

    def _checked(self,row,rt,key):
        require(row is not None,'RECOVERY_HANDOFF_UNAVAILABLE')
        require(row['project']==rt.project_id and row['task']==rt.task_id and row['operation_key']==key and row['goal_sha']==rt.goal_sha256
                and row['checkpoint_sha']==rt.checkpoint_sha256 and row['checkpoint_revision']==rt.checkpoint_revision,'RECOVERY_HANDOFF_SCOPE')
        msg=row['message'];require(type(msg) is str and len(msg.encode('utf-8'))<=MAX_NATIVE_HANDOFF and digest(msg.encode('utf-8'))==row['message_sha'] and msg.partition('\n')[0]==recovery_header(rt,key),'RECOVERY_HANDOFF_INTEGRITY')
        return dict(operation_key=key,source_session=row['source_session'],message_sha256=row['message_sha'],message=msg,goal_sha256=row['goal_sha'],checkpoint_sha256=row['checkpoint_sha'])

    def prepare(self,rt,key,full_message):
        """Persist canonical reviewed FULL handoff, before any native send is possible."""
        require(type(full_message) is str and full_message.startswith('H321-TASK:'),'RECOVERY_FULL_REQUIRED')
        line,sep,body=full_message.partition('\n');require(sep and hx(line.removeprefix('H321-TASK:')),'RECOVERY_FULL_REQUIRED')
        v=json.loads(body);cp=v.get('checkpoint') or {};m=v.get('mandatory') or {}
        from completion_guard import ds
        require(v.get('schema')=='harness.lean-handoff/3.2.1' and v.get('mode')=='FULL' and v.get('packet_sha256')==line.removeprefix('H321-TASK:')
                and v.get('goal_sha256')==rt.goal_sha256 and m.get('project_id')==rt.project_id and m.get('task_id')==rt.task_id
                and cp.get('goal_sha256')==rt.goal_sha256 and cp.get('project_id')==rt.project_id and cp.get('task_id')==rt.task_id and cp.get('revision')==rt.checkpoint_revision and ds(cp)==rt.checkpoint_sha256,'RECOVERY_FULL_SCOPE')
        msg=recovery_header(rt,key)+'\n'+full_message;require(len(msg.encode('utf-8'))<=MAX_NATIVE_HANDOFF,'RECOVERY_HANDOFF_TOO_LARGE');ms=digest(msg.encode('utf-8'))
        with self.store.conn(write=True) as db:
            # Refuse any attempt to prepare a second payload for an existing claim.
            old=db.execute('SELECT * FROM h321_recovery_handoffs WHERE project=? AND task=? AND operation_key=?',(rt.project_id,rt.task_id,key)).fetchone()
            require(old is None,'RECOVERY_HANDOFF_ALREADY_PREPARED_NO_RESEND')
            db.execute('INSERT INTO h321_recovery_handoffs VALUES(?,?,?,?,?,?,?,?,?,?)',(rt.project_id,rt.task_id,key,rt.session_id,rt.goal_sha256,rt.checkpoint_sha256,rt.checkpoint_revision,ms,msg,time.time()))
            return self._checked(db.execute('SELECT * FROM h321_recovery_handoffs WHERE project=? AND task=? AND operation_key=?',(rt.project_id,rt.task_id,key)).fetchone(),rt,key)

    def get(self,rt,key):
        require(hx(key),'INVALID_RECOVERY_KEY')
        with self.store.conn() as db:return self._checked(db.execute('SELECT * FROM h321_recovery_handoffs WHERE project=? AND task=? AND operation_key=?',(rt.project_id,rt.task_id,key)).fetchone(),rt,key)


class NativeOperator:
    def __init__(self,t,proof,phase,marker=None,*,operator=None,handoffs=None,inventory_path=None,native_root=SESSION_ROOT):
        self.t=t;self.proof=proof;self.phase=phase;self.marker=marker;self.operator=operator;self.handoffs=handoffs
        self.inventory_path=inventory_path;self.native_root=native_root;self.prepared=None

    def _fresh(self,rt):
        p=self.proof
        try:
            ok=(type(p.get('observed_at')) in (int,float) and 0<=time.time()-p['observed_at']<=INVENTORY_TTL
                and p.get('source')=='DOT_NATIVE_UI' and p.get('phase')==self.phase and type(p.get('other_active')) is int and p['other_active']==0
                and all(p.get(k)==self.t[k] for k in SCOPE) and all(getattr(rt,k)==self.t[k] for k in ('project_id','task_id','goal_sha256','checkpoint_sha256','checkpoint_revision')))
            if self.inventory_path is not None:ok=ok and confirm_inventory(self.inventory_path,self.t,self.phase)==p
            return bool(ok)
        except (OSError,ValueError,TypeError,KeyError):return False

    def _worker(self,profile):
        try:r=collect_snapshot(profile)
        except Exception:return None
        if not (verified_worker(r,profile) and 0<=time.time()-r.observed<=TTL):return None
        ins=r.instances or ()
        if len(ins)!=1 or ins[0][2]!='local':return None
        _,i,_,st,q,c=ins[0];return {'identifier':i,'status':st,'queued':q,'contextLength':c,'_observed_at':r.observed}

    def observe(self,rt):
        if not self._fresh(rt):return Observation(time.time(),'LIVE')
        sid=self.proof['session_id'];o=session_observation(self.t['project_uuid'],sid,self.native_root);link,models=lms_status();peers=(link or {}).get('peers',[])
        profile=load_host_profile();peer=matching_link_peer(peers,profile)
        ls='CONNECTED' if peer and peer.get('status')=='connected' else 'DISCONNECTED' if peer and peer.get('status')=='disconnected' else 'UNKNOWN'
        mac_model=next((x for x in models if isinstance(x,dict) and x.get('identifier')==rt.expected_model),None) if isinstance(models,list) and len(models)==1 else None
        # A stale cached Mac instance never proves SAMEDI is online. On disconnect
        # ALWAYS read the real remote host and exact local model. On connected
        # claims also cross-check the actual remote before a native resume claim.
        remote=self._worker(profile) if ls in ('DISCONNECTED','CONNECTED') else None
        m=remote if remote and remote.get('identifier')==rt.expected_model else None
        if m and ls=='DISCONNECTED' and isinstance(models,list) and models:
            # A contradictory cached queue/model (or other Mac instance) blocks.
            if mac_model is None or any(mac_model.get(k)!=m.get(k) for k in ('identifier','status','queued','contextLength')):m=None
        elif m and ls=='CONNECTED':
            if mac_model is None or any(mac_model.get(k)!=m.get(k) for k in ('identifier','status','queued','contextLength')):m=None
        mode='IDLE' if m and m.get('status')=='idle' else 'BUSY' if m and m.get('status') in ('generating','processingPrompt') else 'UNKNOWN'
        terminal_safe=not o['partial_chain'] and o['queued_user_turns']==0 and o['pending_tools']==0
        ss='FAILED' if terminal_safe and o['head_type']=='error' else 'STOPPED' if terminal_safe and o['head_type']=='interrupted' else 'ACTIVE' if mode=='BUSY' and self.proof.get('session_active') is True else 'UNKNOWN';ref=None
        if self.phase=='reconcile' and self.marker:
            require(self.handoffs is not None,'RECOVERY_HANDOFF_UNAVAILABLE');h=self.handoffs.get(rt,self.marker)
            require(h['source_session']!=sid,'NATIVE_REPLACEMENT_MUST_BE_DISTINCT')
            ref=exact_native_message(self.t['project_uuid'],sid,recovery_header(rt,self.marker),h['message_sha256'],self.native_root)
        running=bionic_running()
        # The DB/CLI/SSH/marker probes may have consumed the original proof TTL.
        if not self._fresh(rt) or (remote and not 0<=time.time()-remote['_observed_at']<=TTL):return Observation(time.time(),'LIVE')
        return Observation(time.time(),'LIVE',bionic_online=running,samedi_online=True if remote else None,link_state=ls,
                model_id=m.get('identifier') if m else None,model_state=mode,model_queued=m.get('queued') if m else None,model_context=m.get('contextLength') if m else None,
                session_id=sid,task_id=rt.task_id,goal_sha256=rt.goal_sha256,checkpoint_sha256=rt.checkpoint_sha256,session_state=ss,link_error=o.get('link_error','UNKNOWN'),other_active=0,session_inventory_verified=True,recovery_operation_key=self.marker if ref else None,native_reference=ref)

    def rejoin(self,rt,key):
        # Only manager's safety gate and a fresh UI proof allow actual rejoin.
        require(self.phase=='claim','RECONCILE_IS_READ_ONLY');o=self.observe(rt);require(self._fresh(rt) and o.link_state=='DISCONNECTED' and o.bionic_online is True and o.samedi_online is True and o.matches(rt) and o.session_inventory_verified and o.other_active==0 and o.model_id==rt.expected_model and o.model_state=='IDLE' and o.model_queued==0 and (rt.expected_context is None or o.model_context==rt.expected_context) and o.session_state in ('FAILED','STOPPED'),'REJOIN_NOT_SAFE')
        lms=str(Path.home()/'.lmstudio/bin/lms')
        try:
            subprocess.run([lms,'link','disable'],check=True,capture_output=True,timeout=10)
        except (OSError,subprocess.SubprocessError):return ActionReceipt(key,'UNCERTAIN')
        # Disable completed; attempt exactly one paired enable even if the wait is
        # interrupted. It is restoration, not a second independent rejoin.
        enabled=False
        try:time.sleep(2)
        finally:
            try:
                subprocess.run([lms,'link','enable'],check=True,capture_output=True,timeout=20);enabled=True
            except (OSError,subprocess.SubprocessError):pass
        return ActionReceipt(key,'SUCCEEDED' if enabled else 'UNCERTAIN')

    def resume(self,rt,key):
        # No undocumented UI endpoint. Claim is durable before Dot's native send.
        # Persist only a reviewed FULL payload from the pinned task and checkpoint.
        # UNCERTAIN is deliberate: no duplicate until independently observed marker.
        require(self.phase=='claim','RECONCILE_IS_READ_ONLY');require(self.operator is not None and self.handoffs is not None,'NATIVE_HANDOFF_NOT_CONFIGURED')
        o=self.observe(rt);require(self._fresh(rt) and o.link_state=='CONNECTED' and o.bionic_online is True and o.samedi_online is True and o.matches(rt) and o.session_inventory_verified and o.other_active==0 and o.model_id==rt.expected_model and o.model_state=='IDLE' and o.model_queued==0 and (rt.expected_context is None or o.model_context==rt.expected_context) and o.session_state in ('FAILED','STOPPED'),'RESUME_NOT_SAFE')
        pin=self.operator.get(rt.project_id,rt.task_id);require(pin['goal_sha256']==rt.goal_sha256 and pin['checkpoint_sha256']==rt.checkpoint_sha256 and pin['revision']==rt.checkpoint_revision,'NATIVE_TASK_PIN_MISMATCH')
        full=self.operator.resume_packet(rt.project_id,{'task_id':rt.task_id});require(full.get('mode')=='FULL' and full.get('dispatch') is False,'RECOVERY_FULL_REQUIRED')
        require(self._fresh(rt),'NATIVE_INVENTORY_STALE')
        self.prepared=self.handoffs.prepare(rt,key,full['message'])
        # If proof aged during persistence, do not export an actionable native send.
        if not self._fresh(rt):self.prepared=None
        return ActionReceipt(key,'UNCERTAIN')


def reconcile_pointer(manager,path,original,proof,handoff,*,native_root=SESSION_ROOT):
    """Retryable after crash between native adoption and exported task-pointer update.
    The durable RecoveryManager adoption is authoritative, not the current tick's
    status label. All Supervisor pointer writers must cooperate with this flock.
    """
    target=proof['session_id'];rt=RecoveryTask(**{k:original[k] for k in TASK_FIELDS});key=handoff['operation_key']
    require(handoff['source_session']!=target and handoff['goal_sha256']==rt.goal_sha256 and handoff['checkpoint_sha256']==rt.checkpoint_sha256,'NATIVE_HANDOFF_SCOPE')
    # A previous RECOVERED receipt remains valid after a normal OBSERVED tick.
    fd=manager._open_lock()
    try:
        status=manager.status(rt.project_id,rt.task_id);adopted=(status or {}).get('task') or {}
        require(adopted.get('session_id')==target and all(adopted.get(k)==getattr(rt,k) for k in ('project_id','task_id','goal_sha256','checkpoint_sha256','checkpoint_revision','expected_model','expected_context')) and not status.get('incident_id') and not status.get('action'),'NATIVE_ADOPTION_NOT_DURABLE')
        ref=exact_native_message(original['project_uuid'],target,recovery_header(rt,key),handoff['message_sha256'],native_root)
        current=get_task(path);expected=dict(original,session_id=target)
        if current==expected:return {'status':'ALREADY_ADOPTED','session_id':target,'native_reference':ref}
        require(current==original and current['session_id']==handoff['source_session'],'NATIVE_TASK_CHANGED')
        write_atomic(path,expected)
        require(get_task(path)==expected,'NATIVE_TASK_WRITE_NOT_VERIFIED')
        return {'status':'ADOPTED','session_id':target,'native_reference':ref}
    finally:os.close(fd)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',type=Path,required=True);p.add_argument('--state',type=Path,required=True);p.add_argument('--task',type=Path,required=True);p.add_argument('--inventory',type=Path,required=True);p.add_argument('action',choices=['claim','reconcile']);p.add_argument('--marker');a=p.parse_args(argv)
    t=get_task(a.task);op=SupervisorOperator(a.state,load_cfg(a.config));g=op.get(t['project_id'],t['task_id']);require(g['goal_sha256']==t['goal_sha256'] and g['checkpoint_sha256']==t['checkpoint_sha256'] and g['revision']==t['checkpoint_revision'],'NATIVE_TASK_PIN_MISMATCH')
    proof=confirm_inventory(a.inventory,t,a.action);rt=RecoveryTask(**{k:t[k] for k in TASK_FIELDS});handoffs=RecoveryHandoffs(a.state);handoff=None
    if a.action=='claim':require(proof['session_id']==t['session_id'] and a.marker is None,'NATIVE_INVENTORY_SESSION_MISMATCH')
    else:
        require(hx(a.marker),'INVALID_RECOVERY_KEY');handoff=handoffs.get(rt,a.marker)
        require(proof['session_id']!=handoff['source_session'] and t['session_id'] in (handoff['source_session'],proof['session_id']),'NATIVE_INVENTORY_SESSION_MISMATCH')
    native=NativeOperator(t,proof,a.action,a.marker,operator=op,handoffs=handoffs,inventory_path=a.inventory)
    m=RecoveryManager(a.state,native,allow_recovery=(a.action=='claim'),mode='LIVE');v=m.tick(rt,force=True)
    # Dashboard metadata never contains the actual trusted message body.
    write_atomic(a.state/'supervisor-recovery-latest.json',v)
    if a.action=='reconcile':
        durable=m.status(rt.project_id,rt.task_id) or {};adopted=durable.get('task') or {}
        if adopted.get('session_id')==proof['session_id'] and not durable.get('incident_id') and not durable.get('action'):
            v=dict(v,pointer=reconcile_pointer(m,a.task,t,proof,handoff))
    elif native.prepared is not None:
        # Initial call only. Recovery claim already durable; Dot must perform one
        # supported native UI send after checking the inventory again. A repeated
        # CLI claim will return VERIFY_PRIOR_ACTION_NO_RESUBMIT, no message.
        v=dict(v,native_handoff={**native.prepared,'native_send_required':True,'dispatch':False,'inventory_observed_at':proof['observed_at'],'inventory_expires_at':proof['observed_at']+INVENTORY_TTL,'recheck_inventory_before_native_send':True})
    print(json.dumps(v,ensure_ascii=False))


if __name__=='__main__':main()
