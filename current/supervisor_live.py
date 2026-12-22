"""Project Supervisor 3.2: bounded, read-only native telemetry; no UI automation or dispatch.
Reuses Stage 4 resource probes and the shared session analyzer. Project and session IDs
are explicit operator inputs, never a request from Bionic. The dashboard snapshot is
atomic; no prompt, reasoning, tool contents, credentials, or raw provider response.
"""
from __future__ import annotations
import argparse, datetime as dt, hashlib, json, os, re, sqlite3, stat, subprocess, sys, tempfile, time, uuid
from pathlib import Path
from typing import Optional
from adaptive_runtime import Adaptive, safe_rel
from stage6_gateway import load_cfg
from stage4_resources import collect_snapshot, load_host_profile, matching_link_peer, verified_worker_dict

ROOT=Path(__file__).resolve().parent
SHARED=ROOT.parent/'shared'
sys.path.insert(0,str(SHARED))
from session_analytics import classify, hash_obj
from portable_dashboard import DEFAULT_ROOT as DASHBOARD_ROOT, PROGRESS_REL, evidence_dirs, read_file as dashboard_read, publish as publish_static
DASHBOARD=DASHBOARD_ROOT/PROGRESS_REL
SESSION_ROOT=Path.home()/'.lmstudio/apps/bionic/projects'
CAP=256
MAX_ENTRY=1_048_576
USEFUL={'read_file_lines','read_file_chars','search_file_line','edit_file_tool','write_file','apply_patch','shell_command','call_mcp_tool','find_files','list_dir'}
WRITE={'edit_file_tool','write_file','apply_patch','create_file','replace_file'}

def valid_uuid(s):
    if not isinstance(s,str) or str(uuid.UUID(s))!=s:raise ValueError('INVALID_SESSION_ID')
    return s

def tsecs(t):
    return t/1000 if type(t) is int and 0<t<4_102_444_800_000 else None

def session_observation(project_uuid,session_id,base=SESSION_ROOT):
    project_uuid=valid_uuid(project_uuid);session_id=valid_uuid(session_id)
    p=Path(base)/project_uuid/'.internal/ng-sessions.sqlite'
    if p.resolve()!=p.absolute() or not p.is_file():raise ValueError('NATIVE_SESSION_DB_UNAVAILABLE')
    with sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=1) as db:
        db.execute('PRAGMA query_only=ON')
        row=db.execute('SELECT committed_head_entry_id,session_json FROM sessions WHERE session_id=? AND length(session_json)<=?',(session_id,MAX_ENTRY)).fetchone()
        if not row:raise ValueError('NATIVE_SESSION_UNAVAILABLE')
        meta=json.loads(row[1]);head=row[0];chain=[];seen=set()
        for _ in range(CAP):
            if not head:break
            if head in seen:raise ValueError('NATIVE_CHAIN_CYCLE')
            seen.add(head)
            r=db.execute('SELECT previous_id, CASE WHEN length(entry_json)<=? THEN entry_json END FROM chat_entries WHERE id=?',(MAX_ENTRY,head)).fetchone()
            if not r or r[1] is None:break
            chain.append(json.loads(r[1]));head=r[0]
    chain.reverse(); pending={}; recent_fail=set();failures=0; last=None;kind=None;first_code=None; first_tool=None;first_tool_request=None;first_native_estimate=None;start=None;calls=0;changed=set();graph=0;latest_user=None;last_error=None; repeated=0; fingerprints=set()
    for e in chain:
        t=tsecs(e.get('createdTimestamp'));m=e.get('message') or {};m=m if isinstance(m,dict) else {};role=m.get('role');ctx=e.get('context') or {}
        if first_native_estimate is None and isinstance(ctx,dict) and type(ctx.get('total')) is int and ctx['total']>=0:first_native_estimate=ctx['total']
        if role=='user' and t:
            if start is None:start=t
            latest_user=t
        if e.get('type')=='error':last_error=t or last_error
        for x in m.get('parts',[]):
            k=x.get('type'); cid=x.get('uniqueToolCallId')
            if k=='toolCallRequest':
                name=x.get('name','unknown');args=x.get('parameters') or {};path=args.get('path') if isinstance(args,dict) else None
                try:path="/".join(safe_rel(path)) if path else None
                except (ValueError,TypeError):path=None
                fp=hash_obj([name,args]);calls+=1
                if fp in fingerprints:repeated+=1
                fingerprints.add(fp)
                if 'graphify' in name.lower() or (isinstance(args,dict) and 'graphify' in str(args.get('command','')).lower()):graph+=1
                if cid:pending[cid]=(name,path,fp,t)
            elif k=='toolCallResult' and cid in pending:
                name,path,fp,call_at=pending.pop(cid)
                code=classify(x.get('result'),name)
                if code=='error':
                    if fp in recent_fail:failures+=1
                    recent_fail.add(fp);continue
                if code!='success':continue
                if name in USEFUL and t:
                    last=t;kind='TOOL_RESULT';recent_fail.clear();failures=0
                    if first_tool is None:first_tool=t;first_tool_request=call_at
                    if path and path.startswith(('app/','src/','source/','Assets/')):
                        if first_code is None:first_code=t
                    if name in WRITE and path:changed.add(str(path));kind='CODE_CHANGE'
    estimate=meta.get('contextEstimation',{}).get('total')
    if type(estimate)is not int or estimate<0:estimate=None
    # The committed head alone does not prove inference is active; use lms instance state separately.
    typ=chain[-1].get('type') if chain else None
    error_code='NONE'
    if typ=='error':
        message=str(chain[-1].get('message',''))
        error_code='PEER_KEEPALIVE_TIMEOUT' if 'peer_keepalive_timeout' in message.lower() else 'NETWORK_CONNECTION_FAILED' if 'network connection failed' in message.lower() else 'UNKNOWN'
    queued=meta.get('queuedUserTurns') or []
    return dict(session_id=session_id,head_id=chain[-1].get('id') if chain else None,head_type=typ,
      context_estimated=estimate,last_useful_at=last,last_useful_kind=kind,pending_tools=len(pending),
      matching_errors_since_progress=failures,changed_files=sorted(changed),queued_user_turns=len(queued),
      first_tool_at=first_tool,first_tool_requested_at=first_tool_request,first_context_estimate=first_native_estimate,first_code_at=first_code,started_at=start,latest_user_at=latest_user,
      tool_calls=calls,repeated_calls=repeated,graphify_calls=graph,partial_chain=bool(head),last_error_at=last_error,link_error=error_code)

def run_json(args,timeout=5):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=True)
        if len(p.stdout)>1_048_576:return None
        return json.loads(p.stdout)
    except (OSError,ValueError,subprocess.SubprocessError):return None

def bionic_running():
    try:
        r=subprocess.run(["/bin/ps","-axo","comm="],capture_output=True,text=True,timeout=2,check=True)
        return any(x.strip().endswith("/Bionic.app/Contents/MacOS/Bionic") for x in r.stdout.splitlines())
    except (OSError,subprocess.SubprocessError):return None

def lms_status(lms=None):
    lms=str(lms or Path.home()/'.lmstudio/bin/lms')
    # CLI calls only when the installed executable already exists; no model load.
    if not Path(lms).is_file() or bionic_running() is not True:return None,None
    return run_json([lms,'link','status','--json']),run_json([lms,'ps','--json'])

def safe_relpaths(root,paths):
    out=[]
    for raw in paths:
        try:
            rel="/".join(safe_rel(raw)); p=root/rel
            if p.resolve()==p.absolute() and p.is_file():out.append((str(rel),p.stat().st_mtime))
        except (ValueError,OSError,TypeError):continue
    return out

def write_atomic(out,data):
    out=Path(out).absolute();out.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if out.parent.resolve()!=out.parent or out.is_symlink():raise ValueError('UNSAFE_PROMOTION_PATH')
    fd,tmp=tempfile.mkstemp(prefix='.progress-',dir=out.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:json.dump(data,f,ensure_ascii=False,allow_nan=False);f.flush();os.fsync(f.fileno())
        os.replace(tmp,out)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def make_progress(task,obs,link,instances,resources,root,expected_paths=(),now=None,mac_running=None,profile=None):
    now=time.time() if now is None else now
    peers=link.get('peers',[]) if isinstance(link,dict) else []
    peer=matching_link_peer(peers,profile)
    sam=('CONNECTED' if peer and peer.get('status')=='connected' else 'DISCONNECTED' if peer and peer.get('status')=='disconnected' else 'UNKNOWN')
    model=next((x for x in instances if isinstance(x,dict) and x.get('identifier')==task['expected_model']),None) if isinstance(instances,list) else None
    st={'processingPrompt':'PROCESSING_PROMPT','generating':'GENERATING','idle':'IDLE'}.get(model.get('status') if model else None,'UNKNOWN')
    r=resources or {}; paths=set(obs.get('changed_files',[]));start=obs.get('started_at'); last=obs.get('last_useful_at'); kind=obs.get('last_useful_kind')
    for path,t in safe_relpaths(root,expected_paths):
        if start is not None and start<=t<=now+1:
            paths.add(path)
            if last is None or t>last:last=t;kind='CODE_CHANGE'
    # No claim of successful tests without an independently verified receipt.
    speed=None
    if model:
        for k in ('tokensPerSecond','generationTokensPerSecond'):
            if type(model.get(k)) in (int,float) and 0<=model[k]<1e5:speed=model[k];break
    err='LM_LINK_DISCONNECTED' if sam=='DISCONNECTED' else None
    if not err and obs.get('head_type')=='error':err='BIONIC_SESSION_ERROR'
    return dict(schema='harness.progress.v1',observed_at=now,source='LIVE',task_id=task['task_id'],executor='Bionic Mac',session_id=task['session_id'],
      last_useful_at=last,last_useful_kind=kind,context={'estimated_tokens':obs.get('context_estimated'),'engine_tokens':None,'window_tokens':model.get('contextLength') if model else None},
      generation={'tokens_per_second':speed,'state':st},activity={'pending_tools':obs.get('pending_tools'),'matching_errors_since_progress':obs.get('matching_errors_since_progress')},changed_files=sorted(paths),tests=[],
      resources={k:r.get(k) for k in ('ram_total_mib','ram_free_mib','vram_total_mib','vram_free_mib')},
      connection={'mac_bionic':'CONNECTED' if mac_running is True else 'DISCONNECTED' if mac_running is False else 'UNKNOWN','samedi':'CONNECTED' if verified_worker_dict(r,profile) else 'UNKNOWN','lm_link':sam},blocker_code=err)

def observe(task,root,paths,output=DASHBOARD,resource_probe=True):
    obs=session_observation(task['project_uuid'],task['session_id']);link,instances=lms_status()
    profile=load_host_profile()
    r=collect_snapshot(profile).as_dict() if resource_probe else {}
    running=bionic_running();result=make_progress(task,obs,link,instances,r,root,paths,mac_running=running,profile=profile)
    obs['model_snapshot']=next((x for x in instances if isinstance(x,dict) and x.get('identifier')==task['expected_model']),None) if isinstance(instances,list) else None
    obs['samedi_live']=verified_worker_dict(r,profile)
    write_atomic(output,result);return result,obs

def recovery_poll(state,task,report,obs):
    """Use RecoveryManager on every tick; no unsafely inferred session inventory.
    The native UI control adapter is supplied by the supervising Dot at a safe
    boundary. This read-only poll keeps live observations and deduplicated state.
    """
    from supervisor_recovery import RecoveryManager,RecoveryTask,Observation
    from supervisor_operator import SupervisorOperator
    rt=RecoveryTask(**{k:task[k] for k in ('project_id','task_id','session_id','goal_sha256','checkpoint_sha256','expected_model','checkpoint_revision','expected_context')})
    model=obs.get('model_snapshot') or {};state_name=report['generation']['state']
    session_state='FAILED' if obs.get('head_type')=='error' else 'STOPPED' if obs.get('head_type')=='interrupted' else 'ACTIVE' if state_name in ('GENERATING','PROCESSING_PROMPT') else 'UNKNOWN'
    ov=Observation(time.time(),'LIVE',bionic_online=True if report['connection']['mac_bionic']=='CONNECTED' else False if report['connection']['mac_bionic']=='DISCONNECTED' else None,
      samedi_online=True if obs.get('samedi_live') else None,link_state=report['connection']['lm_link'],model_id=model.get('identifier'),model_state='IDLE' if state_name=='IDLE' else 'BUSY' if state_name in ('GENERATING','PROCESSING_PROMPT') else 'UNKNOWN',model_queued=model.get('queued'),model_context=model.get('contextLength'),
      session_id=task['session_id'],task_id=task['task_id'],goal_sha256=task['goal_sha256'],checkpoint_sha256=task['checkpoint_sha256'],session_state=session_state,link_error=obs.get('link_error','UNKNOWN'),other_active=None,session_inventory_verified=False)
    class ReadOnly:
        def observe(self,unused):return ov
    mgr=RecoveryManager(state,ReadOnly(),allow_recovery=False,interval=30,mode='LIVE')
    result=mgr.tick(rt)
    write_atomic(Path(state)/'supervisor-recovery-latest.json',result)
    return result

def publish_dashboard(root=DASHBOARD_ROOT):
    """Refresh explicitly initialized static local HTML, never a new web server."""
    return publish_static(root)

def cli(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',type=Path,required=True);p.add_argument('--state',type=Path,required=True);p.add_argument('--project',required=True);p.add_argument('--task',type=Path,required=True);p.add_argument('--once',action='store_true');p.add_argument('--interval',type=int,default=30);p.add_argument('--output',type=Path);p.add_argument('--dashboard-root',type=Path,default=DASHBOARD_ROOT);p.add_argument('--skip-resource-probe',action='store_true');p.add_argument('--recovery-monitor',action='store_true');p.add_argument('--publish-dashboard',action='store_true');a=p.parse_args(argv)
    if a.publish_dashboard or a.output is None:
        dash=evidence_dirs(a.dashboard_root)
        if a.output is None:a.output=dash/PROGRESS_REL
        if a.publish_dashboard and a.output.absolute()!=dash/PROGRESS_REL:raise ValueError('DASHBOARD_OUTPUT_MISMATCH')
        if a.output.absolute()==dash/PROGRESS_REL and a.output.exists():dashboard_read(a.output,cap=65536,private=True)
    rt=Adaptive(a.state,load_cfg(a.config));_,root=rt.scope(a.project)
    if a.task.is_symlink() or a.task.stat().st_size>65536:raise ValueError('UNSAFE_TASK')
    task=json.loads(a.task.read_text(encoding='utf-8'));paths=task.get('observe_paths',[])
    if task.get('project_id')!=a.project or not isinstance(paths,list) or len(paths)>64 or not 30<=a.interval<=300:raise ValueError('INVALID_TASK')
    valid_uuid(task['project_uuid']);valid_uuid(task['session_id'])
    while True:
        start=time.monotonic()
        try:
            report,obs=observe(task,root,paths,a.output,not a.skip_resource_probe)
            if a.recovery_monitor:recovery_poll(a.state,task,report,obs)
            if a.publish_dashboard:publish_dashboard(a.dashboard_root)
            print(json.dumps(report,ensure_ascii=False),flush=True)
        except (ValueError,OSError,sqlite3.Error,TypeError,KeyError) as e:
            report={'schema':'harness.progress.v1','source':'LIVE','observed_at':time.time(),'task_id':task['task_id'],'session_id':task['session_id'],'blocker_code':'OBSERVATION_UNAVAILABLE'};write_atomic(a.output,report);print(json.dumps(report),flush=True)
        if a.once:break
        time.sleep(max(0,a.interval-(time.monotonic()-start)))

if __name__=='__main__':cli()
