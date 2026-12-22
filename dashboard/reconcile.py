"""Reconcile local queue records, never send or kill a job."""
import contextlib, fcntl, json, os, re, subprocess, time
from pathlib import Path

class Busy(Exception):pass

@contextlib.contextmanager
def execution_lock(job, create=False):
    if create:
        job.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not job.exists():raise FileNotFoundError(job)
    if job.is_symlink() or not job.is_dir():raise ValueError('unsafe job directory')
    f=os.open(job/'executor.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Busy()
        # Do not unlock an inherited executor's copy. Provider/descendant identity is checked separately.
        yield f
    finally:os.close(f)

def boot():
    try:return subprocess.check_output(['/usr/sbin/sysctl','-n','kern.bootsessionuuid'],text=True,timeout=3).strip()
    except (OSError,subprocess.SubprocessError):return None

def process_table():
    try:
        out=subprocess.check_output(['/bin/ps','-axo','pid=,pgid=,lstart=,stat='],text=True,timeout=4)
    except (OSError,subprocess.SubprocessError):return None
    d={}
    for line in out.splitlines():
        toks=line.split()
        if len(toks)>=8 and toks[0].isdigit() and toks[1].isdigit():
            d[int(toks[0])]={'pgid':int(toks[1]),'started':' '.join(toks[2:7]),'stat':toks[7]}
    return d or None

def spawn_record(pid):
    d=process_table()
    boot_id=boot()
    row=d.get(pid) if d else None
    return {'pid':pid,'pgid':pid,'started':row['started'] if row else None,'boot':boot_id}

def probe(record):
    if not isinstance(record,dict) or not record.get('boot') or type(record.get('pid')) is not int or type(record.get('pgid')) is not int:
        return 'UNKNOWN'
    bid=boot()
    if not bid:return 'UNKNOWN'
    if bid!=record['boot']:return 'EXITED'
    d=process_table()
    if d is None:return 'UNKNOWN'
    p=d.get(record['pid'])
    if p and p.get('started')==record.get('started') and 'Z' not in p['stat']:return 'ALIVE'
    if any(v['pgid']==record['pgid'] and 'Z' not in v['stat'] for v in d.values()):return 'ALIVE'
    if p and (not record.get('started') or p.get('started')==record.get('started')):return 'UNKNOWN'
    return 'EXITED'

def safe_json(p,maximum=1048576):
    if not p.is_file() or p.is_symlink() or p.stat().st_size>maximum:return None
    try:return json.loads(p.read_bytes())
    except (ValueError,OSError):return None

def recover(reg, task, age, verify, atom, *, now=None):
    if type(age) is not int or age<30:raise ValueError('minimum stale interval is 30 seconds')
    initial=reg.find(task)
    jid=initial['id']; job=reg.base/jid
    def answer(row,decision,**extra):return {**row,'reconciliation':decision,**extra}
    if initial['status'] not in {'QUEUED','RUNNING'}:return answer(initial,'ALREADY_TERMINAL')
    now=time.time() if now is None else now
    if now-initial['updated']<age:return answer(initial,'NOT_STALE')
    try:
        with execution_lock(job,create=True):
            current=reg.find(jid)
            if current['status']!=initial['status'] or current['updated']!=initial['updated']:
                return answer(current,'STATE_CHANGED')
            marker=job/'launch-intent.json'; metadata=job/'executor.json'
            if marker.is_symlink() or metadata.is_symlink():return answer(current,'UNKNOWN_EXECUTOR')
            if current['status']=='QUEUED' and not marker.exists() and not metadata.exists():
                result={'reason':'STALE_QUEUED_NOT_LAUNCHED','automatic_resubmit':False}
                atom(job/'recovery.json',result)
                reg.transition(jid,'QUEUED','BLOCKED',result)
                return answer(reg.find(jid),'BLOCKED_NOT_LAUNCHED')
            record=safe_json(metadata)
            if not record:return answer(current,'UNKNOWN_EXECUTOR')
            verdict=probe(record)
            if verdict!='EXITED':return answer(current,verdict+'_EXECUTOR')
            terminal=safe_json(job/'result.json')
            if terminal and terminal.get('verification'):
                try:verify(job,terminal,reg)
                except (ValueError,OSError,KeyError,TypeError):
                    return answer(current,'UNVERIFIED_TERMINAL_RECORD')
                atom(job/'recovery.json',{'reason':'RECONCILED_VERIFIED_ARTIFACT','automatic_resubmit':False})
                reg.transition(jid,current['status'],'PASS',terminal)
                return answer(reg.find(jid),'RECOVERED_PASS')
            # Exited worker with no verified result. An external provider may have processed a
            # request; never replay it automatically, even if it is only a local pilot.
            result={'reason':'EXECUTOR_EXITED_WITHOUT_VERIFIED_RESULT','automatic_resubmit':False,
                    'codex_thread_id':terminal.get('codex_thread_id') if isinstance(terminal,dict) else None}
            atom(job/'recovery.json',result)
            reg.transition(jid,current['status'],'BLOCKED',result)
            return answer(reg.find(jid),'BLOCKED_EXECUTOR_EXITED')
    except Busy:return answer(reg.find(jid),'ALIVE_EXECUTOR_LOCK')
