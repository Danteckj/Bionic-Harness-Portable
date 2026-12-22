"""One fixed read-only SAMEDI probe, and a private, conservative single-GPU queue.
No model loading, arbitrary commands, listener, process signals or external scheduler.
"""
from __future__ import annotations
import argparse, dataclasses, hashlib, json, math, os, platform, re, secrets, shutil, importlib.util
import sqlite3, subprocess, sys, time
from contextlib import contextmanager
from pathlib import Path
from typing import Optional, Tuple

# The current portable resource module is the only native probe/profile
# implementation. Legacy dashboard keeps its own old offline queue API, not a
# second remote endpoint, config store, or credential route.
def _exact_module(path,name):
    if path.resolve()!=path.absolute() or not path.is_file():return None
    existing=sys.modules.get(name)
    if existing is not None:return existing if Path(existing.__file__)==path else None
    spec=importlib.util.spec_from_file_location(name,path)
    if not spec or not spec.loader:return None
    mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod
    try:spec.loader.exec_module(mod)
    except (OSError,ValueError,TypeError,ImportError,SyntaxError):
        sys.modules.pop(name,None);return None
    return mod

def _load_portable():
    current=Path(__file__).resolve().parent.parent/'current'
    try:
        # Windows profile loader imports this native sibling by name; bind exact
        # repository-owned file (if a conflicting module is already loaded, deny).
        if os.name=='nt' and _exact_module(current/'win_security.py','win_security') is None:return None
        mod=_exact_module(current/'stage4_resources.py','_bionic_portable_current_stage4_resources')
        required=('Snapshot','HostProfile','host_profile_from','load_host_profile','collect_snapshot','from_probe','valid_host_profile','verified_worker')
        if mod is None or not all(hasattr(mod,x) for x in required):return None
        return mod
    except (OSError,ValueError,TypeError,ImportError):return None

_PORTABLE=_load_portable()
TTL=30
HERE=Path(__file__).resolve().parent
def sha(x): return hashlib.sha256(json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
def natural(x): return type(x) is int and x>=0
def label(x): return isinstance(x,str) and 0<len(x)<=200 and all(c.isprintable() for c in x)
def pair(a): return isinstance(a,list) and len(a)==2 and all(natural(x) for x in a)

@dataclasses.dataclass(frozen=True)
class Snapshot:
    source: str
    observed: float
    host: Optional[str]=None
    device: Optional[str]=None
    gpu_name: Optional[str]=None
    vram_total_mib: Optional[int]=None
    vram_free_mib: Optional[int]=None
    gpu_percent: Optional[int]=None
    ram_total_mib: Optional[int]=None
    ram_free_mib: Optional[int]=None
    disk_free_bytes: Optional[int]=None
    comfy_running: Optional[int]=None
    comfy_pending: Optional[int]=None
    blender: Optional[int]=None
    gpu_apps: Optional[Tuple[str,...]]=None
    models: Optional[Tuple[Tuple[str,Optional[int]],...]]=None
    instances: Optional[Tuple[Tuple[str,str,str,str,Optional[int],Optional[int]],...]]=None
    problem: Optional[str]=None

    def evidence(self): return sha(dataclasses.asdict(self))
    def device_binding(self):return self.device
    def as_dict(self):
        d=dataclasses.asdict(self)
        d.update(evidence_id=self.evidence(),age_seconds=round(time.time()-self.observed,2),admission_blockers=self.blockers())
        return d
    def blockers(self,now=None):
        now=time.time() if now is None else now
        b=[]
        if not math.isfinite(self.observed) or not 0<=now-self.observed<=TTL: b.append('STALE_SNAPSHOT')
        if self.problem: b.append(self.problem)
        if self.source=='LIVE':b.append('PORTABLE_HOST_PROFILE_UNAVAILABLE')
        if self.host!='SAMEDI' or not self.device: b.append('UNVERIFIED_DEVICE')
        for total,free,tag in [(self.vram_total_mib,self.vram_free_mib,'VRAM'),(self.ram_total_mib,self.ram_free_mib,'RAM')]:
            if not (natural(total) and total>0 and natural(free) and free<=total): b.append('UNKNOWN_'+tag)
        if not natural(self.gpu_percent) or self.gpu_percent>100: b.append('UNKNOWN_GPU_ACTIVITY')
        elif self.gpu_percent: b.append('GPU_ACTIVITY')
        if not all(natural(x) for x in (self.comfy_running,self.comfy_pending)): b.append('UNKNOWN_COMFY_QUEUE')
        elif self.comfy_running or self.comfy_pending: b.append('COMFY_BUSY')
        if self.blender is None: b.append('UNKNOWN_BLENDER')
        elif self.blender!=0: b.append('BLENDER_OPEN')
        if self.gpu_apps is None: b.append('UNKNOWN_COMPUTE_PROCESSES')
        elif any(x not in ('@desktop-shell','@desktop-compositor','@comfy-listener') for x in self.gpu_apps): b.append('EXTERNAL_COMPUTE_PROCESS')
        if self.models is None or any(not natural(n) for k,n in self.models): b.append('UNKNOWN_LM_INVENTORY')
        if self.instances is None: b.append('UNKNOWN_LM_RUNTIME')
        else:
            local=[i for i in self.instances if i[2]=='local']
            if any(i[2]=='unknown' for i in self.instances): b.append('UNKNOWN_LM_LOCATION')
            if any(i[3]!='idle' or i[4]!=0 for i in local): b.append('LM_BUSY_OR_UNCONFIRMED')
            if local: b.append('LOCAL_MODEL_RESIDENT_DEPENDENCIES_UNVERIFIED')
            if self.models is not None and sum(n or 0 for k,n in self.models)!=len(self.instances): b.append('LM_INVENTORY_CHANGED')
        return b

# Reuse the current Snapshot/blockers (stronger per-model inventory and
# trusted GPU identity checks), retaining the old class only for offline
# imports if the portable sibling is absent.
if _PORTABLE is not None:Snapshot=_PORTABLE.Snapshot

def load_host_profile():
    if _PORTABLE is None:return None
    try:return _PORTABLE.load_host_profile()
    except (ImportError,OSError,ValueError,TypeError):return None

def host_profile_from(raw):
    if _PORTABLE is None:raise ValueError('PORTABLE_HOST_PROFILE_UNAVAILABLE')
    return _PORTABLE.host_profile_from(raw)

def valid_host_profile(profile):
    return _PORTABLE is not None and _PORTABLE.valid_host_profile(profile)

def verified_worker(s,profile):
    return _PORTABLE is not None and _PORTABLE.verified_worker(s,profile)

def from_probe(r,start,source='LIVE',profile=None):
    if _PORTABLE is None:return Snapshot(source,start,problem='PORTABLE_HOST_PROFILE_UNAVAILABLE')
    return _PORTABLE.from_probe(r,start,source,profile=profile)

def collect_snapshot(profile=None):
    if _PORTABLE is None:return Snapshot('LIVE',time.time(),problem='PORTABLE_HOST_PROFILE_UNAVAILABLE')
    profile=profile if profile is not None else load_host_profile()
    if not valid_host_profile(profile):return Snapshot('LIVE',time.time(),problem='HOST_PROFILE_UNCONFIGURED')
    try:return _PORTABLE.collect_snapshot(profile=profile)
    except (ImportError,OSError,ValueError,TypeError):return Snapshot('LIVE',time.time(),problem='TELEMETRY_UNAVAILABLE')

def get_gpu_status(): return collect_snapshot().as_dict()
def get_system_status():
    gpu=get_gpu_status()
    def read_small(cmd):
        try:return subprocess.check_output(cmd,timeout=2,stderr=subprocess.DEVNULL,text=True).strip()
        except (OSError,subprocess.SubprocessError):return ''
    mem=read_small(['sysctl','-n','hw.memsize']) if sys.platform=='darwin' else ''
    vm=read_small(['vm_stat']) if sys.platform=='darwin' else ''
    page=re.search(r'page size of (\d+) bytes',vm);unused=re.search(r'^Pages free:\s*(\d+)\.',vm,re.M)
    return {'controller':{'os':platform.system(),'arch':platform.machine(),'ram_bytes':int(mem) if mem.isdigit() else None,
                          'ram_free_pages_bytes':int(page[1])*int(unused[1]) if page and unused else None,
                          'disk_free_bytes':shutil.disk_usage(HERE).free},'worker':gpu}
def list_models():
    s=collect_snapshot()
    return {'source':s.source,'models':None if s.models is None else [{'id':k,'loaded_instances':n} for k,n in s.models],
            'instances':s.instances,'verified':s.models is not None,'observed':s.observed,'evidence_id':s.evidence()}

class Denied(ValueError): pass
def owner_hash(owner):
    if not isinstance(owner,str) or len(owner)<24: raise Denied('OWNER_TOKEN_TOO_SHORT')
    return sha(owner)
def issue_owner(): return secrets.token_urlsafe(32)
def process_identity(pid):
    """Returns bounded PID generation or None if absent. Unknown never means absent."""
    if type(pid) is not int or pid<1: raise Denied('INVALID_EXECUTOR_PID')
    try:
        p=subprocess.run(['ps','-p',str(pid),'-o','lstart='],capture_output=True,timeout=2,text=True,env={**os.environ,'LC_ALL':'C'})
        if p.returncode==1 and not p.stderr.strip() and not p.stdout.strip(): return None
        if p.returncode==0 and p.stdout.strip(): return p.stdout.strip()
    except (OSError,subprocess.SubprocessError): pass
    raise Denied('EXECUTOR_STATE_UNKNOWN')

class ResourceManager:
    """All cooperators must use the SAME DB. Owner tokens never exposed in status."""
    def __init__(self,path,source='LIVE'):
        if source not in ('LIVE','OFFLINE'):raise Denied('INVALID_SCOPE')
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        self.source=source
        with self.tx() as c:
            c.execute('CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT NOT NULL)')
            c.execute("INSERT OR IGNORE INTO meta VALUES('source',?)",(source,))
            if c.execute("SELECT v FROM meta WHERE k='source'").fetchone()[0]!=source:raise Denied('DB_SCOPE_MISMATCH')
            c.execute('CREATE TABLE IF NOT EXISTS budget(profile TEXT PRIMARY KEY,device TEXT NOT NULL,v INTEGER NOT NULL,r INTEGER NOT NULL,e TEXT NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS queue(seq INTEGER PRIMARY KEY,k TEXT UNIQUE,profile TEXT,owner TEXT,state TEXT,receipt TEXT,pid INTEGER,ident TEXT,checkpoint TEXT,exit_seen REAL)')
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_gpu ON queue((1)) WHERE state IN ('LEASED','RUNNING','AWAIT_RECONCILE','CANCEL_REQUESTED','OOM_PENDING')")
            c.execute('CREATE TABLE IF NOT EXISTS evt(seq INTEGER PRIMARY KEY,ts REAL,k TEXT,event TEXT,evidence TEXT)')
    @contextmanager
    def tx(self):
        c=sqlite3.connect(str(self.path),timeout=10,isolation_level=None)
        try:
            c.execute('BEGIN IMMEDIATE');yield c;c.commit()
        except BaseException:c.rollback();raise
        finally:c.close()
    def event(self,c,k,e,v=None):c.execute('INSERT INTO evt(ts,k,event,evidence) VALUES(?,?,?,?)',(time.time(),k,e,v))
    def _row(self,c,key,owner):
        r=c.execute('SELECT profile,state,owner,pid,ident FROM queue WHERE k=?',(key,)).fetchone()
        if not r or not secrets.compare_digest(r[2],owner_hash(owner)):raise Denied('NOT_OWNER_OR_UNKNOWN')
        return r
    def record_budget(self,profile,before,samples):
        """Conservative observed incremental envelope for ONE exact profile/config ID.
        Supply observations taken during a separately authorized, attributable workload.
        Raw samples and their IDs are retained; this does not schedule/calibrate a model.
        """
        if not isinstance(before,Snapshot) or not label(profile) or not isinstance(samples,(tuple,list)) or not samples: raise Denied('EVIDENCE_REQUIRED')
        all_s=[before]+list(samples)
        def ok(s): return (isinstance(s,Snapshot) and s.source==self.source and s.host=='SAMEDI' and s.device_binding()==before.device_binding()
                           and s.device and not s.problem and math.isfinite(s.observed) and 0<s.observed<=time.time() and natural(s.vram_free_mib) and natural(s.ram_free_mib)
                           and natural(s.vram_total_mib) and natural(s.ram_total_mib)
                           and 0<s.vram_total_mib==before.vram_total_mib and 0<s.ram_total_mib==before.ram_total_mib
                           and s.vram_free_mib<=s.vram_total_mib and s.ram_free_mib<=s.ram_total_mib)
        if not all(ok(s) for s in all_s) or before.blockers(before.observed) or not all(a.observed<b.observed for a,b in zip(all_s,all_s[1:])):raise Denied('INVALID_MEASUREMENT')
        v=before.vram_free_mib-min(s.vram_free_mib for s in samples)
        r=before.ram_free_mib-min(s.ram_free_mib for s in samples)
        if min(v,r)<1:raise Denied('UNMEASURED_PEAK')
        data={'profile':profile,'source':self.source,'before':dataclasses.asdict(before),'samples':[dataclasses.asdict(s) for s in samples]}
        ev=sha(data)
        with self.tx() as c:
            invalidated=c.execute("SELECT MAX(ts) FROM evt WHERE k=? AND event='BUDGET_INVALIDATED'",(profile,)).fetchone()[0]
            if invalidated and before.observed<=invalidated:raise Denied('FRESH_CALIBRATION_AFTER_OOM_REQUIRED')
            old=c.execute('SELECT device,v,r FROM budget WHERE profile=?',(profile,)).fetchone()
            if old and old[0]!=before.device_binding():raise Denied('PROFILE_DEVICE_MISMATCH')
            c.execute('INSERT OR REPLACE INTO budget VALUES(?,?,?,?,?)',(profile,before.device_binding(),max(v,old[1] if old else 0),max(r,old[2] if old else 0),ev))
            self.event(c,profile,'MEASURED_BUDGET',json.dumps({'id':ev,'measurement':data},sort_keys=True))
        return ev
    def enqueue(self,key,profile,owner):
        if not label(key) or not label(profile):raise Denied('INVALID_KEY')
        digest=owner_hash(owner)
        with self.tx() as c:
            prior=c.execute('SELECT profile,owner,state FROM queue WHERE k=?',(key,)).fetchone()
            if prior:
                if prior[:2]!=(profile,digest):raise Denied('KEY_CONFLICT')
                return prior[2]
            c.execute("INSERT INTO queue(k,profile,owner,state) VALUES(?,?,?,'QUEUED')",(key,profile,digest));self.event(c,key,'QUEUED')
            return 'QUEUED'
    def acquire(self,key,owner,snapshot=None):
        s=collect_snapshot() if snapshot is None else snapshot
        with self.tx() as c:
            profile,state,*_=self._row(c,key,owner)
            if state!='QUEUED':return {'granted':False,'reason':'NOT_QUEUED','state':state}
            if c.execute("SELECT 1 FROM queue WHERE state IN ('LEASED','RUNNING','AWAIT_RECONCILE','CANCEL_REQUESTED','OOM_PENDING')").fetchone():return {'granted':False,'reason':'LANE_OCCUPIED'}
            if c.execute("SELECT k FROM queue WHERE state='QUEUED' ORDER BY seq LIMIT 1").fetchone()[0]!=key:return {'granted':False,'reason':'WAIT_FIFO'}
            blockers=s.blockers()
            if s.source!=self.source or blockers:return {'granted':False,'reason':'TELEMETRY_DENIED','blockers':blockers or ['SOURCE_MISMATCH']}
            b=c.execute('SELECT device,v,r,e FROM budget WHERE profile=?',(profile,)).fetchone()
            stale_budget=c.execute("SELECT event FROM evt WHERE k=? AND event IN ('MEASURED_BUDGET','BUDGET_INVALIDATED') ORDER BY seq DESC LIMIT 1",(profile,)).fetchone()
            if stale_budget and stale_budget[0]=='BUDGET_INVALIDATED':return {'granted':False,'reason':'PROFILE_RECALIBRATION_AFTER_OOM_REQUIRED'}
            if not b or b[0]!=s.device_binding():return {'granted':False,'reason':'NO_MEASURED_PROFILE_BUDGET'}
            if s.vram_free_mib<b[1] or s.ram_free_mib<b[2]:return {'granted':False,'reason':'INSUFFICIENT_MEMORY','budget_evidence':b[3]}
            cp=json.dumps({'profile':profile,'pre_lease_snapshot':dataclasses.asdict(s),'budget_evidence':b[3]},sort_keys=True)
            c.execute("UPDATE queue SET state='LEASED',receipt=?,checkpoint=? WHERE k=?",(s.evidence(),cp,key))
            self.event(c,key,'LEASED',s.evidence());return {'granted':True,'state':'LEASED','checkpoint_id':sha(cp)}
    def start(self,key,owner,pid,snapshot=None):
        """Bind an already live LOCAL supervising process **before** it dispatches GPU work.
        The supervisor must wait for this receipt; never pass the PID of a launched GPU job.
        A grant is not authority to unload/stop another program.
        """
        s=collect_snapshot() if snapshot is None else snapshot
        with self.tx() as c:
            profile,state,*_=self._row(c,key,owner)
            if state!='LEASED':raise Denied('LEASE_REQUIRED')
            budget=c.execute('SELECT device,v,r FROM budget WHERE profile=?',(profile,)).fetchone()
            acquired=c.execute("SELECT MAX(ts) FROM evt WHERE k=? AND event='LEASED'",(key,)).fetchone()[0]
            if s.source!=self.source or s.observed<acquired or s.blockers() or s.device_binding()!=budget[0]:raise Denied('DISPATCH_RECHECK_FAILED')
            if s.vram_free_mib<budget[1] or s.ram_free_mib<budget[2]:raise Denied('INSUFFICIENT_MEMORY')
            ident=process_identity(pid)
            if not ident:raise Denied('EXECUTOR_NOT_LIVE')
            c.execute("UPDATE queue SET state='RUNNING',pid=?,ident=? WHERE k=?",(pid,ident,key));self.event(c,key,'RUNNING',s.evidence());return 'RUNNING'
    def cancel(self,key,owner):
        with self.tx() as c:
            st=self._row(c,key,owner)[1]
            if st in ('QUEUED','LEASED'): nxt='CANCELLED'
            elif st in ('RUNNING','AWAIT_RECONCILE'): nxt='CANCEL_REQUESTED'
            else:return st
            c.execute('UPDATE queue SET state=? WHERE k=?',(nxt,key));self.event(c,key,nxt);return nxt
    def report_oom(self,key,owner):
        with self.tx() as c:
            profile,st,*_=self._row(c,key,owner)
            if st!='RUNNING':raise Denied('RUNNING_REQUIRED')
            self.event(c,profile,'BUDGET_INVALIDATED')
            c.execute("UPDATE queue SET state='OOM_PENDING' WHERE k=?",(key,));self.event(c,key,'OOM_PENDING');return 'OOM_PENDING'
    def reconcile(self,key,owner,snapshot=None):
        """Free the lane only with an exited launcher AND a new independently idle GPU observation.
        Caller must provide the original owner token. Never kill a process. No auto-retry.
        """
        # Observe exit first, persist its time, THEN take an idle sample. Neither external
        # I/O nor a slow SSH call holds the SQLite lock. Concurrent changes are rechecked.
        with self.tx() as c:
            profile,st,_,pid,ident=self._row(c,key,owner)
            if st not in ('RUNNING','CANCEL_REQUESTED','AWAIT_RECONCILE','OOM_PENDING'):raise Denied('NO_RECONCILABLE_EXECUTION')
            if process_identity(pid)==ident:return {'released':False,'reason':'EXECUTOR_STILL_RUNNING'}
            exit_seen=c.execute('SELECT exit_seen FROM queue WHERE k=?',(key,)).fetchone()[0]
            if exit_seen is None:
                exit_seen=time.time();c.execute('UPDATE queue SET exit_seen=? WHERE k=?',(exit_seen,key));self.event(c,key,'EXIT_OBSERVED')
        s=collect_snapshot() if snapshot is None else snapshot
        with self.tx() as c:
            profile,st,_,pid,ident=self._row(c,key,owner)
            if st not in ('RUNNING','CANCEL_REQUESTED','AWAIT_RECONCILE','OOM_PENDING'):raise Denied('NO_RECONCILABLE_EXECUTION')
            dev=c.execute('SELECT device FROM budget WHERE profile=?',(profile,)).fetchone()[0]
            if s.source!=self.source or s.device_binding()!=dev or s.observed<exit_seen or s.blockers():
                if st=='RUNNING':c.execute("UPDATE queue SET state='AWAIT_RECONCILE' WHERE k=?",(key,));self.event(c,key,'AWAIT_RECONCILE')
                return {'released':False,'reason':'FRESH_IDLE_EVIDENCE_REQUIRED'}
            nxt={'OOM_PENDING':'OOM','CANCEL_REQUESTED':'CANCELLED'}.get(st,'EXECUTOR_EXITED')
            c.execute('UPDATE queue SET state=? WHERE k=?',(nxt,key));self.event(c,key,nxt,s.evidence());return {'released':True,'state':nxt}
    def status(self,key):
        with self.tx() as c:
            r=c.execute('SELECT k,profile,state,receipt,checkpoint FROM queue WHERE k=?',(key,)).fetchone()
            return dict(zip(('key','profile','state','receipt','checkpoint'),r)) if r else None

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('probe',choices=['probe']);args=ap.parse_args()
    print(json.dumps(get_system_status(),indent=2,ensure_ascii=False))
