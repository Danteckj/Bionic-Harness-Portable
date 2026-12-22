"""One fixed read-only SAMEDI probe, and a private, conservative single-GPU queue.
No model loading, arbitrary commands, listener, process signals or external scheduler.
"""
from __future__ import annotations
import argparse, base64, dataclasses, hashlib, json, math, os, platform, re, secrets, shutil
import sqlite3, subprocess, sys, time, stat, ipaddress
from urllib.parse import urlsplit
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Optional, Tuple

# Fixed commands only. Do not copy prompts, credentials, workflow data or full process paths.
_PS = r"""
$ErrorActionPreference='Stop'
$r=[ordered]@{host=$env:COMPUTERNAME;gpu=$null;apps=$null;ram=$null;disk=$null;queue=$null;models=$null;instances=$null;blender=$null}
try {$n=@(& nvidia-smi --query-gpu=name,uuid,memory.total,memory.free,utilization.gpu --format=csv,noheader,nounits); if($LASTEXITCODE -eq 0){$r.gpu=$n}}catch{}
try {$listen=@(Get-NetTCPConnection -LocalPort 8188 -State Listen -ErrorAction SilentlyContinue|ForEach-Object {$_.OwningProcess});$a=@(& nvidia-smi --query-compute-apps=pid,process_name --format=csv,noheader,nounits);if($LASTEXITCODE -eq 0){$r.apps=@($a|ForEach-Object {$c=$_.Split(',',2);$s=$c[1].Trim();if($s -ieq ($env:WINDIR+'\explorer.exe')){'@desktop-shell'}elseif($s -ieq ($env:WINDIR+'\System32\dwm.exe')){'@desktop-compositor'}elseif(($listen -contains [int]$c[0]) -and [IO.Path]::GetFileName($s) -ieq 'python.exe'){'@comfy-listener'}else{[IO.Path]::GetFileName($s)}})}}catch{}
try {$o=Get-CimInstance Win32_OperatingSystem;$r.ram=@([long]$o.TotalVisibleMemorySize,[long]$o.FreePhysicalMemory)}catch{}
try {$d=Get-PSDrive C;$r.disk=@([long]$d.Used,[long]$d.Free)}catch{}
try {$r.blender=@(Get-Process|Where-Object {$_.ProcessName -eq 'blender'}).Count}catch{}
$queueUrls=@('http://127.0.0.1:8188/queue');if($bhQueueOverride){$queueUrls+=@($bhQueueOverride)}
foreach ($u in $queueUrls){try {$q=Invoke-RestMethod $u -TimeoutSec 2;if(($q.PSObject.Properties.Name -contains 'queue_pending') -and ($q.PSObject.Properties.Name -contains 'queue_running')){$r.queue=@($q.queue_running.Count,$q.queue_pending.Count);break}}catch{}}
try {$m=Invoke-RestMethod 'http://127.0.0.1:1234/api/v1/models' -TimeoutSec 3;if($m.PSObject.Properties.Name -contains 'models'){$r.models=@($m.models|ForEach-Object {$l=$null;if($_.PSObject.Properties.Name -contains 'loaded_instances'){$l=$_.loaded_instances.Count};[ordered]@{key=$_.key;loaded=$l}})}}catch{}
try {$out=(& "$env:USERPROFILE\.lmstudio\bin\lms.exe" ps --json 2>$null|Out-String);if($LASTEXITCODE -eq 0 -and $out.Trim().StartsWith('[')){$l=ConvertFrom-Json -InputObject $out;$r.instances=@($l|Where-Object {$_}|ForEach-Object {$scope='unknown';if($_.PSObject.Properties.Name -contains 'deviceIdentifier'){if([string]::IsNullOrWhiteSpace($_.deviceIdentifier)){$scope='local'}else{$scope='linked'}};[ordered]@{key=$_.modelKey;id=$_.identifier;scope=$scope;state=$_.status;queued=$_.queued;ctx=$_.contextLength}})}}catch{}
$r|ConvertTo-Json -Compress -Depth 4
"""
TTL=30
HERE=Path(__file__).resolve().parent
def sha(x): return hashlib.sha256(json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
def natural(x): return type(x) is int and x>=0
def label(x): return isinstance(x,str) and 0<len(x)<=200 and all(c.isprintable() for c in x)
def pair(a): return isinstance(a,list) and len(a)==2 and all(natural(x) for x in a)


# Host role remains the historical internal route key for existing cards; the
# actual network peer/host/GPU are operator-pinned local configuration, never
# accepted from a model tool call. No profile -> no SSH and no live admission.
@dataclasses.dataclass(frozen=True)
class HostProfile:
    ssh_alias:str
    host:str
    gpu_name:str
    gpu_uuid:str
    lm_link_peer:str
    comfy_queue_url:Optional[str]=None
    def fingerprint(self):
        return sha(dataclasses.asdict(self))

def host_profile_from(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            if k in d:raise ValueError("DUPLICATE_HOST_PROFILE_KEY")
            d[k]=v
        return d
    r=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError()))
    fields={"schema","ssh_alias","host","gpu_name","gpu_uuid","lm_link_peer"}
    if type(r)is not dict or not fields<=set(r)<=fields|{"comfy_queue_url"} or r["schema"]!="bionic.host-profile/v1":raise ValueError("INVALID_HOST_PROFILE")
    if any(type(r[k])is not str for k in fields):raise ValueError("INVALID_HOST_PROFILE")
    for k in ("ssh_alias","host"):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}",r[k]):raise ValueError("INVALID_HOST_PROFILE")
    if not re.fullmatch(r"GPU-[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}",r["gpu_uuid"]):raise ValueError("INVALID_HOST_PROFILE")
    if not all(0<len(r[k])<=128 and r[k].isascii() and r[k].isprintable() for k in ("gpu_name","lm_link_peer")):
        raise ValueError("INVALID_HOST_PROFILE")
    url=r.get("comfy_queue_url")
    if url is not None:
        if type(url)is not str or len(url)>128:raise ValueError("INVALID_COMFY_QUEUE_URL")
        u=urlsplit(url)
        if u.scheme!="http" or u.path!="/queue" or u.port!=8188 or u.username or u.password or u.query or u.fragment or not u.hostname:raise ValueError("INVALID_COMFY_QUEUE_URL")
        ip=ipaddress.ip_address(u.hostname)
        if ip.version!=4 or not (ip.is_loopback or ip in ipaddress.ip_network("10.0.0.0/8") or ip in ipaddress.ip_network("172.16.0.0/12") or ip in ipaddress.ip_network("192.168.0.0/16")):raise ValueError("INVALID_COMFY_QUEUE_URL")
        if url!=f"http://{ip}:8188/queue":raise ValueError("INVALID_COMFY_QUEUE_URL")
    return HostProfile(**{k:r[k] for k in fields-{"schema"}},comfy_queue_url=url)

def load_host_profile(path=None):
    p=Path(path) if path is not None else HERE/"config/host-profile.json"
    try:
        if not p.is_absolute() or p.resolve()!=p.absolute():return None
        if os.name=="nt":
            from win_security import safe_read
            raw=safe_read(p,8192,private=True)
        else:
            with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
                a=os.fstat(f.fileno())
                if (not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_uid!=os.getuid() or a.st_mode&0o077 or a.st_size>8192):return None
                raw=f.read(8193);b=os.fstat(f.fileno());c=p.lstat()
                stable=lambda t:(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns)
                if len(raw)!=a.st_size or stable(a)!=stable(b) or stable(a)!=stable(c):return None
        return host_profile_from(raw)
    except (OSError,ValueError,TypeError,KeyError):return None

def valid_host_profile(p):
    try:return isinstance(p,HostProfile) and host_profile_from(json.dumps({"schema":"bionic.host-profile/v1",**dataclasses.asdict(p)}))==p
    except (ValueError,TypeError):return False

def matching_link_peer(peers,profile):
    if not valid_host_profile(profile) or not isinstance(peers,list):return None
    hits=[p for p in peers if type(p)is dict and type(p.get("deviceName"))is str and p["deviceName"].casefold()==profile.lm_link_peer.casefold()]
    return hits[0] if len(hits)==1 else None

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
    actual_host: Optional[str]=None
    profile_sha: Optional[str]=None
    expected_gpu_name: Optional[str]=None
    expected_gpu_uuid: Optional[str]=None

    def evidence(self): return sha(dataclasses.asdict(self))
    def device_binding(self):
        # New live budgets are bound to exact trusted host profile and GPU.
        # Old live budget IDs fail closed and need explicit fresh calibration.
        return (self.profile_sha+":"+self.device) if self.source=="LIVE" and self.profile_sha and self.device else self.device
    def as_dict(self):
        d=dataclasses.asdict(self)
        d.update(evidence_id=self.evidence(),age_seconds=round(time.time()-self.observed,2),admission_blockers=self.blockers())
        return d
    def blockers(self,now=None):
        now=time.time() if now is None else now
        b=[]
        if not math.isfinite(self.observed) or not 0<=now-self.observed<=TTL: b.append('STALE_SNAPSHOT')
        if self.problem: b.append(self.problem)
        if self.host!='SAMEDI' or not self.device: b.append('UNVERIFIED_DEVICE')
        if self.source=='LIVE':
            if not self.profile_sha or not self.actual_host:b.append('HOST_PROFILE_UNVERIFIED')
            if not self.expected_gpu_name or not self.expected_gpu_uuid or self.gpu_name!=self.expected_gpu_name or self.device!=self.expected_gpu_uuid:b.append('UNEXPECTED_GPU_OR_UNOBSERVED')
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
        inventory_known=self.models is not None and all(natural(n) for k,n in self.models)
        if not inventory_known: b.append('UNKNOWN_LM_INVENTORY')
        if self.instances is None: b.append('UNKNOWN_LM_RUNTIME')
        else:
            # LMS is the observer, not an eviction interface. A resident Windows model
            # can belong to the native Mac Link route even while the worker reports IDLE.
            local=[i for i in self.instances if i[2]=='local']
            if any(i[2] not in ('local','linked') for i in self.instances): b.append('UNKNOWN_LM_LOCATION')
            if any(i[3]!='idle' or not natural(i[4]) or i[4]!=0 for i in local): b.append('LM_BUSY_OR_UNCONFIRMED')
            if any(i[3]!='idle' or not natural(i[4]) or i[4]!=0 for i in self.instances if i[2]=='linked'):
                b.append('LINKED_MODEL_ACTIVITY_UNVERIFIED')
            if local: b.append('LOCAL_MODEL_RESIDENT_DEPENDENCIES_UNVERIFIED')
            ids={i[1] for i in self.instances}
            if len(ids)!=len(self.instances): b.append('DUPLICATE_LM_INSTANCE')
            if inventory_known:
                expected={k:n for k,n in self.models if n}
                actual=Counter(i[0] for i in self.instances)
                if len({k for k,n in self.models})!=len(self.models) or dict(actual)!=expected:
                    b.append('LM_INVENTORY_CHANGED')
        return b

def from_probe(r,start,source='LIVE',profile=None):
    if not valid_host_profile(profile):return Snapshot(source,start,problem='HOST_PROFILE_UNCONFIGURED')
    if not isinstance(r,dict) or type(r.get('host'))is not str or r['host'].casefold()!=profile.host.casefold():return Snapshot(source,start,problem='HOST_UNVERIFIED')
    kw=dict(host='SAMEDI',actual_host=r['host'],profile_sha=profile.fingerprint(),expected_gpu_name=profile.gpu_name,expected_gpu_uuid=profile.gpu_uuid)
    gpu=r.get('gpu')
    if isinstance(gpu,list) and len(gpu)==1 and isinstance(gpu[0],str):
        g=[x.strip() for x in gpu[0].split(',')]
        if len(g)==5 and label(g[0]) and re.fullmatch(r'GPU-[0-9A-Fa-f-]{8,}',g[1]) and all(x.isascii() and x.isdigit() for x in g[2:]):
            kw.update(gpu_name=g[0],device=g[1],vram_total_mib=int(g[2]),vram_free_mib=int(g[3]),gpu_percent=int(g[4]))
    if pair(r.get('ram')): kw.update(ram_total_mib=r['ram'][0]//1024,ram_free_mib=r['ram'][1]//1024)
    if pair(r.get('disk')): kw['disk_free_bytes']=r['disk'][1]
    if pair(r.get('queue')): kw.update(comfy_running=r['queue'][0],comfy_pending=r['queue'][1])
    if natural(r.get('blender')): kw['blender']=r['blender']
    a=r.get('apps')
    if isinstance(a,list) and all(label(s) for s in a): kw['gpu_apps']=tuple(sorted(set(s.rsplit('\\',1)[-1][:100] for s in a)))
    m=r.get('models')
    if isinstance(m,list) and all(isinstance(z,dict) and label(z.get('key')) for z in m):
        kw['models']=tuple((z['key'],z.get('loaded') if natural(z.get('loaded')) else None) for z in m)
    l=r.get('instances')
    if isinstance(l,list) and all(isinstance(z,dict) and label(z.get('key')) and label(z.get('id')) for z in l):
        kw['instances']=tuple((z['key'],z['id'],z['scope'] if z.get('scope') in ('local','linked') else 'unknown',
                               z['state'].lower() if label(z.get('state')) else 'unknown',
                               z.get('queued') if natural(z.get('queued')) else None,
                               z.get('ctx') if natural(z.get('ctx')) else None) for z in l)
    if kw.get("gpu_name")!=profile.gpu_name or kw.get("device")!=profile.gpu_uuid:
        kw["problem"]="HOST_PROFILE_GPU_MISMATCH"
    return Snapshot(source,start,**kw)

def verified_worker(s,profile):
    return (isinstance(s,Snapshot) and valid_host_profile(profile) and s.source=='LIVE' and s.host=='SAMEDI' and not s.problem
        and s.profile_sha==profile.fingerprint() and type(s.actual_host)is str and s.actual_host.casefold()==profile.host.casefold()
        and s.device==profile.gpu_uuid and s.gpu_name==profile.gpu_name)

def verified_worker_dict(r,profile):
    return (type(r)is dict and valid_host_profile(profile) and r.get("source")=="LIVE" and r.get("host")=="SAMEDI" and not r.get("problem")
        and r.get("profile_sha")==profile.fingerprint() and type(r.get("actual_host"))is str and r["actual_host"].casefold()==profile.host.casefold()
        and r.get("device")==profile.gpu_uuid and r.get("gpu_name")==profile.gpu_name)

def collect_snapshot(profile=None):
    start=time.time()
    profile=profile or load_host_profile()
    if not valid_host_profile(profile):return Snapshot('LIVE',start,problem='HOST_PROFILE_UNCONFIGURED')
    queue=base64.b64encode((profile.comfy_queue_url or "").encode("ascii")).decode("ascii")
    script="$bhQueueOverride=[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('"+queue+"'));"+_PS
    cmd=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=3',profile.ssh_alias,
         'powershell -NoLogo -NoProfile -NonInteractive -EncodedCommand '+base64.b64encode(script.encode('utf-16le')).decode()]
    try:
        p=subprocess.run(cmd,capture_output=True,timeout=18,check=False)
        if p.returncode: return Snapshot('LIVE',start,problem='SSH_OR_REMOTE_PROBE_FAILED')
        if len(p.stdout)>262144: return Snapshot('LIVE',start,problem='INVALID_TELEMETRY')
        return from_probe(json.loads(p.stdout.decode('utf-8-sig')),start,profile=profile)
    except subprocess.TimeoutExpired: return Snapshot('LIVE',start,problem='PROBE_TIMEOUT')
    except (OSError,ValueError,TypeError): return Snapshot('LIVE',start,problem='TELEMETRY_UNAVAILABLE')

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
    def _require_snapshot_argument(self,snapshot):
        # A caller or model cannot supply a past/made-up observation to a LIVE gate.
        # OFFLINE tests must inject an observation and cannot silently contact Windows.
        if snapshot is not None and self.source=='LIVE':raise Denied('LIVE_OBSERVER_REQUIRED')
        if snapshot is None and self.source=='OFFLINE':raise Denied('OFFLINE_SNAPSHOT_REQUIRED')
        if snapshot is not None and type(snapshot) is not Snapshot:raise Denied('INVALID_SNAPSHOT')

    def acquire(self,key,owner,snapshot=None):
        self._require_snapshot_argument(snapshot)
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
        self._require_snapshot_argument(snapshot)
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
        self._require_snapshot_argument(snapshot)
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

def native_remote_preflight(s):
    """Sanitized GPU view; no receipt/dispatch authority and no LMS operation.
    Does not assert Bionic actually used the native Mac-to-SAMEDI route.
    """
    blockers=s.blockers()
    return {'scope':'SAMEDI resource observation, native Bionic route untouched',
            'mode':s.source,'status':'BLOCKED' if blockers else 'NO_BLOCKERS_SEEN',
            'observed_at':s.observed,'evidence_id':s.evidence(),'blockers':blockers,
            'host':s.host,'gpu_name':s.gpu_name,'vram_total_mib':s.vram_total_mib,
            'vram_free_mib':s.vram_free_mib,'ram_total_mib':s.ram_total_mib,
            'comfy_running':s.comfy_running,'comfy_pending':s.comfy_pending,
            'resident_local_count':None if s.instances is None else sum(i[2]=='local' for i in s.instances),
            'linked_instance_count':None if s.instances is None else sum(i[2]=='linked' for i in s.instances),
            'dispatch_allowed':False,'model_mutation_allowed':False}


def main(argv=None):
    ap=argparse.ArgumentParser()
    ap.add_argument('action',choices=['probe','native-preflight'])
    args=ap.parse_args(argv)
    if args.action=='probe':
        out=get_system_status()
        code=0
    else:
        out=native_remote_preflight(collect_snapshot())
        code=2 if out['status']=='BLOCKED' else 0
    print(json.dumps(out,indent=2,ensure_ascii=False))
    return code


if __name__=='__main__':
    raise SystemExit(main())
