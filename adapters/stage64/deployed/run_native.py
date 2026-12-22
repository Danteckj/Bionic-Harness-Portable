#!/usr/bin/env python3
"""Windows owner for exactly one bounded Stage63 Q4 lease, no public listeners."""
import argparse, base64, ctypes as C, ctypes.wintypes as W, datetime, http.client, json, os, re, shutil, socket, subprocess, sys, time
from pathlib import Path
import q4_runtime as R
import pinned_review_worker as G
from windows_job import arm_owned_job
HERE=Path(__file__).resolve().parent
HOST='127.0.0.1'; FRONT=18098; BACK=18198
STARTUP=240; OUTPUT=16000
RAM_START_MIB=12800
PRESSURE_MIB=2048

def need(ok,error):
    if not ok: raise RuntimeError(error)
def emit(x): print(json.dumps(x,ensure_ascii=True,separators=(',',':')),flush=True)
def port_available(p):
    with socket.socket() as s:
        if os.name=='nt': s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        s.bind((HOST,p))
def scoped_process(pid, child=None):
    if child is None: return
    if child.poll() is None: child.terminate()
    return child.wait(timeout=8)
def local_get(port,path,bearer=None):
    c=http.client.HTTPConnection(HOST,port,timeout=3)
    try:
        headers={'Authorization':'Bearer '+bearer} if bearer else {}
        c.request('GET',path,headers=headers)
        a=c.getresponse(); b=a.read(512*1024+1)
        need(a.status==200 and len(b)<=512*1024,'STAGE63_BAD_HEALTH')
        return G.parse(b)
    finally:c.close()
def engine_config(out,context):
    c=R.config(out); a=c['args']
    need(a.count('--max-context')==1 and context in (32768,160000),'STAGE63_INVALID_ENGINE_CONTEXT')
    a[a.index('--max-context')+1]=str(context)
    # Q4-text SSD profile: the approved 200K corpus and reserved output are unchanged.
    need(context==160000,'STAGE63_Q4_SSD_REQUIRES_160K')
    need(a.count('--kv-resident')==1 and a.count('--vram-reserve-mib')==1
         and a[a.index('--kv')+1]=='int8' and a[a.index('--ple-io')+1]=='direct'
         and a[a.index('--expert-cache')+1]=='auto','STAGE63_Q4_BASE_CONFIG_CHANGED')
    i=a.index('--kv-resident'); del a[i:i+2]
    a[a.index('--vram-reserve-mib')+1]='1536'
    a[a.index('--prefill')+1]='512'
    a[a.index('--expert-cache')+1]='1024'
    a.extend(['--mmap-experts','--conversation-cache-mib','0',
              '--prompt-cache','1','--prompt-cache-tail','--ple-row-cache','262144'])
    c.update(port=BACK,log=str(out/'engine.log'),reasoning_effort='off')
    return c
def args(cfg,ready):
    return [str(R.PY),'-B',str(R.CONTROL/'serve'/'server.py'),'--engine','strata','--config',str(cfg),'--host',HOST,
            '--port',str(BACK),'--strict-model','--offline','--max-queue','0','--no-fit-max-tokens','--ready-file',str(ready)]
def comfy_state():
    # Keep the existing empty-queue probe. For a deliberately stopped app,
    # prove separately that no backend/app process or listener exists.
    try:
        G.check_comfy_idle()
        return 'QUEUE_EMPTY'
    except G.Stop as e:
        if str(e) != 'COMFY_QUEUE_UNAVAILABLE':
            raise
    ps=r"""$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
$m=@(Get-CimInstance Win32_Process | Where-Object {
  $_.Name -match '^Comfy( Desktop|UI)?\.exe$' -or
  ($_.Name -match '^(pythonw?|uv)\.exe$' -and
   ($_.ExecutablePath -match '\\Comfy-Desktop\\|\\ComfyUI\\' -or $_.CommandLine -match 'comfyui.*(?:main\.py|8188)'))
})
$l=@(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter 'LocalPort=8188 AND State=2')
[pscustomobject]@{process_count=$m.Count; listener_count=$l.Count}|ConvertTo-Json -Compress
"""
    enc=base64.b64encode(ps.encode('utf-16le')).decode()
    c=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-EncodedCommand',enc],
                     capture_output=True,timeout=12,check=True)
    data=G.parse(c.stdout)
    need(data=={'process_count':0,'listener_count':0},'COMFY_NOT_PROVEN_STOPPED')
    return 'STOPPED_VERIFIED'

def idle_snapshot():
    exe=shutil.which('lms.exe')
    need(exe is not None,'LM_STUDIO_READONLY_CLI_NOT_FOUND')
    cmd=subprocess.run([exe,'ps','--json'],capture_output=True,timeout=8,check=True)
    data=G.parse(cmd.stdout)
    need(type(data) is list and not data,'LM_STUDIO_OWNER_PRESENT_OR_NOT_PROVEN_EMPTY')
    comfy=comfy_state()
    s=R.memory_snapshot()
    s.update(comfy=comfy,ram_start_mib=RAM_START_MIB)
    return s

def admitted(s):
    return s['vram_free_mib']>=R.VRAM_READY_MIB and s['ram_available_mib']>=RAM_START_MIB and (
        s['commit_headroom_mib']>=R.COMMIT_READY_MIB and s['disk_free']>=R.DISK_FLOOR)

def pressure_sample(s,low):
    low=low+1 if s['ram_available_mib']<PRESSURE_MIB or s['commit_headroom_mib']<PRESSURE_MIB else 0
    need(low<3 and s['disk_free']>=R.DISK_FLOOR,'STAGE63_SUSTAINED_HOST_RESOURCE_PRESSURE')
    return low

def publish_resource_snapshot(path,snapshot,replace=os.replace):
    """Health display is not the memory guard; Windows readers can lock its target briefly."""
    temp=path.with_name(path.name+'.'+os.urandom(4).hex()+'.part')
    try:
        with temp.open('xb') as f:
            f.write(R.canonical(snapshot)+b'\n')
            f.flush()
            os.fsync(f.fileno())
        for delay in (.025,.075,.15,None):
            try:
                replace(temp,path)
                return True
            except PermissionError as error:
                if getattr(error,'winerror',None) not in (5,32,33):raise
                if delay is None:return False
                time.sleep(delay)
    finally:
        try:temp.unlink(missing_ok=True)
        except PermissionError as error:
            if getattr(error,'winerror',None) not in (5,32,33):raise

def trace(out,s,engine,phase):
    import psutil
    owned=[]
    try:
        p=psutil.Process(engine.pid)
        for child in [p,*p.children(recursive=True)]:
            try:
                m=child.memory_info()
                owned.append({'name':child.name(),'resident_mib':m.rss//1048576,
                              'private_mib':getattr(m,'private',0)//1048576})
            except (psutil.NoSuchProcess,psutil.AccessDenied):
                pass
    except (psutil.NoSuchProcess,psutil.AccessDenied):
        pass
    with (out/'resource-samples.jsonl').open('a',encoding='utf-8') as f:
        f.write(json.dumps({**s,'phase':phase,'owned':owned},separators=(',',':'))+'\\n')

WS_MAX_MIB=7168

def set_ws_cap(pid,cap_mib):
    k=C.WinDLL('kernel32',use_last_error=True)
    k.OpenProcess.argtypes=(W.DWORD,W.BOOL,W.DWORD);k.OpenProcess.restype=W.HANDLE
    k.CloseHandle.argtypes=(W.HANDLE,);k.CloseHandle.restype=W.BOOL
    k.SetProcessWorkingSetSizeEx.argtypes=(W.HANDLE,C.c_size_t,C.c_size_t,W.DWORD);k.SetProcessWorkingSetSizeEx.restype=W.BOOL
    k.GetProcessWorkingSetSizeEx.argtypes=(W.HANDLE,C.POINTER(C.c_size_t),C.POINTER(C.c_size_t),C.POINTER(W.DWORD));k.GetProcessWorkingSetSizeEx.restype=W.BOOL
    h=k.OpenProcess(0x100|0x400,False,pid)
    need(h,'STAGE63_OWNED_WS_HANDLE')
    try:
        cap=cap_mib*1048576
        if not k.SetProcessWorkingSetSizeEx(h,1024*1024,cap,0x2|0x4):
            raise RuntimeError(f'STAGE63_OWNED_WS_SET_{C.get_last_error()}')
        lo,hi,flags=C.c_size_t(),C.c_size_t(),W.DWORD()
        need(k.GetProcessWorkingSetSizeEx(h,C.byref(lo),C.byref(hi),C.byref(flags))
             and hi.value==cap and flags.value&0x4,'STAGE63_OWNED_WS_READBACK')
        return {'pid':pid,'cap_mib':cap_mib,'flags':flags.value}
    finally:
        k.CloseHandle(h)

def limit_exact_child(controller, prior):
    import psutil
    # Prefer the child process handle rather than changing the whole system.
    if prior is not None:
        return prior
    try:
        children=psutil.Process(controller.pid).children(recursive=True)
        for child in children:
            try: path=Path(child.exe()).resolve()
            except (psutil.NoSuchProcess,psutil.AccessDenied): continue
            if path==R.ENGINE.resolve():
                return set_ws_cap(child.pid,WS_MAX_MIB)
    except psutil.NoSuchProcess:
        pass
    return None

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--inspect-only',action='store_true')
    p.add_argument('--root-owns-idle-gpu',action='store_true')
    p.add_argument('--profile'); p.add_argument('--profile-sha256')
    a=p.parse_args()
    pro=G.ready_windows()
    hard=idle_snapshot()
    port_available(FRONT);port_available(BACK)
    if a.inspect_only:
        emit({'status':'STAGE63_PREFLIGHT_READONLY','admitted':admitted(hard),'hardware':hard,'provenance':pro});return 0
    need(admitted(hard),'RUNTIME_VRAM_RAM_COMMIT_DISK_GATE')
    need(os.name=='nt' and a.root_owns_idle_gpu,'STAGE63_OWNER_REQUIRED')
    need(re.fullmatch(r'[A-Za-z0-9._-]{1,120}\.json',a.profile or '') and re.fullmatch(r'[a-f0-9]{64}',a.profile_sha256 or ''),'STAGE63_PROFILE_PIN_REQUIRED')
    profile=HERE/'profiles'/a.profile; need(profile.is_file() and R.is_plain(profile) and R.sha_file(profile)==a.profile_sha256,'STAGE63_PROFILE_PIN_MISMATCH')
    authority=sys.stdin.buffer.readline(4097)
    need(0<len(authority)<4097,'STAGE63_MISSING_AUTHORITY')
    a0=G.parse(authority)
    need(a0['schema']=='bionic.external-provider.authority/1' and a0['profile_sha256']==a.profile_sha256
         and re.fullmatch(r'[a-z0-9][a-z0-9-]{8,70}',a0['lease']) and re.fullmatch(r'[A-Za-z0-9_-]{43,86}',a0['bearer']),'STAGE63_INVALID_AUTHORITY')
    pr=G.parse(profile.read_bytes())
    need(pr['project_id']==a0['project_id'] and pr['model_id']==R.MODEL and pr['profile_kind'] in ('production-160k',),'STAGE63_WRONG_PROJECT_OR_MODEL')
    context=160000
    need(pr['project_id']=='REPLACE_WITH_REVIEWED_PROJECT_ID' and context==160000,'STAGE63_STABLE_PROFILE_REQUIRED')
    arm_owned_job(a0['lease'])
    out=HERE/'leases'/a0['lease']
    out.mkdir(parents=False,exist_ok=False)
    cf=out/'config.json'; rc=out/'backend-ready.json'; terminal=out/'guard-receipt.json'
    G.atomic(cf,engine_config(out,context))
    G.atomic(out/'config.shared-settings.json',{'max_tokens':OUTPUT,'reasoning_effort':'off'})
    started=R.now(); engine=guard=None; hw=[]; end=None
    status='BLOCKED'; error='STAGE63_ERROR_UNKNOWN'; m=None
    try:
        env=G.local_env(out)
        with (out/'engine-start.stdout.log').open('xb') as eo,(out/'engine-start.stderr.log').open('xb') as ee:
            engine=subprocess.Popen(args(cf,rc),cwd=out,env=env,stdin=subprocess.DEVNULL,stdout=eo,stderr=ee,
                creationflags=subprocess.CREATE_NO_WINDOW)
        deadline=time.monotonic()+STARTUP
        low=0;ws=None
        while not rc.exists() and time.monotonic()<deadline:
            need(engine.poll() is None,'STAGE63_ENGINE_EXIT_DURING_START')
            ws=limit_exact_child(engine,ws)
            s=R.memory_snapshot();hw.append(s);trace(out,s,engine,"loading");low=pressure_sample(s,low);time.sleep(2)
        need(ws is not None,'STAGE63_OWNED_WS_TARGET_NOT_FOUND')
        need(rc.is_file(),'STAGE63_ENGINE_START_TIMEOUT')
        x=G.parse(rc.read_bytes()); hs=local_get(BACK,'/health')
        need((x.get('pid'),x.get('bound_host'),x.get('bound_port'),x.get('model_id'),x.get('model_state'),x.get('api_state'))==
             (engine.pid,HOST,BACK,R.MODEL,'ready','ready') and (hs.get('loaded'),hs.get('model'),hs.get('max_context'))==(True,R.MODEL,context),
             'STAGE63_ENGINE_IDENTITY_MISMATCH')
        need(not local_get(BACK,'/metrics').get('requests'),'STAGE63_ENGINE_NOT_FRESH')
        ready=R.memory_snapshot();hw.append(ready);trace(out,ready,engine,'ready_before_input')
        need(ready['ram_available_mib']>=4096 and ready['commit_headroom_mib']>=8192,'STAGE63_READY_NO_INPUT_MEMORY_MARGIN')
        guard=subprocess.Popen([str(R.PY),'-B',str(HERE/'activate_adapter.py'),'--profile',str(profile),'--profile-sha256',
             a.profile_sha256,'--listen-port',str(FRONT),'--upstream-port',str(BACK),'--receipt',str(terminal)],cwd=out,env=env,
             stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
        guard.stdin.write(authority);guard.stdin.close()
        gd=time.monotonic()+15
        while time.monotonic()<gd:
            need(guard.poll() is None,'STAGE63_GUARD_EXIT_BEFORE_READY')
            try: md=local_get(FRONT,'/v1/models',a0['bearer'])
            except (OSError,ValueError,RuntimeError,http.client.HTTPException):time.sleep(.4);continue
            if len(md.get('data',[]))==1 and md['data'][0]['id']==R.MODEL and md['data'][0]['context_length']==context:break
            raise RuntimeError('STAGE63_GUARD_ADVERTISES_WRONG_CONTEXT')
        else: raise RuntimeError('STAGE63_GUARD_NOT_READY')
        emit({'status':'READY','lease':a0['lease'],'project_id':pr['project_id'],'context':context,'model':R.MODEL,'output_limit':OUTPUT,'service_lifetime':'until_manual_stop_or_resource_guard','ready_ram_mib':ready['ram_available_mib'],'ready_commit_mib':ready['commit_headroom_mib'],'working_set_cap':ws})
        low=0
        samples=len(hw)
        peak=max(s['vram_used_mib'] for s in hw)
        floor=min(s['ram_available_mib'] for s in hw)
        commit_floor=min(s['commit_headroom_mib'] for s in hw)
        telemetry_dropped=0
        telemetry_stale=False
        telemetry_path=out/'resource-live.json'
        if not publish_resource_snapshot(telemetry_path,ready):
            telemetry_dropped=1
            telemetry_stale=True
            emit({'status':'TELEMETRY_STALE','reason':'WINDOWS_SNAPSHOT_REPLACE_LOCK','lease':a0['lease']})
        while guard.poll() is None:
            need(engine.poll() is None,'STAGE63_ENGINE_EXIT_WHILE_LEASE_ACTIVE')
            s=R.memory_snapshot()
            peak=max(s['vram_used_mib'],peak)
            floor=min(floor,s['ram_available_mib'])
            commit_floor=min(commit_floor,s['commit_headroom_mib'])
            samples+=1
            low=pressure_sample(s,low)
            if samples%2==1:
                if not publish_resource_snapshot(telemetry_path,s):
                    telemetry_dropped+=1
                    if not telemetry_stale:
                        emit({'status':'TELEMETRY_STALE','reason':'WINDOWS_SNAPSHOT_REPLACE_LOCK','lease':a0['lease']})
                    telemetry_stale=True
                elif telemetry_stale:
                    telemetry_stale=False
                    emit({'status':'TELEMETRY_RECOVERED','missed_samples':telemetry_dropped,'lease':a0['lease']})
            time.sleep(2)
        need(terminal.is_file() and terminal.stat().st_size<=65536,'STAGE63_GUARD_NO_TERMINAL_RECEIPT')
        m=G.parse(terminal.read_bytes())
        status='GUARD_TERMINAL_CAPTURED';error=None
    except Exception as e:
        error=str(e) if re.fullmatch(r'[A-Z0-9_]{5,100}',str(e)) else type(e).__name__
    finally:
        ce=[]
        for child in (guard,engine):
            try:ce.append(scoped_process(child.pid,child) if child else None)
            except Exception:ce.append('WINDOWS_JOB_CLOSE')
        record={'status':status,'terminal':True,'reason':error,'lease':a0['lease'],'started_utc':started,'finished_utc':R.now(),
            'frontend_port':FRONT,'backend_port':BACK,'worker_pid':os.getpid(),'guard_pid':guard.pid if guard else None,'engine_pid':engine.pid if engine else None,
            'owned_children_exit':ce,'telemetry_dropped':locals().get('telemetry_dropped',0),'ram_before_start_mib':hard['ram_available_mib'],'model':R.MODEL,'context':context,'profile_sha256':a.profile_sha256,'guard_receipt':m,
            'hardware':{'samples':locals().get('samples',len(hw)),'peak_vram_mib':locals().get('peak',max((s['vram_used_mib'] for s in hw),default=None)),
            'min_available_ram_mib':locals().get('floor',min((s['ram_available_mib'] for s in hw),default=None)),
            'min_commit_headroom_mib':locals().get('commit_floor',min((s['commit_headroom_mib'] for s in hw),default=None))}}
        G.atomic(out/'windows-runner-receipt.json',record);emit(record)
    return 0 if status=='GUARD_TERMINAL_CAPTURED' else 1
if __name__=='__main__':raise SystemExit(main())
