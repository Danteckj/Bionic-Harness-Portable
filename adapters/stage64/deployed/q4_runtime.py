"""Read-only pinned artifact/resource helpers extracted from verified Q4 200K runner."""
import argparse, ast, collections, csv, ctypes as C, ctypes.wintypes as W, datetime, hashlib, http.client
import json, mmap, os, re, secrets, shutil, socket, stat, subprocess, sys, threading, time
from pathlib import Path

HOST, PORT, CTX, WANT = '127.0.0.1', 18098, 32768, 0
OUTPUT_CAP = 1024
MODEL = 'example-q4-model'
REV = 'REPLACE_WITH_VERIFIED_MODEL_REVISION'
CONTROL=Path(r'D:\LLM-Pilot\Strata\control')
PY=CONTROL/'python'/'python.exe'
ENGINE=CONTROL.parent/'components'/'shapes'/'q4_lite'/'engine'/'0.1.84-windows-x86_64-cuda13'/'strata.exe'
SOURCE=Path(r'C:\Users\REPLACE_WITH_OWNER\.lmstudio\models\AtomicChat\REPLACE_WITH_APPROVED_MODEL_DIRECTORY')
PILOT=Path(r'C:\Users\REPLACE_WITH_OWNER\REPLACE_WITH_APPROVED_PREP_DIRECTORY')
SIZE1,SIZE2=24496398624,14080315584
SOURCES=(('model-00001-of-00002.gguf',SIZE1,'REPLACE_WITH_VERIFIED_ARTIFACT_SHA256'),('model-00002-of-00002.gguf',SIZE2,'REPLACE_WITH_VERIFIED_ARTIFACT_SHA256'))
TRUNK=PILOT/'example-trunk-q4.gguf'; PACK=PILOT/'pack'; PROFILE=PILOT/'expert-profile-40x256.bin'
PROFILE_SHA='REPLACE_WITH_VERIFIED_ARTIFACT_SHA256'
GIB=1024**3; MIB=1024**2
DISK_FLOOR=12*GIB; DISK_PREP=SIZE1+32*MIB+3*GIB+DISK_FLOOR
RAM_READY_MIB=15360; VRAM_READY_MIB=15360; COMMIT_READY_MIB=20480
STARTUP_S=120; LIVE_S=2700; STALL_S=180; SAMPLE_S=8
TOKFILES=('vocab.json','merges.txt','token_type.json','tokenizer.json','chat_template.jinja')

class Stop(RuntimeError): pass

def check(ok,code):
    if not ok: raise Stop(code)


def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()


def canonical(v): return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')


def sha(b): return hashlib.sha256(b).hexdigest()


def sha_file(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()


def is_plain(path):
    s=path.lstat();return not path.is_symlink() and not getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0x400)


def stage_identity():
    check(re.fullmatch(r'[a-f0-9]{40}',REV) is not None and
          re.fullmatch(r'[a-f0-9]{64}',PROFILE_SHA) is not None and
          all(re.fullmatch(r'[a-f0-9]{64}',h) is not None for _,_,h in SOURCES),
          'UNCONFIGURED_PRIVATE_MODEL_PINS')
    check(os.name=='nt' and C.sizeof(C.c_void_p)==8,'WINDOWS_X64_REQUIRED')
    check(Path(sys.executable).resolve()==PY.resolve(),'ONLY_INSTALLED_CONTROL_PYTHON')
    check((CONTROL/'VERSION').read_text().strip()=='0.1.85' and ENGINE.stat().st_size==281276416,'WRONG_CONTROL_OR_CUDA13_ENGINE')


def source_ids(*,digest):
    check(SOURCE.is_dir() and is_plain(SOURCE),'DOWNLOAD_NOT_PROMOTED_TO_FINAL_DIRECTORY')
    check(not any(p.name.endswith(('.part','.partial')) for p in SOURCE.iterdir()),'NO_PARTIAL_INPUTS_ALLOWED')
    out=[]
    for name,size,known in SOURCES:
        f=SOURCE/name
        check(f.is_file() and is_plain(f) and f.stat().st_size==size,'PINNED_SHARD_MISSING_OR_WRONG_SIZE')
        st=f.stat(); row={'name':name,'bytes':size,'sha256':known,'mtime_ns':st.st_mtime_ns,'ctime_ns':st.st_ctime_ns}
        if digest:
            check(sha_file(f)==known,'PINNED_SHARD_SHA256_MISMATCH')
            end=f.stat(); check((end.st_size,end.st_mtime_ns,end.st_ctime_ns)==(size,st.st_mtime_ns,st.st_ctime_ns),'SHARD_CHANGED_DURING_HASH')
        out.append(row)
    return out


def free_bytes(): return shutil.disk_usage(PILOT.parent).free


def verify_prep():
    ids=source_ids(digest=False)
    r=json.loads((PILOT/'prepare-receipt.json').read_text(encoding='utf-8'))
    check(r['status']=='PASS_OFFLINE_ONLY' and r['revision']==REV and r['sources']==ids,'PINNED_OFFLINE_PREP_NOT_VALID_FOR_CURRENT_SHARDS')
    check(TRUNK.stat().st_size==r['trunk_size'] and (PACK/'dense.bin').stat().st_size==r['pack_size'] and sha_file(PROFILE)==PROFILE_SHA and not (PACK/'experts.bin').exists(),'DERIVED_ARTIFACT_MISMATCH')
    check(r['tokenizer_files']=={n:sha_file(PACK/'tokenizer'/n) for n in TOKFILES},'ACTUAL_TOKENIZER_OR_TEMPLATE_CHANGED')
    return r


def memory_snapshot(*,gpu=True):
    import psutil
    class Performance(C.Structure):
        _fields_=[('cb',W.DWORD),*[(n,C.c_size_t) for n in ('commit_total','commit_limit','commit_peak','phys_total','phys_available','cache','kernel','paged','nonpaged','page_size')],('handle_count',W.DWORD),('process_count',W.DWORD),('thread_count',W.DWORD)]
    dll=C.WinDLL('psapi',use_last_error=True); fn=dll.GetPerformanceInfo
    fn.argtypes=(C.POINTER(Performance),W.DWORD);fn.restype=W.BOOL
    p=Performance();p.cb=C.sizeof(p);check(fn(C.byref(p),p.cb),'WINDOWS_COMMIT_TELEMETRY_NOT_AVAILABLE')
    d={'at':now(),'ram_available_mib':psutil.virtual_memory().available//MIB,'commit_headroom_mib':(p.commit_limit-p.commit_total)*p.page_size//MIB,'disk_free':free_bytes(),'cpu_util_pct':psutil.cpu_percent(interval=None)}
    if gpu:
        f=shutil.which('nvidia-smi.exe') or shutil.which('nvidia-smi');check(f,'NVIDIA_SMI_REQUIRED')
        raw=subprocess.run([f,'--query-gpu=index,name,memory.total,memory.free,driver_version,utilization.gpu','--format=csv,noheader,nounits'],capture_output=True,check=True,text=True,timeout=4).stdout
        g=list(csv.reader(raw.splitlines(),skipinitialspace=True));check(len(g)==1 and len(g[0])==6 and g[0][0]=='0' and 'RTX 5080 Laptop GPU' in g[0][1] and int(g[0][2])>=16000,'WRONG_OR_MULTIPLE_GPUS')
        d.update(gpu=g[0][1],vram_total_mib=int(g[0][2]),vram_free_mib=int(g[0][3]),driver=g[0][4],gpu_util_pct=int(g[0][5]));d['vram_used_mib']=d['vram_total_mib']-d['vram_free_mib']
    return d


def config(path):
    args=['--pack',str(PACK),'--native',str(TRUNK),'--native-dense-gguf',str(TRUNK),'--ple-gguf',str(SOURCE/SOURCES[1][0]),'--expert-profile',str(PROFILE),'--expert-cache','auto','--prefill','1024','--vram-reserve-mib','1024','--kv','int8','--kv-resident','32768','--ple-io','direct','--spec','2','--max-context',str(CTX)]
    return {'exe':str(ENGINE),'args':args,'cwd':str(path),'tokenizer':str(PACK/'tokenizer'),'model_name':MODEL,'log':str(path/'engine.log'),'host':HOST,'port':PORT,'backend':'cuda','gpu':'0','parallel':1,'drafting':'off','strict_model':True,'open_browser':False,'fit_max_tokens':False}
