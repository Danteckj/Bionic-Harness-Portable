#!/usr/bin/env python3
"""One pinned review report per local Windows GPU lease; exact JSON stdin/stdout."""
import argparse, datetime, http.client, json, os, re, secrets, shutil, socket, subprocess, sys, threading, time
from pathlib import Path
import q4_runtime as R

REQUEST='bionic.pinned-review-request/1'
RESPONSE='bionic.strata-worker-result/1'
TASK='pinned-review-release-evidence'
SCHEMA_HASH='REPLACE_WITH_REVIEWED_SCHEMA_SHA256'
PASS_RECEIPT_SHA='REPLACE_WITH_VERIFIED_RECEIPT_SHA256'
REQUIRED_VERIFIED_INPUT_TOKENS=None  # owner must supply exact verified benchmark count
SOURCE_PINS=(
 ('SOURCE-01','REPLACE_WITH_SOURCE_SHA256_01','REPLACE_WITH_CONTENT_SHA256_01'),
 ('SOURCE-02','REPLACE_WITH_SOURCE_SHA256_02','REPLACE_WITH_CONTENT_SHA256_02'),
 ('SOURCE-03','REPLACE_WITH_SOURCE_SHA256_03','REPLACE_WITH_CONTENT_SHA256_03'),
 ('SOURCE-04','REPLACE_WITH_SOURCE_SHA256_04','REPLACE_WITH_CONTENT_SHA256_04'))
JOB=re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')
HASH=re.compile(r'[0-9a-f]{64}')
EXEC=re.compile(r'chatcmpl-[0-9a-f]{24}')
MAX_INPUT=8192
MAX_PROMPT_TOK=4096
MAX_REPLY=16384
STARTUP=125
GENERATE=105
SAMPLE=3
JOBS=Path(__file__).resolve().parent/'jobs'
PORT=R.PORT
MODEL=R.MODEL
CTX=R.CTX

class Stop(ValueError): pass
def need(test,reason):
    if not test: raise Stop(reason)
def error_code(e):
    return str(e) if isinstance(e,(Stop,R.Stop)) and re.fullmatch(r'[A-Z0-9_]{1,100}',str(e)) else 'INTERNAL_'+type(e).__name__.upper()

def atomic(p,obj):
    tmp=p.with_name(p.name+'.'+secrets.token_hex(4)+'.part')
    with tmp.open('xb') as f:
        f.write(R.canonical(obj)+b'\n')
        f.flush(); os.fsync(f.fileno())
    # No consumer uses a .part as a terminal receipt.
    os.replace(tmp,p)

def nodups(items):
    ret={}
    for k,v in items:
        need(k not in ret,'DUPLICATE_JSON_FIELD'); ret[k]=v
    return ret
def parse(body):
    return json.loads(body,object_pairs_hook=nodups,parse_constant=lambda _:need(False,'NONFINITE_JSON'))
def streq(s,pattern):
    return type(s) is str and bool(pattern.fullmatch(s))
def digest(b): return R.sha(R.canonical(b))
def safe_dir(p):
    return p.is_dir() and p.resolve()==p and R.is_plain(p)
def pos_int(n):return type(n) is int and n>0

def require_reviewed_pins():
    # A portable example must never authorize the original task or a fabricated
    # replacement. Keep the original exact digest checks after this prerequisite.
    need(pos_int(REQUIRED_VERIFIED_INPUT_TOKENS) and streq(SCHEMA_HASH,HASH) and streq(PASS_RECEIPT_SHA,HASH) and
         all(streq(h,HASH) and streq(c,HASH) for _,h,c in SOURCE_PINS),
         'UNCONFIGURED_PRIVATE_REVIEW_PINS')

def check_request(body):
    require_reviewed_pins()
    need(type(body) is dict and set(body)=={'schema','job_id','request_sha256','task','sources','response_schema'},'BAD_REQUEST_SHAPE')
    need(body['schema']==REQUEST and body['task']==TASK,'WRONG_SCHEMA_OR_TASK')
    need(streq(body['job_id'],JOB) and streq(body['request_sha256'],HASH),'BAD_REQUEST_IDENTIFIERS')
    need(digest({k:v for k,v in body.items() if k!='request_sha256'})==body['request_sha256'],'REQUEST_DIGEST_MISMATCH')
    need(digest(body['response_schema'])==SCHEMA_HASH,'UNREVIEWED_RESPONSE_SCHEMA')
    rows=body['sources']
    need(type(rows) is list and len(rows)==len(SOURCE_PINS),'UNREVIEWED_SOURCE_SET')
    for row,(i,h,c) in zip(rows,SOURCE_PINS):
        need(type(row) is dict and set(row)=={'id','sha256','content'} and (row['id'],row['sha256'])==(i,h) and
             type(row['content']) is dict and digest(row['content'])==c,'SOURCE_EVIDENCE_OR_CONTENT_DIGEST_MISMATCH')
    return body

def require_schema(val,schema):
    t=schema['type']
    if t=='object':
        need(type(val) is dict and set(val)==set(schema['required']),'REPORT_SCHEMA_OBJECT')
        for k in val: require_schema(val[k],schema['properties'][k])
    elif t=='array':
        need(type(val) is list and schema['minItems']<=len(val)<=schema['maxItems'],'REPORT_SCHEMA_ARRAY')
        for x in val: require_schema(x,schema['items'])
    elif t=='integer': need(pos_int(val),'REPORT_SCHEMA_INTEGER')
    elif t=='string':
        need(type(val) is str and 0<len(val)<=512,'REPORT_SCHEMA_STRING')
        if 'enum' in schema: need(val in schema['enum'],'REPORT_SCHEMA_ENUM')
    else: raise Stop('UNREVIEWED_VALIDATION_TYPE')

def req_payload(b):
    # The evidence digests above pin the incoming content, not the conclusion; no answer is filled by this worker.
    user=("Decide the example project release gate from the four evidence records below. "
          "The same SHA may refer to a particular test ZIP, not the native game package. "
          "Do not infer native functionality from an offline fixture. Copy exact hashes and IDs from the evidence. "
          "For archive_entries, count the archive entries. "
          "For each finding, use only its direct records: two source IDs for the fixture finding "
          "(the archive and independent extraction); three for the release finding "
          "(archive scope, normative spec, missing implementation trace). "
          "For next_action cite the normative release requirements and the missing implementation trace. "
          "Output one JSON object matching the exact schema, without prose, markdown, or commentary.\n\n"
          "EVIDENCE:\n"+R.canonical(b['sources']).decode()+"\n\nMANDATORY JSON SCHEMA:\n"+R.canonical(b['response_schema']).decode())
    return {'model':MODEL,'messages':[{'role':'user','content':user}],
            'temperature':0,'top_p':1,'max_completion_tokens':R.OUTPUT_CAP,'chat_template_kwargs':{'enable_thinking':False},
            'stream':True,'stream_options':{'include_usage':True}}

def sse(reply,now=time.monotonic):
    started=now(); first=None; done=False; rid=None; finish=None; usage=None; response=[]; n=0
    for _ in range(4096):
        line=reply.readline(49153)
        need(len(line)<=49152 and now()-started<=GENERATE,'SSE_SIZE_OR_DEADLINE')
        if not line: break
        if not line.startswith(b'data:'): continue
        chunk=line[5:].strip()
        if chunk==b'[DONE]': done=True;break
        row=parse(chunk); need(type(row) is dict and 'error' not in row,'SSE_ERROR')
        need(row.get('model')==MODEL and streq(row.get('id'),EXEC),'UNVERIFIED_MODEL_OR_EXECUTION_ID')
        rid=rid or row['id'];need(rid==row['id'],'EXECUTION_ID_CHANGED')
        if row.get('usage') is not None:
            need(type(row['usage']) is dict and (usage is None or usage==row['usage']),'INCONSISTENT_USAGE')
            usage=row['usage']
        cs=row.get('choices',[]);need(type(cs) is list and len(cs)<=1,'INVALID_CHOICE_COUNT')
        for ch in cs:
            need(type(ch) is dict and ch.get('index')==0,'INVALID_CHOICE')
            d=ch.get('delta',{});need(type(d) is dict and not any(d.get(k) for k in ('tool_calls','reasoning','reasoning_content')),'UNREQUESTED_TOOLS_OR_REASONING')
            content=d.get('content')
            if content:
                need(type(content) is str,'INVALID_SSE_CONTENT'); n+=len(content.encode())
                need(n<=MAX_REPLY,'MODEL_OUTPUT_TOO_LARGE');response.append(content)
                if first is None:first=now()-started
            if ch.get('finish_reason') is not None:
                need(finish is None,'DUPLICATE_FINISH');finish=ch['finish_reason']
    need(done and finish=='stop' and rid and first is not None,'NO_VERIFIED_TERMINAL_GENERATION')
    need(type(usage) is dict,'USAGE_MISSING')
    p,o,t=(usage.get(k) for k in ('prompt_tokens','completion_tokens','total_tokens'))
    c=usage.get('prompt_tokens_details',{}).get('cached_tokens')
    reason=usage.get('completion_tokens_details',{}).get('reasoning_tokens')
    need(pos_int(p) and p<=MAX_PROMPT_TOK and pos_int(o) and o<=R.OUTPUT_CAP and t==p+o and reason in (None,0) and c==0,'INVALID_MODALITY_OR_TOKEN_USAGE')
    report=parse(''.join(response))
    return rid,dict(prompt_tokens=p,completion_tokens=o,total_tokens=t,reasoning_tokens=0),report,first

def json_http(port,path,timeout=3):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=timeout)
    try:
        conn.request('GET',path); res=conn.getresponse(); need(res.status==200,'LOOPBACK_STATUS_NOT_OK')
        b=res.read(2*1024*1024+1);need(len(b)<=2*1024*1024,'LOOPBACK_STATUS_TOO_LARGE')
        return parse(b)
    finally: conn.close()

def actual_generation(body,shared):
    conn=http.client.HTTPConnection('127.0.0.1',PORT,timeout=GENERATE)
    try:
        a=time.monotonic();conn.request('POST','/v1/chat/completions',R.canonical(req_payload(body)),{'Content-Type':'application/json','Accept':'text/event-stream'})
        response=conn.getresponse()
        need(response.status==200 and response.headers.get('Content-Type','').lower().startswith('text/event-stream'),'LOCAL_STRATA_CHAT_NOT_SSE_200')
        rid,tokens,report,ttft=sse(response)
        require_schema(report,body['response_schema'])
        shared.update(execution_id=rid,usage=tokens,report=report,elapsed_ms=round((time.monotonic()-a)*1000),ttft_ms=round(ttft*1000))
    except Exception as e:shared['error']=error_code(e)
    finally:conn.close();shared['done']=True

def ready_windows():
    require_reviewed_pins()
    R.stage_identity()
    prep=R.verify_prep()
    accepted=R.PILOT/'REPLACE_WITH_VERIFIED_RUN_DIRECTORY'/'receipt.json'
    need(accepted.is_file() and R.is_plain(accepted) and R.sha_file(accepted)==PASS_RECEIPT_SHA,'VERIFIED_Q4_200K_RECEIPT_MISSING_OR_CHANGED')
    r=parse(accepted.read_bytes())
    need(r['status']=='PASS_200K_EXACT_TOKENIZER_3_NEEDLES' and r.get('terminal') is True and
         r['request_result']['api_usage']['prompt_tokens']==REQUIRED_VERIFIED_INPUT_TOKENS,'EXACT_Q4_PROVENANCE_UNVERIFIED')
    return {'same_pack_as_accepted_200k':True,'revision':prep['revision'],'trunk_bytes':prep['trunk_size'],
            'pack_dense_bytes':prep['pack_size'],'previous_receipt_sha256':PASS_RECEIPT_SHA}

def check_comfy_idle():
    # Historical binding: Comfy serves only this fixed private interface, not loopback.
    # This GET is read-only and separate from the Strata listener, which stays on 127.0.0.1.
    conn=http.client.HTTPConnection('192.0.2.1',8188,timeout=3)
    try:
        conn.request('GET','/queue')
        response=conn.getresponse()
        need(response.status==200,'COMFY_QUEUE_UNAVAILABLE')
        body=response.read(2*1024*1024+1)
        need(len(body)<=2*1024*1024,'COMFY_QUEUE_UNAVAILABLE')
        q=parse(body)
        need(type(q) is dict and type(q.get('queue_running')) is list and
             type(q.get('queue_pending')) is list,'COMFY_QUEUE_UNAVAILABLE')
    except (OSError,http.client.HTTPException,ValueError):
        raise Stop('COMFY_QUEUE_UNAVAILABLE') from None
    finally:
        conn.close()
    need(q['queue_running']==[] and q['queue_pending']==[],'COMFY_NOT_PROVEN_IDLE')

def idle_snapshot():
    # A CLI database/model mutation is never allowed: only list the currently loaded IDs.
    exe=shutil.which('lms.exe')
    need(exe is not None,'LM_STUDIO_READONLY_CLI_NOT_FOUND')
    cmd=subprocess.run([exe,'ps','--json'],capture_output=True,timeout=8,check=True)
    data=parse(cmd.stdout)
    need(type(data) is list and not data,'LM_STUDIO_OWNER_PRESENT_OR_NOT_PROVEN_EMPTY')
    check_comfy_idle()
    s=R.memory_snapshot()
    need(s['vram_free_mib']>=R.VRAM_READY_MIB and s['ram_available_mib']>=R.RAM_READY_MIB and
         s['commit_headroom_mib']>=R.COMMIT_READY_MIB and s['disk_free']>=R.DISK_FLOOR,'RUNTIME_VRAM_RAM_COMMIT_DISK_GATE')
    return s

def free_port():
    with socket.socket() as b:
        b.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1);b.bind(('127.0.0.1',PORT))

def local_env(out):
    # Positive allowlist; do not inherit API keys, additional PATH directories, or cloud settings.
    keys=('SystemRoot','WINDIR','SYSTEMDRIVE','COMSPEC','PATHEXT','NUMBER_OF_PROCESSORS','PROCESSOR_ARCHITECTURE','ProgramFiles','ProgramFiles(x86)','ProgramData')
    env={k:os.environ[k] for k in keys if k in os.environ}
    root=env.get('SystemRoot',env.get('WINDIR',r'C:\Windows'))
    env['PATH']=str(R.PY.parent)+os.pathsep+str(Path(root)/'System32')+os.pathsep+root
    for key in ('APPDATA','LOCALAPPDATA','TEMP','TMP','HOME','USERPROFILE','STRATA_DATA_DIR'):
        d=out/key.lower();d.mkdir();env[key]=str(d)
    return dict(env,PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1',PYTHONUTF8='1',HF_HUB_OFFLINE='1',
                HF_DATASETS_OFFLINE='1',TRANSFORMERS_OFFLINE='1',NO_PROXY='127.0.0.1,localhost',OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1')

def blocked(b,reason):
    b=b if type(b) is dict else {}
    return {'schema':RESPONSE,'job_id':b.get('job_id') if streq(b.get('job_id'),JOB) else None,
            'request_sha256':b.get('request_sha256') if streq(b.get('request_sha256'),HASH) else None,
            'status':'BLOCKED','reason':reason}

def read_existing(out,b):
    need(safe_dir(out),'UNSAFE_EXISTING_JOB_DIRECTORY')
    terminal=out/'receipt.json'; saved=out/'worker-result.json'
    need(terminal.is_file() and saved.is_file(),'EXISTING_JOB_NO_TERMINAL_NO_RETRY')
    need(R.is_plain(terminal) and R.is_plain(saved),'UNSAFE_EXISTING_JOB_RECEIPT')
    r=parse(terminal.read_bytes()); result=parse(saved.read_bytes())
    need(type(r) is dict and r.get('terminal') is True and r.get('request_sha256')==b['request_sha256'] and
         r.get('job_id')==b['job_id'] and r.get('worker_result_sha256')==digest(result) and
         result.get('job_id')==b['job_id'] and result.get('request_sha256')==b['request_sha256'],'JOB_ID_ALREADY_BOUND_TO_OTHER_REQUEST')
    return result

def terminal(out,receipt,result):
    atomic(out/'worker-result.json',result)
    receipt.update(terminal=True,ended_utc=R.now(),status=result['status'],worker_result_sha256=digest(result))
    atomic(out/'receipt.json',receipt)

def run(b):
    # Replaying a verified completed or failed request has no owner/GPU checks and does not respawn the backend.
    if JOBS.exists(): need(safe_dir(JOBS),'UNSAFE_JOB_ROOT')
    else:
        JOBS.mkdir(exist_ok=True)
        need(safe_dir(JOBS),'UNSAFE_JOB_ROOT')
    out=JOBS/b['job_id']
    try:out.mkdir(exist_ok=False)
    except FileExistsError:return read_existing(out,b)
    receipt={'job_id':b['job_id'],'request_sha256':b['request_sha256'],'started_utc':R.now(),
             'worker_pid':os.getpid(),'status':'STARTING','post_count':0,'profile_context':CTX,'terminal':False}
    atomic(out/'in-progress.json',receipt)
    p=None; timer=None; started=time.monotonic(); result=None; samples=[]; low=0
    def hard_stop():
        try:
            # Exiting current watchdog closes its unnamed Win Job and kills only its descendants.
            r=dict(receipt,cleanup_verified_after_exit_required=True,owned_server_exit='WINDOWS_JOB_CLOSE')
            terminal(out,r,blocked(b,'HARD_WORKER_DEADLINE'))
        finally:os._exit(124)
    def sample(phase):
        nonlocal low
        sample=R.memory_snapshot()
        sample['phase']=phase
        samples.append(sample)
        low=low+1 if sample['ram_available_mib']<1024 or sample['commit_headroom_mib']<2048 else 0
        with (out/'telemetry.jsonl').open('ab') as f:f.write(R.canonical(sample)+b'\n')
        need(low<3 and sample['disk_free']>=R.DISK_FLOOR,'SUSTAINED_HOST_RESOURCE_PRESSURE')
    try:
        # The strict provenance check is metadata-only for the already prepared native artifacts.
        receipt['provenance']=ready_windows()
        receipt['before']=idle_snapshot()
        free_port()
        from windows_job import arm_owned_job
        try: arm_owned_job(b['job_id'])
        except RuntimeError as e:raise Stop(str(e)) from None
        timer=threading.Timer(STARTUP+GENERATE+15,hard_stop);timer.daemon=True;timer.start()
        cfg=R.config(out); cfgp=out/'strata-config.json'; atomic(cfgp,cfg); ready=out/'ready.json'
        argv=[str(R.PY),'-B',str(R.CONTROL/'serve'/'server.py'),'--engine','strata','--config',str(cfgp),'--host','127.0.0.1',
              '--port',str(PORT),'--strict-model','--offline','--no-fit-max-tokens','--ready-file',str(ready)]
        env=local_env(out); t0=time.monotonic();until=t0+STARTUP
        with (out/'server.log').open('wb') as log:
            p=subprocess.Popen(argv,cwd=out,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                               creationflags=subprocess.CREATE_NO_WINDOW)
        receipt.update(server_pid=p.pid,status='WAITING_READY');atomic(out/'in-progress.json',receipt)
        while time.monotonic()<until:
            need(p.poll() is None,'OWNED_STRATA_EXITED_BEFORE_READY')
            if ready.is_file():
                try:read=parse(ready.read_bytes())
                except ValueError:pass
                else:break
            sample('startup');time.sleep(SAMPLE)
        else:raise Stop('OWNED_STRATA_STARTUP_TIMEOUT')
        keys=('pid','bound_host','bound_port','model_id','model_state','api_state')
        need(tuple(read.get(k) for k in keys)==(p.pid,'127.0.0.1',PORT,MODEL,'ready','ready'),'WRONG_READY_MODEL_PORT_OR_OWNER')
        h=json_http(PORT,'/health'); m=json_http(PORT,'/v1/models')
        need((h.get('model'),h.get('max_context'),h.get('images'),h.get('loaded'))==(MODEL,CTX,False,True) and
             [(x.get('id'),x.get('context_length')) for x in m.get('data',[])]==[(MODEL,CTX)],'WRONG_ACTIVE_BACKEND_OR_PROFILE')
        pre=json_http(PORT,'/metrics')
        need(not pre.get('requests') and pre.get('live',{}).get('queued')==0,'FRESH_ISOLATED_SERVER_REQUEST_HISTORY_REQUIRED')
        receipt.update(ready_ms=round((time.monotonic()-t0)*1000),post_count=1,status='POSTED_ONCE')
        atomic(out/'in-progress.json',receipt)
        shared={};thread=threading.Thread(target=actual_generation,args=(b,shared),daemon=True);thread.start()
        deadline=time.monotonic()+GENERATE+2
        while not shared.get('done'):
            need(time.monotonic()<deadline and p.poll() is None,'OWNED_STRATA_GENERATION_TIMEOUT_OR_EXIT')
            sample('generation');thread.join(SAMPLE)
        need('error' not in shared,shared.get('error','GENERATION_FAILED'))
        metrics=json_http(PORT,'/metrics')
        seen=metrics.get('requests',[])
        need(type(seen) is list and len(seen)==1,'GENERATION_METRICS_NOT_SINGLE_REQUEST')
        row=seen[0]; usage=shared['usage']
        need((row.get('prompt_tokens'),row.get('output_tokens'),row.get('finish'),row.get('reused'))==
             (usage['prompt_tokens'],usage['completion_tokens'],'stop',0),'ENGINE_METRICS_DO_NOT_MATCH_API_USAGE')
        receipt['metrics']={k:row.get(k) for k in ('prompt_ms','decode_ms','decode_tok_s','first_engine_token_s','output_tokens','prompt_tokens','reused','drafts_offered','drafts_accepted')}
        receipt['engine_spec']={k:metrics.get('engine',{}).get(k) for k in ('spec','lookup','drafting','context','images','version','kv')}
        logs='\n'.join((out/n).read_text(encoding='utf-8',errors='replace') for n in ('server.log','engine.log')).lower()
        need(any('ple on, table' in l and R.SOURCES[1][0].lower() in l for l in logs.splitlines()) and
             R.TRUNK.name.lower() in logs,'PINNED_RUNTIME_TRUNK_OR_PLE_UNPROVEN')
        result={'schema':RESPONSE,'job_id':b['job_id'],'request_sha256':b['request_sha256'],'status':'COMPLETE','backend':'strata',
                'model_id':MODEL,'execution_id':shared['execution_id'],'finish_reason':'stop','usage':usage,
                'elapsed_ms':shared['elapsed_ms'],'report':shared['report']}
        receipt.update(ttft_visible_ms=shared['ttft_ms'],execution_id=shared['execution_id'])
    except Exception as e:
        result=blocked(b,error_code(e))
    finally:
        if p is not None:
            try:
                if p.poll() is None:p.terminate()
                receipt['owned_server_exit']=p.wait(timeout=5)
            except (OSError,subprocess.TimeoutExpired):receipt['owned_server_exit']='WINDOWS_JOB_CLOSE'
            try:
                with socket.create_connection(('127.0.0.1',PORT),timeout=1):
                    receipt['loopback_listener_closed']=False
            except ConnectionRefusedError:receipt['loopback_listener_closed']=True
            except OSError:receipt['loopback_listener_closed']=None
            if receipt['loopback_listener_closed'] is not True:
                result=blocked(b,'OWNED_LISTENER_CLEANUP_NOT_CONFIRMED')
        if timer:timer.cancel()
        if samples:receipt['sampled_hardware']={'samples':len(samples),'max_vram_used_mib':max(x['vram_used_mib'] for x in samples),
            'min_ram_available_mib':min(x['ram_available_mib'] for x in samples),'min_commit_headroom_mib':min(x['commit_headroom_mib'] for x in samples)}
        receipt['worker_wall_ms']=round((time.monotonic()-started)*1000)
        terminal(out,receipt,result)
    return result

def main(argv=None):
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--root-owns-idle-gpu',action='store_true'); a.add_argument('--inspect-only',action='store_true')
    x=a.parse_args(argv);b=None
    try:
        if x.inspect_only:
            evidence=ready_windows(); s=idle_snapshot();free_port()
            result={'status':'PREFLIGHT_READONLY','resources':s,'artifact_provenance':evidence,'loopback_port_free':PORT}
        else:
            raw=sys.stdin.buffer.readline(MAX_INPUT+1)
            need(0<len(raw)<=MAX_INPUT and raw.endswith(b'\n'),'INVALID_OR_UNTERMINATED_STDIO_REQUEST')
            b=parse(raw); check_request(b)
            need(x.root_owns_idle_gpu,'ROOT_OWNED_IDLE_GPU_LEASE_REQUIRED')
            result=run(b)
    except Exception as e:result=blocked(b,error_code(e))
    sys.stdout.buffer.write(R.canonical(result)+b'\n');sys.stdout.buffer.flush()
    return 0 if result.get('status') in ('COMPLETE','PREFLIGHT_READONLY') else 2

if __name__=='__main__':raise SystemExit(main())
