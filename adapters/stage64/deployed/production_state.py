"""Production state for the existing localhost Strata V3 adapter.

One inference in flight. Open-ended service lifetime, bounded requests and replay
storage. Never forwards unverified native tool data, never executes any tool here.
"""
from collections import OrderedDict, deque
from pathlib import Path
import math
import re
import threading
import time
import uuid

import stage63_external_provider as v3
from stage63_profile import (canonical, canonical_call, check, content_bytes, content_text,
                            finite_tool_definitions, prove_result, sha, parse, Reject)
from stage63_sse import OUTPUT, response_bytes, NativeTool, NATIVE_NAME, bionic_call
from stage63_streaming import Worker, StreamAbort

MAX_HISTORY = 128
REPLAY_TTL = 1800
MAX_REPLAYS = 24
MAX_QUEUED = 4
PROGRESS = re.compile(r'^\[strata\] answering: ([\d,]+) of max ([\d,]+) tokens, (\d+(?:\.\d+)?) tok/s, (\d+) s\s*$')
PREFILL = re.compile(r'^\[strata\] reading the prompt: ([\d,]+) of ([\d,]+) tokens, (\d+) s so far\s*$')
ERROR = re.compile(r'^[A-Z][A-Z0-9_]{1,95}$')
SAFE_SYSTEM = ("Use the user's current authorized work context. Use only the tools offered by Bionic. "
               "Honor the task scope and the application's approvals. Do not claim a tool ran without its result.")

def native_tools(raw):
    if raw is None:return [],()
    check(type(raw) is list and len(raw)<=128,'UNBOUNDED_TOOL_SUITE')
    defs=[]
    seen=set()
    for row in raw:
        check(type(row) is dict and row.get('type')=='function' and type(row.get('function')) is dict,'BAD_TOOL_DEFINITION')
        f=row['function'];name=f.get('name')
        check(isinstance(name,str) and NATIVE_NAME.fullmatch(name) and name not in seen,'BAD_OR_DUPLICATED_PERMITTED_TOOL')
        args=f.get('parameters',{'type':'object','properties':{}})
        desc=f.get('description','')
        check(type(args) is dict and type(desc) is str and len(content_bytes(desc))<=32768,'BAD_TOOL_SCHEMA')
        defs.append({'type':'function','function':{'name':name,'description':desc,'parameters':args}})
        seen.add(name)
    return defs,tuple(NativeTool(x['function']['name']) for x in defs)


def log_number(value):
    return int(value.replace(',', ''))

def project(body, profile, issued):
    check(type(body) is dict and body.get('model') == profile.model_id, 'WRONG_EXACT_MODEL')
    check(type(body.get('stream', False)) is bool and type(body.get('n', 1)) is int
          and body.get('n', 1) == 1, 'BAD_COMPLETION_MODE')
    check(not any(k in body for k in ('functions','function_call','mcp','strata_mcp','strata_predict','logprobs','audio'))
          and body.get('modalities') in (None,[],['text']), 'UNSUPPORTED_REQUEST_EXTENSION')
    raw = body.get('messages')
    check(type(raw) is list and 1 <= len(raw) <= MAX_HISTORY, 'BAD_MESSAGE_HISTORY')
    out = [{'role':'system','content':SAFE_SYSTEM}]
    pending = None
    used = set()
    app_rules = []
    for m in raw:
        check(type(m) is dict and m.get('role') in ('user','assistant','tool','system','developer'), 'BAD_MESSAGE_ROLE')
        role = m['role']
        if role in ('system','developer'):
            t=content_text(m.get('content'),maximum=profile.limits.max_user_bytes)
            if t.strip():app_rules.append(t)
            continue
        if role in ('user','assistant') and not m.get('tool_calls'):
            check(pending is None,'TOOL_RESULT_NOT_RETURNED')
            t = content_text(m.get('content'),maximum=profile.limits.max_user_bytes)
            # Strip only known Bionic environment banners, not arbitrary XML user input.
            if role=='user' and t.lstrip().startswith(('<environment_context>', '<bionic_environment_context>')) and v3.is_drop_only_envelope(t.strip(),'__STAGE64_NEVER__'):
                continue
            if t.strip():
                out.append({'role':role,'content':t})
            continue
        if role == 'assistant':
            seq=m.get('tool_calls')
            check(pending is None and type(seq) is list and 1<=len(seq)<=8,'UNISSUED_ASSISTANT_HISTORY')
            normalized=[]
            for item in seq:
                prior=issued.get(item.get('id')) if type(item) is dict and isinstance(item.get('id'),str) else None
                check(prior is not None,'UNISSUED_TOOL_CALL_REPLAY')
                normalized.append(bionic_call(item,(prior[1],)))
            ids=tuple(c['id'] for c,_ in normalized)
            check(len(set(ids))==len(ids),'DUPLICATE_NATIVE_TOOL_CALL')
            origin=sha(canonical(out[1:]))
            check(all(cid not in used and issued.get(cid)==(c,t,origin,ids)
                      for cid,(c,t) in zip(ids,normalized)),'UNISSUED_TOOL_CALL_REPLAY')
            used.update(ids)
            pending=(dict(zip(ids,normalized)),{})
            out.append({'role':'assistant','content':None,'tool_calls':[c for c,_ in normalized]})
        elif role == 'tool':
            cid=m.get('tool_call_id')
            check(pending is not None and type(cid) is str and cid in pending[0] and cid not in pending[1]
                  and not m.get('tool_calls'),'UNBOUND_NATIVE_TOOL_RESULT')
            target=pending[0][cid][1]
            if isinstance(target,NativeTool):
                verified=content_text(m.get('content'),joiner='',maximum=profile.limits.max_user_bytes)
            else:
                verified,_=prove_result(m.get('content'),target)
            pending[1][cid]=verified
            if len(pending[1])==len(pending[0]):
                out.extend({'role':'tool','tool_call_id':i,'content':pending[1][i]} for i in pending[0])
                pending=None
        else:
            check(False,'UNSUPPORTED_NATIVE_TOOL_TURN')
    check(pending is None and len(out)>=2 and out[1]['role']=='user' and out[-1]['role'] in ('user','tool'),'MISSING_CURRENT_USER_OR_RESULT')
    if app_rules:out[0]['content']='\n\n'.join([*app_rules,SAFE_SYSTEM])
    choice=body.get('tool_choice','auto')
    check(choice in ('auto',None,'none'),'FORCED_TOOL_CHOICE_NOT_ALLOWED')
    user_turn=next(m['content'] for m in reversed(out) if m['role']=='user')
    # The pinned review's narrow evidence rules apply to that explicit task, not to the provider.
    named=[t for t in profile.targets if t.path in user_turn]
    if named:
        suffix=out[max(i for i,m in enumerate(out) if m['role']=='user')+1:]
        completed={issued[m['tool_call_id']][1].target_id for m in suffix if m['role']=='tool'}
        targets=tuple(t for t in sorted(named,key=lambda t:user_turn.index(t.path)) if t.target_id not in completed)
        targets=targets if choice!='none' else ()
        defs=finite_tool_definitions(body.get('tools'),targets)
        offered=tuple(t for t in targets if any(x['function']['name']==t.wire_name for x in defs))
    else:
        defs,offered=native_tools(body.get('tools') if choice!='none' else None)
    request={'model':profile.model_id,'messages':out,'temperature':0,'top_p':1,
             'max_completion_tokens':OUTPUT,'chat_template_kwargs':{'enable_thinking':False},
             'stream':True,'stream_options':{'include_usage':True},'parallel_tool_calls':False}
    if defs:
        request.update(tools=defs,tool_choice='auto')
    check(len(canonical(request))<=profile.limits.request_bytes,'UPSTREAM_REQUEST_TOO_LARGE')
    return request,offered

def guard_unchanged_freefall_dry_run(messages,batch):
    # The normalized history has already passed issued-call/chain validation.
    # Limit this stop condition to the immediate, single-tool continuation:
    # an exact repeat of the read-only, empty dry-run observation with no
    # intervening user turn, tool action, tasks, or new parameters.
    if len(messages)<2:return
    prior,result=messages[-2:]
    if prior.get('role')!='assistant' or result.get('role')!='tool':return
    calls=prior.get('tool_calls',[])
    if len(calls)!=1 or calls[0]['id']!=result.get('tool_call_id'):return
    fn=calls[0]['function']
    if fn['name']!='call_mcp_tool':return
    try:
        args=parse(fn['arguments'])
        expected={'mcp_name':'Freefall','tool_name':'freefall_observe','params_json':'{}'}
        if args!=expected:return
        receipt=parse(result['content'])
    except Reject:
        return
    if not (type(receipt) is dict and set(receipt)=={'seq','mode','tasks'} and
            type(receipt['seq']) is int and receipt['seq']>=0 and
            receipt['mode']=='dry-run' and receipt['tasks']==[]):return
    # Reject the entire proposed batch before issuing any new IDs or relaying
    # any wire response. This adapter does not execute or reconfigure Freefall.
    check(not any(isinstance(target,NativeTool) and call['function']==fn
                  for call,target in batch),'FREEFALL_NO_PROGRESS_DRY_RUN')

class ProductionState:
    def __init__(self,profile,bearer,models,upstream,live_log=None,resource_log=None,readiness=None):
        self.profile,self.bearer,self.models,self.upstream=profile,bearer,models,upstream
        self.live_log,self.resource_log=live_log,resource_log
        self.readiness=readiness
        self.lock=threading.RLock()
        self.jobs=OrderedDict()
        self.issued=OrderedDict()
        self.events=deque(maxlen=40)
        self.active=None;self.pending=deque();self.counter=0;self.last_error=None
        self.last=None
    def reject(self,code):
        if code not in ('ANOTHER_COMPLETION_IN_FLIGHT','UNAUTHORIZED'):
            with self.lock:
                self.last_error={'code':code if ERROR.fullmatch(code) else 'UNKNOWN','at':v3.instant()}
    def admit(self,body,octets):
        with self.lock:
            req,offered=project(body,self.profile,self.issued)
            key=sha(canonical(req))
            now=time.monotonic()
            for k,j in list(self.jobs.items()):
                if j['worker'].done.is_set() and now-j['until']>REPLAY_TTL:
                    del self.jobs[k]
            if key in self.jobs:
                j=self.jobs[key]
                return j['worker'],body.get('stream',False),j['index'],max(j['until'],now+5),True
            predecessor=self.pending[-1] if self.pending else (
                self.active if self.active and not self.active['worker'].done.is_set() else None)
            check(len(self.pending)<MAX_QUEUED,'COMPLETION_QUEUE_FULL')
            while len(self.jobs)>=MAX_REPLAYS:
                completed=next((k for k,j in self.jobs.items() if j['worker'].done.is_set()),None)
                check(completed is not None,'COMPLETION_QUEUE_FULL')
                del self.jobs[completed]
            self.counter+=1
            j={'id':str(uuid.uuid4()),'index':self.counter,'until':now+self.profile.limits.per_request_seconds,
               'monotonic':now,'epoch':time.time(),'started_at':v3.instant(),'state':'QUEUED' if predecessor else 'PREFILL',
               'disconnections':0,'backend_connected':False,'progress':{},'usage':None,'tool':None,'abort':StreamAbort()}
            if predecessor:
                self.pending.append(j)
            else:
                self.active=j
            j['worker']=Worker(lambda:self.run_in_order(j,req,offered,predecessor))
            self.jobs[key]=j
            j['worker'].start()
            return j['worker'],body.get('stream',False),j['index'],j['until'],False
    def run_in_order(self,j,req,offered,predecessor):
        if predecessor:
            predecessor['worker'].wait(max(0,j['until']-time.monotonic()))
        with self.lock:
            if predecessor:
                self.pending.remove(j)
            busy = self.active is not None and self.active is not j and not self.active['worker'].done.is_set()
            if time.monotonic()>=j['until'] or busy or (predecessor and not predecessor['worker'].done.is_set()):
                j['state']='FAILED'
                j['error']='COMPLETION_QUEUE_DEADLINE'
                self.reject(j['error'])
                self.events.append(self.record(j))
                self.save_events()
                check(False,j['error'])
            j['state']='PREFILL'
            now=time.monotonic()
            j['monotonic']=now
            j['started_at']=v3.instant()
            self.active=j
            try:j['log_offset']=self.live_log.stat().st_size if self.live_log else None
            except OSError:j['log_offset']=None
        return self.run(j,req,offered)
    def run(self,j,req,offered):
        try:
            x=self.upstream(req,self.profile,offered,j['until'],j['abort'])
            with self.lock:
                if x['tool']:
                    batch=x['batch']
                    guard_unchanged_freefall_dry_run(req['messages'],batch)
                    ids=tuple(c['id'] for c,_ in batch)
                    check(all(i not in self.issued for i in ids),'DUPLICATE_UPSTREAM_TOOL_ID')
                    origin=sha(canonical(req['messages'][1:]))
                    for i,(call,target) in zip(ids,batch):
                        self.issued[i]=(call,target,origin,ids)
                    while len(self.issued)>512:self.issued.popitem(last=False)
                    j['tool']=batch[0][1].wire_name
                    j['tool_call_count']=len(batch)
                j.update(state='TOOL_CALL' if x['tool'] else 'COMPLETED',usage=x['usage'],
                         finish=x['finish'],engine_request_id=x['id'],ttft_ms=x['ttft_ms'],
                         backend_wall_ms=x['backend_wall_ms'])
            return {**x,'wire_nonstream':response_bytes(x,False,self.profile.model_id),
                    'wire_sse':response_bytes(x,True,self.profile.model_id)}
        except Exception as e:
            with self.lock:
                j['state']='FAILED'; j['error']=v3.public_error(e); self.reject(j['error'])
            raise
        finally:
            with self.lock:
                self.last=self.record(j)
                self.events.append(self.last)
                self.save_events()

    def save_events(self):
        if self.live_log:
            dest=self.live_log.parent/'adapter-events.json'
            tmp=dest.with_suffix('.partial')
            try:
                tmp.write_bytes(canonical(list(self.events)))
                tmp.replace(dest)
            except OSError:
                self.reject('ADAPTER_EVENT_WRITE_FAILED')
    def stream_note(self,index,**kw):
        with self.lock:
            for j in self.jobs.values():
                if j['index']==index:
                    j['progress'].update(kw);break
    def note_client(self,index,disconnected=False,final_delivered=False):
        with self.lock:
            for j in self.jobs.values():
                if j['index']==index:
                    j['disconnections']+=int(disconnected)
                    j['delivered']=bool(j.get('delivered') or final_delivered)
                    if j['state']=='TOOL_CALL' and not disconnected:
                        j['state']='TOOL_RUNNING'
                    for k,e in enumerate(self.events):
                        if e['id']==j['id']:
                            self.events[k]=self.record(j)
                            self.save_events()
                            break
                    break
    def record(self,j):
        fields=('id','index','started_at','state','usage','tool','error','finish','engine_request_id',
                'ttft_ms','backend_wall_ms','disconnections','delivered','tool_call_count')
        return {k:j[k] for k in fields if k in j}
    @staticmethod
    def tail(path,n=12000):
        if not path or not path.is_file():return ''
        with path.open('rb') as f:
            size=f.seek(0,2); f.seek(max(0,size-n))
            return f.read(n).decode('utf-8',errors='replace')
    def healthy(self):
        if self.readiness is None:return None
        try:return bool(self.readiness())
        except Exception:return False
    def telemetry(self):
        connected=self.healthy()
        with self.lock:
            j=self.active
            current=self.record(j) if j else {'state':'READY' if connected else 'UNKNOWN'}
            if j and not j['worker'].done.is_set():
                current.update(j.get('measured_progress',{}))
                current['elapsed_s']=round(time.monotonic()-j['monotonic'],1)
                # Engine log rows carry elapsed time; require correlation to current turn
                # by observing an append offset captured at admission, not wall time alone.
                p=self.live_log
                offset=j.get('log_offset')
                if p and offset is not None:
                    try:
                        with p.open('rb') as f:
                            sz=f.seek(0,2)
                            if sz>=offset:
                                f.seek(max(offset,sz-24000))
                                t=f.read(24000).decode('utf-8',errors='replace')
                            else:t=''
                        for l in reversed(t.splitlines()):
                            m=PREFILL.fullmatch(l)
                            if m:
                                seen,total,elapsed=map(log_number,m.groups())
                                if 0<seen<=total<=self.profile.limits.context and elapsed<=current['elapsed_s']+2:
                                    current.update(input_tokens=total,prefill_tokens=seen,
                                                   prefill_tok_s=round(seen/elapsed,2) if elapsed else None)
                                    current['last_engine_progress_s']=elapsed
                                break
                        for l in reversed(t.splitlines()):
                            m=PROGRESS.fullmatch(l)
                            if m:
                                n,limit,speed,elapsed=m.groups()
                                if log_number(limit)==OUTPUT and log_number(n)<=OUTPUT and int(elapsed)<=current['elapsed_s']+2:
                                    current.update(state='GENERATING',output_tokens=log_number(n),decode_tok_s=float(speed),
                                                   last_engine_progress_s=int(elapsed))
                                break
                    except OSError:pass
                j['measured_progress']={k:current[k] for k in ('state','input_tokens','output_tokens','prefill_tokens','prefill_tok_s','decode_tok_s','last_engine_progress_s') if k in current}
            if type(current.get('input_tokens')) is int and type(current.get('output_tokens')) is int:
                current['actual_context_tokens']=current['input_tokens']+current['output_tokens']
            elif type(current.get('usage')) is dict:
                current['actual_context_tokens']=current['usage'].get('total_tokens')
                current['input_tokens']=current['usage'].get('prompt_tokens')
                current['output_tokens']=current['usage'].get('completion_tokens')
                current['cached_tokens']=(current['usage'].get('prompt_tokens_details') or {}).get('cached_tokens')
            samples=None
            try:
                line=self.tail(self.resource_log).splitlines()[-1]
                import json
                raw=json.loads(line)
                samples={k:raw.get(k) for k in ('at','ram_available_mib','commit_headroom_mib','cpu_util_pct',
                           'vram_used_mib','vram_free_mib','vram_total_mib','gpu_util_pct')}
            except (OSError,ValueError,IndexError):pass
            return {'schema':'bionic.strata-live/1','connection':('CONNECTED' if connected else 'DISCONNECTED' if connected is False else 'UNKNOWN'),'model':self.profile.model_id,
                    'context_window':self.profile.limits.context,'output_limit':OUTPUT,
                    'observed_at':v3.instant(),'request':current,'queue_depth':len(self.pending),
                    'hardware':samples,'last_error':self.last_error}

class ProductionHandler(v3.Handler):
    def do_GET(self):
        if self.path in ('/v1/models','/health'):
            if not self.authorized():return self.fail(401,'UNAUTHORIZED')
            if not self.server.state.healthy():return self.fail(503,'STRATA_BACKEND_NOT_READY')
        if self.path=='/stage64/status':
            if not self.authorized():return self.fail(401,'UNAUTHORIZED')
            return self.reply(200,canonical(self.server.state.telemetry()))
        return super().do_GET()

class ProductionServer(v3.LoopbackGuard):
    def finish_request(self,request,client_address):
        self.RequestHandlerClass=ProductionHandler
        return super().finish_request(request,client_address)
