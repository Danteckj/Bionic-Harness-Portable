#!/usr/bin/env python3
"""Local MCP stdio for Bionic. The default CLI retains the Stage 3 contract."""
import argparse
import json
import os
import re
import sqlite3
import stat
import sys
import time
from pathlib import Path
import harness as h
from reconcile import Busy, execution_lock, recover
from shared_memory import Memory

PROTOCOLS={'2024-11-05','2025-03-26','2025-06-18','2025-11-25'}
ROOT=Path(__file__).resolve().parent
LIMIT=16384
TASK_PATTERN=r'^[A-Za-z0-9][A-Za-z0-9_.:-]{1,79}$'
TASK=re.compile(TASK_PATTERN)
CODE=re.compile(r'^[A-Z][A-Z_0-9]{0,63}$')
LABEL=re.compile(r'^[A-Za-z0-9 ()+_.-]{1,100}$')
MODEL=re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_+./:-]{0,129}$')
SHA=re.compile(r'^[0-9a-f]{64}$')
PILOT='stage4-synthetic-pilot'
PILOT_HASH='6f832cadf5e4032652f523d7577798926d9f8178c5ba270b5151c7d69acbcde4'
STATES={'QUEUED','RUNNING','PASS','FAIL','BLOCKED','CANCELLED'}

def compact(x):return json.dumps(x,ensure_ascii=False,separators=(',',':'),sort_keys=True,allow_nan=False)
def require(value,fmt,label):
    if not isinstance(value,str) or not fmt.fullmatch(value): raise ValueError('invalid '+label)
    return value

def tool(name,desc,props,required,read):
    return {'name':name,'description':desc,'inputSchema':{'type':'object','properties':props,'required':required,'additionalProperties':False},'annotations':{'readOnlyHint':read}}
string={'type':'string'}
TOOLS=[
 tool('task_status','Read a registered local pilot task.',{'task':string},['task'],True),
 tool('memory_get','Read current revision from explicit project memory.',{'project':string,'key':string},['project','key'],True),
 tool('memory_put','Append a bounded project note using an expected revision, 0 to create.',{'project':string,'key':string,'body':string,'expected':{'type':'integer'}},['project','key','body','expected'],False),
 tool('run_fixed_pilot','Run one predeclared synthetic Codex pilot, never accepts prompts or paths.',{},[],False)
]
REF={'type':'string','pattern':TASK_PATTERN,'minLength':2,'maxLength':80}
REASONS={
  'DISK_LOW','PROVIDER_LIMIT','AUTH_BLOCKED','NO_PROGRESS','DEADLINE','REPEAT_FAILED',
  'TOOL_UNAVAILABLE','SHARED_CONTEXT_EXHAUSTED','INTERRUPTED','CONTEXT_ROTATE',
  'CLI_OR_WORKSPACE_MISSING','ADAPTER_ERROR','MISSING_LIVE_PROOF','ARTIFACT_FAILED',
  'CLI_ERROR','TRANSPORT','SANDBOX_OR_PERMISSION','UNSUPPORTED_MODEL','INVALID_THREAD_PROOF',
  'INVALID_TURN_PROOF','UNRESUMABLE_SESSION','RESUME_ARTIFACT_CONFLICT',
  'RESUME_ARTIFACT_ALREADY_EXISTS','STALE_QUEUED_NOT_LAUNCHED',
  'EXECUTOR_EXITED_WITHOUT_VERIFIED_RESULT','OWNED_QUEUE_CANCELLED',
}
RECONCILIATION={
 'ALREADY_TERMINAL','NOT_STALE','STATE_CHANGED','UNKNOWN_EXECUTOR','BLOCKED_NOT_LAUNCHED',
 'ALIVE_EXECUTOR','UNVERIFIED_TERMINAL_RECORD','RECOVERED_PASS','BLOCKED_EXECUTOR_EXITED','ALIVE_EXECUTOR_LOCK',
}
def by_task(name,desc,read=True):return tool(name,desc,{'task':REF},['task'],read)
STAGE4_TOOLS=[
 tool('submit_task','Submit only the fixed synthetic pilot, if explicitly enabled on this Gateway. No prompts, paths or commands.',
      {'task_type':{'type':'string','enum':[PILOT]}},['task_type'],False),
 by_task('get_task_status','Read an owned task by its ID or key.'),
 tool('list_tasks','List owned pilot records. No prompt, path, or credential data.',{'limit':{'type':'integer','minimum':1,'maximum':20}},[],True),
 by_task('get_task_result','Get safe result metadata. A verified result is checked again.'),
 by_task('cancel_task','Cancel only an owned unlaunched QUEUED record. No process signals.',False),
 by_task('get_artifacts','List names, sizes and checksums of reverified owned artifacts.'),
 tool('get_system_status','Read a bounded Mac and Windows resource observation.',{},[],True),
 tool('get_gpu_status','Read resource telemetry, not an admission or GPU reservation.',{},[],True),
 tool('list_models','List verified model inventory from the worker or report unavailable.',{},[],True),
 by_task('get_checkpoint','Read safe checkpoint metadata, never transcript or host paths.'),
 by_task('resume_task','Safely reconcile this existing task only. No new or replayed execution.',False),
 by_task('verify_task','Independently reverify the owned LIVE artifact and executor evidence.'),
]

class Denied(Exception):
    def __init__(self,reason,**details):
        self.payload={'status':'BLOCKED','reason':reason,**details}
        super().__init__(reason)

def decode(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            if k in d:raise ValueError('duplicate JSON key')
            d[k]=v
        return d
    def constant(_):raise ValueError('non-finite JSON number')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)

def safe_record(path,limit):
    with _safe_file(path) as f:
        meta=os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or meta.st_size>limit:raise ValueError('unsafe record')
        raw=f.read(limit+1)
        if len(raw)>limit:raise ValueError('oversize record')
    obj=decode(raw)
    if type(obj) is not dict:raise ValueError('invalid record')
    return obj

def _safe_file(path):
    return os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb')

def valid_args(schema,args):
    if type(args) is not dict:return False
    ps=schema['properties']
    if set(args)-ps.keys() or set(schema['required'])-args.keys():return False
    for key,value in args.items():
        spec=ps[key]
        if spec['type']=='string':
            if type(value) is not str:return False
            if len(value)<spec.get('minLength',0) or len(value)>spec.get('maxLength',LIMIT):return False
            if 'pattern' in spec and not re.fullmatch(spec['pattern'],value):return False
            if 'enum' in spec and value not in spec['enum']:return False
        elif spec['type']=='integer':
            if type(value) is not int or not spec['minimum']<=value<=spec['maximum']:return False
        else:return False
    return True

def fixture():
    try:
        p=ROOT/'fixtures'/'stage4-mcp-pilot.json'
        if p.parent.is_symlink():raise ValueError('unsafe fixture directory')
        o=safe_record(p,4096)
        if h.digest(h.jsonline(o))!=PILOT_HASH:raise ValueError('unrecognized fixture')
        return o
    except (OSError,ValueError,TypeError,RecursionError):raise Denied('PILOT_FIXTURE_UNVERIFIED') from None

def _nat(v):
    return v if type(v) is int and 0<=v<=2**63-1 else None
def _number(v):
    return v if type(v) in (int,float) and 0<=v<10**13 else None
def _reason(v):
    return v if type(v) is str and v in REASONS else ('UNCLASSIFIED_FAILURE' if v is not None else None)
def _coded(v):
    return v if type(v) is str and CODE.fullmatch(v) else None

class Stage4:
    def __init__(self,base,allow_pilot_submit):
        self.base=Path(base).absolute()
        self.allow_pilot_submit=allow_pilot_submit
        self.snapshot=None

    def _row(self,reg,ref,spec):
        with reg.connect() as c:
            r=c.execute('''SELECT id,key,status,updated,result FROM jobs
                           WHERE (id=? OR key=?) AND key=? AND spec_hash=?''',
                        (ref,ref,spec['key'],PILOT_HASH)).fetchone()
        if not r:raise Denied('UNKNOWN_TASK')
        o=dict(r)
        if not h.valid_id(o['id']) or o['status'] not in STATES:raise Denied('TASK_RECORD_INVALID')
        o['result']=decode(o['result'])
        if type(o['result']) is not dict:raise Denied('TASK_RECORD_INVALID')
        return o

    @staticmethod
    def _public(row):
        return {'task_id':row['id'],'key':row['key'],'task_status':row['status'],
                'updated':_number(row['updated']),'reason':_reason(row['result'].get('reason'))}

    @staticmethod
    def _job(reg,row):
        p=reg.base/row['id']
        if p.is_symlink():raise Denied('TASK_WORKSPACE_UNVERIFIED')
        return p

    def _proof(self,job,result,reg,spec):
        if (job.is_symlink() or result.get('workspace_owner_id')!=job.name
            or result.get('spec_expected_sha256')!=spec['sha256']
            or result.get('artifact')!=str(job/'work'/spec['artifact'])):
            raise ValueError('fixture ownership mismatch')
        launch=safe_record(job/'launch-intent.json',8192)
        if launch.get('local_only') is not True:raise ValueError('not an owned local launch')
        h.recover_proof(job,result,reg)

    def _verify(self,reg,row,spec):
        if row['status']!='PASS':raise Denied('NO_VERIFIED_ARTIFACT',task=self._public(row))
        try:
            self._proof(self._job(reg,row),row['result'],reg,spec)
            v=row['result']['verification']
            return {'name':spec['artifact'],'sha256':spec['sha256'],'bytes':v['bytes'],'evidence':'LIVE'}
        except (OSError,ValueError,KeyError,TypeError,RecursionError):
            raise Denied('VERIFICATION_FAILED',task_id=row['id']) from None

    def call(self,n,args):
        t=next((x for x in STAGE4_TOOLS if x['name']==n),None)
        if not t or not valid_args(t['inputSchema'],args):raise ValueError('invalid tool name or arguments')
        if n in {'get_system_status','get_gpu_status','list_models'}:return self.resources(n)
        spec=fixture()
        reg=h.Registry(self.base)
        if n=='list_tasks':
            with reg.connect() as c:
                rs=c.execute('SELECT id FROM jobs WHERE key=? AND spec_hash=? ORDER BY updated DESC LIMIT ?',
                             (spec['key'],PILOT_HASH,args.get('limit',20))).fetchall()
            return {'status':'OK','tasks':[self._public(self._row(reg,r['id'],spec)) for r in rs]}
        if n=='submit_task':
            if not self.allow_pilot_submit:raise Denied('PILOT_SUBMIT_DISABLED')
            try:jid,created=reg.enqueue(spec)
            except ValueError as e:
                reason={'idempotency key conflict':'TASK_KEY_CONFLICT',
                        'another task is active; reconcile its status, do not duplicate':'ACTIVE_TASK_GUARD'}.get(str(e),'SUBMIT_BLOCKED')
                raise Denied(reason) from None
            if created:
                try:h.run(reg,jid,spec)
                except ValueError:
                    # If cancel wins before run_locked's CAS, no worker was started.
                    if self._row(reg,jid,spec)['status']!='CANCELLED':raise
            row=self._row(reg,jid,spec)
            out={'status':'OK','task':self._public(row),'reused':not created}
            if row['status']=='PASS':out['artifact']=self._verify(reg,row,spec)
            if row['status'] in {'FAIL','BLOCKED','CANCELLED'}:
                return {**out,'status':'BLOCKED','reason':out['task']['reason'] or 'TASK_NOT_COMPLETED'}
            return out
        row=self._row(reg,args['task'],spec)
        public=self._public(row)
        if n=='get_task_status':
            # Reports the registry state, not independent evidence of acceptance.
            return {'status':'OK','task':public,'verification':'NOT_RUN'}
        if n in {'verify_task','get_artifacts'}:
            v=self._verify(reg,row,spec)
            return ({'status':'OK','task':public,'artifacts':[v]} if n=='get_artifacts'
                    else {'status':'OK','task':public,'verification':'PASS','artifact':v})
        if n=='get_task_result':
            out={'status':'OK','task':public,'result':{'events':_nat(row['result'].get('events'))}}
            if row['status']=='PASS':
                out['result']['artifact']=self._verify(reg,row,spec)
                out['result']['executor_thread_id']=row['result']['codex_thread_id']
            elif row['status'] in {'QUEUED','RUNNING'}:
                return {**out,'status':'BLOCKED','reason':'RESULT_PENDING'}
            elif row['status'] in {'FAIL','BLOCKED','CANCELLED'}:
                return {**out,'status':'BLOCKED','reason':public['reason'] or 'TASK_NOT_COMPLETED'}
            return out
        if n=='cancel_task':
            if row['status']=='CANCELLED':return {'status':'OK','task':public,'reused':True}
            if row['status']!='QUEUED':raise Denied('CANCEL_REQUIRES_UNLAUNCHED_QUEUE',task=public)
            try:
                with execution_lock(self._job(reg,row),create=True):
                    row=self._row(reg,row['id'],spec)
                    if row['status']=='CANCELLED':
                        return {'status':'OK','task':self._public(row),'reused':True}
                    if row['status']!='QUEUED':
                        raise Denied('STATE_CHANGED',task=self._public(row))
                    for f in ('launch-intent.json','executor.json','result.json','events.jsonl'):
                        try:os.lstat(self._job(reg,row)/f)
                        except FileNotFoundError:continue
                        raise Denied('EXECUTOR_STATE_UNVERIFIED',task=self._public(row))
                    reg.transition(row['id'],'QUEUED','CANCELLED',{'reason':'OWNED_QUEUE_CANCELLED'})
                    return {'status':'OK','task':self._public(self._row(reg,row['id'],spec)),'reused':False}
            except Busy:
                raise Denied('EXECUTOR_LOCK_HELD',task=public) from None
        if n=='get_checkpoint':
            job=self._job(reg,row)
            for fn in ('context-checkpoint.json','checkpoint.json'):
                try:o=safe_record(job/fn,8192)
                except FileNotFoundError:continue
                if o.get('task_id')!=row['id']:raise Denied('CHECKPOINT_OWNERSHIP_UNVERIFIED')
                out={'kind':fn.removesuffix('.json'),'reason':_reason(o.get('reason')),
                     'decision':o.get('decision') if o.get('decision') in h.CHECKPOINTS else None,
                     'model_context_window':_nat(o.get('window')),'enforced_window':_nat(o.get('enforced_window')),
                     'used_last_step':_nat(o.get('used_last_step')),
                     'observed_events':_nat(o.get('observed_events'))}
                return {'status':'OK','task':public,'checkpoint':out}
            raise Denied('NO_CHECKPOINT',task=public)
        if n=='resume_task':
            decision=recover(reg,row['id'],300,lambda job,out,rr:self._proof(job,out,rr,spec),h.atom)
            code=decision.get('reconciliation')
            fresh=self._row(reg,row['id'],spec)
            fields={'task':self._public(fresh),'reconciliation':code if code in RECONCILIATION else 'UNKNOWN',
                    'restarted':False}
            if fresh['status']=='PASS':return {'status':'OK',**fields,'artifact':self._verify(reg,fresh,spec)}
            return {'status':'BLOCKED','reason':'NO_REPLAY_CHECKPOINT_USE_LOCAL_APPROVAL',**fields}
        raise KeyError(n)

    def resources(self,n):
        if self.snapshot is None or time.monotonic()-self.snapshot[0]>=15:
            try:
                import stage4_resources as r
                self.snapshot=(time.monotonic(),r.get_system_status())
            except (ImportError,OSError,ValueError,AttributeError,RuntimeError,TypeError):
                return {'status':'NOT_VERIFIED','reason':'RESOURCE_PROBE_UNAVAILABLE'}
        raw=self.snapshot[1]
        if type(raw) is not dict:return {'status':'NOT_VERIFIED','reason':'RESOURCE_PROBE_INVALID'}
        worker=raw.get('worker')
        worker=worker if type(worker) is dict else {}
        observed=_number(worker.get('observed'))
        age=round(time.time()-observed,2) if observed is not None else None
        fresh=worker.get('source')=='LIVE' and age is not None and 0<=age<=30 and worker.get('host')=='SAMEDI' and not worker.get('problem')
        source={'source':'LIVE' if worker.get('source')=='LIVE' else 'UNVERIFIED','observed':observed,'age_seconds':age,
                'evidence_id':worker['evidence_id'] if type(worker.get('evidence_id')) is str and SHA.fullmatch(worker['evidence_id']) else None}
        if n=='list_models':
            inventory=worker.get('models')
            models=None
            if fresh and isinstance(inventory,(tuple,list)):
                models=[]
                for x in inventory[:50]:
                    if not isinstance(x,(tuple,list)) or len(x)!=2 or type(x[0]) is not str or '..' in x[0] or '://' in x[0] or re.match(r'^[A-Za-z]:',x[0]) or not MODEL.fullmatch(x[0]):
                        return {'status':'NOT_VERIFIED','reason':'MODEL_INVENTORY_INVALID',**source}
                    models.append({'id':x[0],'loaded_instances':_nat(x[1])})
            return {'status':'OK' if models is not None else 'NOT_VERIFIED',
                    'verified':models is not None,'models':models,
                    **({'reason':'MODEL_INVENTORY_UNVERIFIED'} if models is None else {}),**source}
        amounts={k:_nat(worker.get(k)) for k in ('vram_total_mib','vram_free_mib','gpu_percent','ram_total_mib','ram_free_mib',
                  'disk_free_bytes','comfy_running','comfy_pending','blender')}
        gpu_name=worker.get('gpu_name')
        gpu_name=gpu_name if type(gpu_name) is str and LABEL.fullmatch(gpu_name) else None
        gpu=bool(fresh and gpu_name and amounts['vram_total_mib'] and amounts['vram_free_mib'] is not None
                 and amounts['vram_free_mib']<=amounts['vram_total_mib'] and amounts['gpu_percent'] is not None
                 and amounts['gpu_percent']<=100)
        items=worker.get('admission_blockers')
        blockers=[x for x in items[:20] if _coded(x)] if isinstance(items,(tuple,list)) else []
        if not fresh:blockers.append('STALE_OR_UNVERIFIED_OBSERVATION')
        out={**source,'status':'OK' if gpu else 'NOT_VERIFIED','verified':gpu,'gpu_name':gpu_name,
             'worker':'SAMEDI' if worker.get('host')=='SAMEDI' else None,'admission_blockers':blockers,**amounts}
        if n=='get_system_status':
            ctrl=raw.get('controller')
            if type(ctrl) is dict:
                out['controller']={k:ctrl.get(k) if type(ctrl.get(k)) is str and LABEL.fullmatch(ctrl[k]) else None for k in ('os','arch')}
                out['controller'].update({k:_nat(ctrl.get(k)) for k in ('ram_bytes','disk_free_bytes')})
        if not gpu:out['reason']='GPU_TELEMETRY_UNVERIFIED'
        return out

class Server:
    def __init__(self,base=ROOT/'state', *, stage4=False,allow_pilot_submit=False):
        self.base=base;self.init=False;self.ready=False;self.version=None
        self.stage4=Stage4(base,allow_pilot_submit) if stage4 else None
    def dispatch(self,m):
        method=m.get('method')
        p=m.get('params',{})
        if type(p) is not dict:raise ValueError('invalid parameters')
        if method=='initialize':
            wanted=p.get('protocolVersion')
            if self.stage4 and (self.init or type(wanted) is not str or ('id' not in m)
                or any(k in p and type(p[k]) is not dict for k in ('capabilities','clientInfo'))):
                raise ValueError('invalid initialization')
            self.init=True
            self.version=wanted if type(wanted) is str and wanted in PROTOCOLS else '2025-06-18'
            return dict(protocolVersion=self.version,capabilities={'tools':{}},
                        serverInfo={'name':'bionic-harness-stdio','version':'4.0.0' if self.stage4 else '3.0.0'})
        if method=='notifications/initialized' and self.init:
            self.ready=True;return None
        if method=='ping':return {}
        if not self.ready:raise ValueError('initialize first')
        if method=='tools/list':
            if self.stage4 and set(p)-{'_meta'}:raise ValueError('invalid listing parameters')
            return {'tools':STAGE4_TOOLS if self.stage4 else TOOLS}
        if method!='tools/call':raise KeyError('unknown MCP method')
        n=p.get('name'); args=p.get('arguments',{})
        if self.stage4:
            if ('id' not in m or set(p)-{'name','arguments','_meta'}
                or ('_meta' in p and type(p['_meta']) is not dict)):
                raise ValueError('invalid tool request')
            t=next((x for x in STAGE4_TOOLS if x['name']==n),None)
            if not t or not valid_args(t['inputSchema'],args):
                raise ValueError('invalid tool name or arguments')
            try:o=self.stage4.call(n,args)
            except Denied as e:o=e.payload
            except (ValueError,OSError,sqlite3.Error,TypeError,RecursionError):
                o={'status':'BLOCKED','reason':'GATEWAY_STATE_UNAVAILABLE'}
            out={'content':[{'type':'text','text':compact(o)}],'isError':o.get('status')!='OK'}
            if self.version in {'2025-06-18','2025-11-25'}:out['structuredContent']=o
            return out
        t=next((x for x in TOOLS if x['name']==n),None)
        if not t or not isinstance(args,dict) or set(args)!=set(t['inputSchema']['required']):
            raise ValueError('invalid tool arguments')
        try:
            if n=='memory_put':o=Memory(self.base).write(**args)
            elif n=='memory_get':o=Memory(self.base).read(**args)
            elif n=='task_status':o=h.Registry(self.base).find(require(args['task'],TASK,'task'))
            else:
                r=h.Registry(self.base);spec=h.spec_load(ROOT/'fixtures/bionic-live.json')
                ident,new=r.enqueue(spec);o=h.run(r,ident,spec) if new else r.find(ident);o['reused']=not new
            return {'content':[{'type':'text','text':compact(o)}],'isError':o.get('status') in ('BLOCKED','FAIL')}
        except (ValueError,OSError,sqlite3.Error) as e:
            return {'content':[{'type':'text','text':compact({'status':'BLOCKED','reason':str(e) if isinstance(e,ValueError) else 'STORAGE_ERROR'})}],'isError':True}
    def response(self,m):
        i=m.get('id'); out={'jsonrpc':'2.0','id':i}
        if self.stage4 and (
                m.get('jsonrpc')!='2.0' or type(m.get('method')) is not str or 'method' not in m
                or set(m)-{'jsonrpc','id','method','params'}
                or ('id' in m and not (type(i) is int or (type(i) is str and 0<len(i)<=120)))):
            return {'jsonrpc':'2.0','id':None,'error':{'code':-32600,'message':'invalid request'}}
        try:
            if m.get('jsonrpc')!='2.0':raise ValueError('invalid JSON-RPC')
            out['result']=self.dispatch(m)
        except (ValueError,TypeError) as e:out['error']={'code':-32602,'message':str(e)}
        except KeyError:out['error']={'code':-32601,'message':'method not found'}
        return out if 'id' in m else None

def main():
    os.umask(0o077)
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--stage4',action='store_true',help='Use the twelve typed Stage 4 tools; default is legacy Stage 3.')
    cli.add_argument('--allow-pilot-submit',action='store_true',help='Permit the pinned Stage 4 synthetic pilot only.')
    opts=cli.parse_args()
    if opts.allow_pilot_submit and not opts.stage4:cli.error('--allow-pilot-submit requires --stage4')
    srv=Server(stage4=opts.stage4,allow_pilot_submit=opts.allow_pilot_submit)
    while line:=sys.stdin.buffer.readline(LIMIT+1):
        try:
            if len(line)>LIMIT:
                if opts.stage4:print(compact({'jsonrpc':'2.0','id':None,'error':{'code':-32600,'message':'request too large'}}),flush=True)
                break
            m=decode(line) if opts.stage4 else json.loads(line)
            if not isinstance(m,dict):
                if opts.stage4:
                    print(compact({'jsonrpc':'2.0','id':None,'error':{'code':-32600,'message':'invalid request'}}),flush=True)
                    continue
                raise ValueError('expected object')
            out=srv.response(m)
        except (ValueError,UnicodeError,RecursionError):
            out={'jsonrpc':'2.0','id':None,'error':{'code':-32700,'message':'invalid request'}}
        if out is not None:print(compact(out),flush=True)
if __name__=='__main__':main()
