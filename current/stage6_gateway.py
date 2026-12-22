#!/usr/bin/env python3
"""Stage 6 local MCP stdio endpoint. No network listener and no generic execution."""
import argparse, json, os, re, sys, stat, time
from pathlib import Path
from stage6_intake import handle
from stage6_checks import run_check,list_checks,last_verified_check
ROOT=Path(__file__).resolve().parent
LIMIT=65536
MAX_RESPONSE=16384
PROTOCOLS={'2024-11-05','2025-03-26','2025-06-18','2025-11-25'}
ID={'type':'string','minLength':1,'maxLength':48,'pattern':r'^[a-z0-9][a-z0-9_-]*$'}
UUID={'type':'string','minLength':36,'maxLength':36}
STR={'type':'string','minLength':1,'maxLength':12000}
def spec(fields,optional=()):return {'type':'object','properties':fields,'required':[k for k in fields if k not in optional],'additionalProperties':False}
TOOLS={
 'harness_capabilities':('Check working Harness routes and limitations. No execution.',spec({})),
 'project_checks':('List approved and SHA-pinned checks in one isolated project.',spec({'project_id':ID})),
 'run_project_check':('Run one previously approved check in an isolated project. No path, script, command, or arbitrary arguments are accepted.',spec({'project_id':ID,'check_id':ID,'nonce':ID})),
 'harness_projects':('List explicitly registered project IDs without local folder paths.',spec({})),
 'submit_request':('Register a normal Russian request in a known project and create a scoped plan, or give the precise limitation. Does not launch worker.',spec({'project_id':ID,'text':STR,'nonce':ID})),
 'get_request_status':('Read own plan/checkpoint status, never starts a duplicate.',spec({'project_id':ID,'request_id':UUID})),
 'continue_request':('Reconcile an existing request/checkpoint or find the last one in project, never re-run.',spec({'project_id':ID,'request_id':UUID},('request_id',))),
}
def pairs(seq):
    d={}
    for k,v in seq:
        if k in d:raise ValueError('duplicate key')
        d[k]=v
    return d
def load_cfg(path):
    if os.name=='nt':
        from win_security import safe_read
        raw=safe_read(path,32768,private=True).decode('utf-8')
    else:
        if path.is_symlink() or not path.is_file() or path.stat().st_size>32768:raise ValueError('runtime config unavailable')
        s=path.stat()
        if hasattr(os,'getuid') and (s.st_uid!=os.getuid() or s.st_mode&0o022):raise ValueError('unsafe runtime config')
        raw=path.read_text(encoding='utf-8')
    d=json.loads(raw,object_pairs_hook=pairs)
    if type(d) is not dict or set(d)!={'projects'} or type(d['projects']) is not dict or not 1<=len(d['projects'])<=16:
        raise ValueError('invalid root config')
    if any(not isinstance(k,str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}',k) for k in d['projects']):
        raise ValueError('bad registered project ID')
    return d
ADAPTIVE_TOOLS={
 'mission_open':('Open or reuse a native work card; no dispatch. data JSON: nonce,goal,criteria [{id,description,mode (MOCK/OFFLINE/LIVE/AUTHOR)}],family,configuration,constraints,next_action.'),
 'mission_status':('Read existing native mission. data JSON: request_id.'),
 'mission_list':('Find recent native missions for the current project. data JSON: optional limit.'),
 'mission_checkpoint':('Save pending work, never accept. data JSON: request_id,revision,next_action,last_verified,refs [relative paths], optional blocker and invalidate [criterion ids].'),
 'project_assist':('Optional scoped preflight and QA/skill recommendations. data JSON: family (software/frontend/backend/blender/character/comfyui/diagnostics/research/simple), optional files,tools,changed,risk.'),
 'context_budget':('Context advice, no change to limit. data JSON: window,used,source (engine/bionic_estimate/unknown), optional project_warn,project_rotate.'),
 'read_project_batch':('Read scoped UTF-8 files. data JSON: files [{path,start_line?,line_count?,known_sha256?}]. Provide hash only if exact range still in current context.'),
 'experience_recall':('Recall reviewed technical experience for exact project/spec. data JSON: optional limit.'),
}
ADAPTIVE_TOOLS={k:(v,spec({'project_id':ID,'data':STR})) for k,v in ADAPTIVE_TOOLS.items()}
class Gateway:
    def __init__(self,state,config,adaptive=False):
        self.state=state;self.config=config;self.protocol=None;self.initialized=False
        self.tools=dict(TOOLS)
        self.adaptive=None
        if adaptive:
            from adaptive_runtime import Adaptive
            self.adaptive=Adaptive(state,config)
            self.tools.update(ADAPTIVE_TOOLS)
            self.tools["supervisor_task"]=("Read one prebuilt Project Supervisor TASK; no registration, dispatch, recovery or review. Optional files may be read by scoped batch only.",spec({"project_id": ID,"task_id":{"type":"string","minLength":1,"maxLength":64,"pattern":r"^[A-Za-z0-9][A-Za-z0-9_.-]*$"}}))
    def call(self,name,args):
        if name not in self.tools or type(args) is not dict:return {'status':'BLOCKED','reason':'UNKNOWN_TOOL_OR_SCHEMA'}
        fields=self.tools[name][1]['properties']
        if not set(self.tools[name][1]['required'])<=set(args)<=set(fields) or any(type(v)is not str or not fields[k]['minLength']<=len(v)<=fields[k]['maxLength'] or
             ('pattern' in fields[k] and not re.fullmatch(fields[k]['pattern'],v)) for k,v in args.items()):
            return {'status':'BLOCKED','reason':'INVALID_TYPED_ARGUMENTS'}
        if name=='supervisor_task' and self.adaptive:
            from supervisor_operator import SupervisorOperator
            try:
                v=SupervisorOperator(self.state,self.config).read_reviewed_task(args['project_id'],args['task_id'])
                return {'status':'OK','mandatory':v['mandatory'],'revision':v['revision'],'packet_sha256':v['packet_sha256'],'dispatch':False}
            except (ValueError,OSError,KeyError,TypeError):return {'status':'BLOCKED','reason':'PREPARED_TASK_UNAVAILABLE'}
        if name in ADAPTIVE_TOOLS and self.adaptive:
            from adaptive_runtime import parse
            try: data=parse(args['data'])
            except (TypeError, ValueError):return {'status':'BLOCKED','reason':'INVALID_ADAPTIVE_JSON'}
            return self.adaptive.call(name,args['project_id'],data)
        if name=='harness_capabilities':
            return {'status':'OK','scope':'local_native_stdio','automatic_planning':'bounded','dispatches':False,
                    'automatic_session_intercept':False,'project_ids':[k for k in self.config['projects']],
                    'adaptive_version':'3.2.1' if self.adaptive else None,'project_supervisor':'OPERATOR_CONTEXT_AND_GUARDS' if self.adaptive else None,'guard_status':'OWN_HARNESS_ONLY','lifecycle_windows':'NATIVE_DEVICE_UI_OR_SEPARATE_TYPED_WORKER'}
        if name=='harness_projects':return {'status':'OK','projects':list(self.config['projects'])}
        if name=="project_checks":return list_checks(args["project_id"],self.config,ROOT/"config"/"checks.json")
        if name=="run_project_check":return run_check(args["project_id"],args["check_id"],args["nonce"],self.state,self.config,ROOT/"config"/"checks.json")
        if name=="continue_request" and "request_id" not in args:
            checkpoint=last_verified_check(args["project_id"],self.state,self.config,ROOT/"config"/"checks.json")
            if checkpoint is not None:return checkpoint
        return handle(name,args,self.state,self.config)
    def record(self,name,value):
        # Only observed calls that reached this gateway. Never raw arguments or response text.
        if name not in self.tools:return
        if os.name=='nt':
            # Never silently degrade existing audit protections. See native test requirement.
            from win_security import append_observed
            v=value.get('status')
            v=v if type(v) is str and re.fullmatch(r'[A-Z_]{1,48}',v) else 'UNKNOWN'
            row={'ts':round(time.time(),3),'tool':name,'status':v,'executed':value.get('executed') is True,'reused':value.get('reused') is True}
            try:append_observed(self.state,(json.dumps(row,separators=(',',':'))+'\n').encode('ascii'))
            except (OSError,ValueError):value['observation_record']='WINDOWS_AUDIT_UNAVAILABLE_DO_NOT_RETRY'
            return
        try:
            self.state.mkdir(mode=0o700,parents=True,exist_ok=True)
            if self.state.is_symlink() or self.state.stat().st_mode&0o022:return
            f=self.state/'mcp-observed.jsonl'
            flags=os.O_APPEND|os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK
            with os.fdopen(os.open(f,flags,0o600),'ab') as out:
                info=os.fstat(out.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>1024*1024:return
                v=value.get('status')
                v=v if type(v) is str and re.fullmatch(r'[A-Z_]{1,48}',v) else 'UNKNOWN'
                row={'ts':round(time.time(),3),'tool':name,'status':v,'executed':value.get('executed') is True,'reused':value.get('reused') is True}
                out.write((json.dumps(row,separators=(',',':'))+'\n').encode('ascii'))
        except OSError:
            return

    def rpc(self,r):
        if type(r) is not dict or r.get('jsonrpc')!='2.0' or type(r.get('method')) is not str:
            return err(None,-32600,'invalid request')
        id_=r.get('id'); m=r['method']; p=r.get('params',{})
        if 'id' not in r:
            if m=='notifications/initialized' and self.protocol:self.initialized=True
            return None
        if type(id_) not in (int,str) or (type(id_) is str and len(id_)>100):
            return err(None,-32600,'invalid request ID')
        if type(p)is not dict:return err(id_,-32602,'invalid params')
        if m=='initialize':
            wanted=p.get('protocolVersion')
            if self.protocol is not None or not isinstance(wanted,str):return err(id_,-32602,'invalid initialize')
            self.protocol=wanted if wanted in PROTOCOLS else '2025-03-26'
            return ok(id_,{'protocolVersion':self.protocol,'capabilities':{'tools':{}},
                           'serverInfo':{'name':'Bionic Harness Current','version':'6.0.0'}})
        if not self.initialized:return err(id_,-32002,'not initialized')
        if m=='ping':return ok(id_,{})
        if m=='tools/list':
            return ok(id_,{'tools':[{'name':k,'description':desc,'inputSchema':schema}
                                    for k,(desc,schema) in self.tools.items()]})
        if m=='tools/call':
            if set(p)-{'name','arguments','_meta'} or type(p.get('name')) is not str:return err(id_,-32602,'invalid tool call')
            try:v=self.call(p['name'],p.get('arguments',{}))
            except Exception:
                v={'status':'BLOCKED','reason':'LOCAL_REGISTRY_OR_CONFIG_ERROR'}
            if type(v) is not dict:v={'status':'BLOCKED','reason':'WRONG_TOOL_RESPONSE'}
            s=json.dumps(v,ensure_ascii=False,separators=(',',':'),allow_nan=False)
            if len(s.encode())>MAX_RESPONSE:
                v={'status':'BLOCKED','reason':'OUTPUT_TOO_LARGE'};s=json.dumps(v)
            self.record(p['name'],v)
            if 'observation_record' in v:
                s=json.dumps(v,ensure_ascii=False,separators=(',',':'),allow_nan=False)
                if len(s.encode())>MAX_RESPONSE:s=json.dumps({'status':'BLOCKED','reason':'OUTPUT_TOO_LARGE','observation_record':'WINDOWS_AUDIT_UNAVAILABLE_DO_NOT_RETRY'})
            return ok(id_,{'content':[{'type':'text','text':s}],'isError':v.get('status') in ('BLOCKED','UNKNOWN_REQUEST')})
        if m in ('resources/list','resources/templates/list','prompts/list'):
            return ok(id_,{{'resources/list':'resources','resources/templates/list':'resourceTemplates','prompts/list':'prompts'}[m]:[]})
        return err(id_,-32601,'unknown method')
def ok(id_,value):return {'jsonrpc':'2.0','id':id_,'result':value}
def err(id_,code,reason):return {'jsonrpc':'2.0','id':id_,'error':{'code':code,'message':reason}}
def main(argv=None):
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--config',type=Path,default=ROOT/'config'/'runtime.json')
    cli.add_argument('--state',type=Path,default=ROOT/'state')
    cli.add_argument('--adaptive',action='store_true',help='enable opt-in Harness 3.0 native helpers')
    opts=cli.parse_args(argv)
    conf=load_cfg(opts.config)
    if opts.state.is_symlink() or opts.state.resolve(strict=False).parent!=opts.state.parent.resolve():
        raise ValueError('unsafe state location')
    if os.name=='nt':
        from win_security import assert_private
        assert_private(opts.state,directory=True)
    gateway=Gateway(opts.state,conf,adaptive=opts.adaptive)
    buf=sys.stdin.buffer
    while True:
        line=buf.readline(LIMIT+1)
        if not line:break
        if len(line)>LIMIT or not line.endswith(b'\n'):
            out=err(None,-32700,'oversize or incomplete frame')
            print(json.dumps(out),flush=True);return 3
        try:r=json.loads(line,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError()))
        except (UnicodeError,ValueError):out=err(None,-32700,'parse error')
        else:out=gateway.rpc(r)
        if out is not None:print(json.dumps(out,ensure_ascii=False,separators=(',',':'),allow_nan=False),flush=True)
    return 0
if __name__=='__main__':sys.exit(main())
