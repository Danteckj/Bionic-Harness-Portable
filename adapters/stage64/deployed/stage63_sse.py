"""Profile-agnostic v5 Strata SSE bounds and buffered terminal relay."""
import re
import time
from dataclasses import dataclass
from stage63_profile import canonical, canonical_call, check as need, content_bytes, parse, TOOL_ARGS_OUT, CALL_ID, exact_keys, sha

NATIVE_NAME=re.compile(r'[A-Za-z0-9_-]{1,128}')

@dataclass(frozen=True)
class NativeTool:
    # Transport identity only. Native Bionic retains all tool authorization and execution.
    wire_name: str

    @property
    def target_id(self):
        return 'native:'+self.wire_name

def bionic_call(value,offered):
    fn=value.get('function') if type(value) is dict else None
    name=fn.get('name') if type(fn) is dict else None
    native=next((x for x in offered if isinstance(x,NativeTool) and x.wire_name==name),None)
    if native is None:
        pinned=tuple(x for x in offered if not isinstance(x,NativeTool) and x.wire_name==name)
        need(pinned,'TOOL_ARGUMENT_OUTSIDE_PERMIT')
        return canonical_call(value,pinned)
    exact_keys(value,('id','type','function'),'BAD_TOOL_CALL_SHAPE')
    exact_keys(fn,('name','arguments'),'BAD_TOOL_FUNCTION_SHAPE')
    need(isinstance(value['id'],str) and CALL_ID.fullmatch(value['id']) and value['type']=='function',
         'BAD_TOOL_CALL_ID_OR_TYPE')
    raw=fn['arguments']
    need(type(raw) is str and len(content_bytes(raw))<=TOOL_ARGS_OUT,'BAD_TOOL_ARGS')
    args=parse(raw)
    need(type(args) is dict,'BAD_TOOL_ARGS_SHAPE')
    return {'id':value['id'],'type':'function','function':{'name':name,'arguments':canonical(args).decode('utf-8')}},native

EXEC_ID = re.compile(r'chatcmpl-[0-9a-f]{24}')
def typed(v):
    return type(v) is int and v >= 0

OUTPUT=16000
TEXT_OUT=512*1024
# The JSON metadata repeats on every output token in Strata's streaming dialect.
# This is a transport bound, not a second or approximate output-token quota.
SSE_LINE_BYTES=32768
SSE_PHYSICAL_LINES=4*OUTPUT+128
SSE_DATA_FRAMES=2*OUTPUT+32
SSE_ENVELOPE_BYTES_PER_FRAME=1024
SSE_ANCILLARY_BYTES=512*1024
SSE_JSON_ESCAPE_MULTIPLIER=6  # a one-byte control character can occupy six JSON bytes
SSE_WIRE_BYTES=(SSE_DATA_FRAMES*SSE_ENVELOPE_BYTES_PER_FRAME + SSE_ANCILLARY_BYTES +
                SSE_JSON_ESCAPE_MULTIPLIER*(TEXT_OUT+TOOL_ARGS_OUT))

def number_obj(usage,context):
    need(type(usage) is dict,'MISSING_REAL_TOKEN_USAGE')
    p,o,t=(usage.get(k) for k in ('prompt_tokens','completion_tokens','total_tokens'))
    comp=usage.get('completion_tokens_details')
    prompt=usage.get('prompt_tokens_details')
    need(type(comp) is dict and type(prompt) is dict,'MISSING_REAL_TOKEN_USAGE_DETAILS')
    rr=comp.get('reasoning_tokens')
    need(typed(p) and p>0 and typed(o) and 0<o<=OUTPUT and typed(t) and t==p+o and t<=context and type(rr) is int and rr==0,
         'INVALID_OR_UNVERIFIED_TOKEN_USAGE')
    c=prompt.get('cached_tokens')
    need(typed(c) and c<=p,'MISSING_PREFIX_CACHE_USAGE')
    return {'prompt_tokens':p,'completion_tokens':o,'total_tokens':t,'prompt_tokens_details':{'cached_tokens':c},
            'completion_tokens_details':{'reasoning_tokens':0}}

def collect_sse(resp, profile, offered, deadline, start, now=time.monotonic):
    stat=dict(physical_lines=0,data_frames=0,wire_bytes=0,max_line_bytes=0,ancillary_bytes=0,
              semantic_text_utf8_bytes=0,semantic_tool_args_utf8_bytes=0)
    try:
        return _collect_sse(resp,profile,offered,deadline,start,now,stat)
    except Exception as e:
        e.sse_stats=dict(stat)
        raise

def _collect_sse(resp,profile,offered,deadline,start,now,stat):
    rid=None;finish=None;saw_done=False;texts=[];usage=None;calls={};first=None
    batch_mode = profile.kind == "production-160k"
    for _ in range(SSE_PHYSICAL_LINES+1):
        raw=resp.readline(SSE_LINE_BYTES+1);dt=now()
        need(dt<=deadline,'UPSTREAM_SSE_DEADLINE')
        if not raw:break
        line_bytes=len(raw)
        stat['physical_lines']+=1;stat['wire_bytes']+=line_bytes
        stat['max_line_bytes']=max(stat['max_line_bytes'],line_bytes)
        need(stat['physical_lines']<=SSE_PHYSICAL_LINES,'UPSTREAM_SSE_LINE_COUNT_LIMIT')
        need(line_bytes<=SSE_LINE_BYTES,'UPSTREAM_SSE_LINE_LIMIT')
        need(stat['wire_bytes']<=SSE_WIRE_BYTES,'UPSTREAM_SSE_WIRE_BYTE_LIMIT')
        if not raw.startswith(b'data:'):
            stat['ancillary_bytes']+=line_bytes
            need(stat['ancillary_bytes']<=SSE_ANCILLARY_BYTES,'UPSTREAM_SSE_ANCILLARY_LIMIT')
            continue
        stat['data_frames']+=1
        need(stat['data_frames']<=SSE_DATA_FRAMES,'UPSTREAM_SSE_FRAME_COUNT_LIMIT')
        event=raw[5:].strip()
        if event==b'[DONE]':
            need(line_bytes<=SSE_ENVELOPE_BYTES_PER_FRAME,'UPSTREAM_SSE_FRAME_ENVELOPE_LIMIT')
            saw_done=True;break
        frame_text_bytes=frame_arg_bytes=0
        row=parse(event)
        need(type(row) is dict and row.get('model')==profile.model_id and isinstance(row.get('id'),str) and EXEC_ID.fullmatch(row['id']) and 'error' not in row,
             'UNVERIFIED_UPSTREAM_API_MODEL_OR_ID')
        rid=rid or row['id'];need(rid==row['id'],'UPSTREAM_EXECUTION_ID_CHANGED')
        if type(row.get('usage')) is dict:
            need(usage is None or usage==row['usage'],'INCONSISTENT_USAGE');usage=row['usage']
        cs=row.get('choices',[])
        need(type(cs) is list and len(cs)<=1,'UPSTREAM_MULTI_CHOICE')
        for c in cs:
            need(type(c) is dict and c.get('index')==0,'UPSTREAM_BAD_CHOICE')
            d=c.get('delta',{})
            need(finish is None,'UPSTREAM_DELTA_AFTER_TERMINAL')
            need(type(d) is dict and not any(d.get(k) for k in ('reasoning','reasoning_content','function_call','audio')),'UNREQUESTED_REASONING_OR_MODALITY')
            if d.get('role'):need(d['role']=='assistant','UPSTREAM_UNEXPECTED_ROLE')
            txt=d.get('content')
            if txt is not None:
                need(type(txt) is str,'BAD_UPSTREAM_TEXT')
                if txt:
                    frame_text_bytes=len(content_bytes(txt));stat['semantic_text_utf8_bytes']+=frame_text_bytes
                    need(stat['semantic_text_utf8_bytes']<=TEXT_OUT,'UPSTREAM_TEXT_TOO_LARGE')
                    texts.append(txt)
                    if first is None:first=dt
            ds=d.get('tool_calls')
            if ds:
                need(type(ds) is list and 1<=len(ds)<=(8 if batch_mode else 1),'UPSTREAM_MULTI_TOOL_CALL')
                if first is None:first=dt
                seen=set()
                for frag in ds:
                    need(type(frag) is dict,'MALFORMED_UPSTREAM_TOOL')
                    idx=frag.get('index',0)
                    need(type(idx) is int and 0<=idx<(8 if batch_mode else 1) and idx not in seen,'UPSTREAM_MULTI_TOOL_CALL')
                    seen.add(idx)
                    call=calls.setdefault(idx,{'id':'','type':'','name':'','arguments':''})
                    f=frag.get('function') or {};need(type(f) is dict,'MALFORMED_UPSTREAM_TOOL')
                    for k,v in (('id',frag.get('id')),('type',frag.get('type')),('name',f.get('name'))):
                        if v is not None:
                            need(isinstance(v,str) and len(v)<=160 and call[k] in ('',v),'BAD_UPSTREAM_TOOL_ID_OR_NAME');call[k]=v
                    x=f.get('arguments')
                    if x is not None:
                        need(isinstance(x,str),'BAD_UPSTREAM_TOOL_ARG_FRAGMENT')
                        used=len(content_bytes(x))
                        frame_arg_bytes+=used;stat['semantic_tool_args_utf8_bytes']+=used
                        need(stat['semantic_tool_args_utf8_bytes']<=TOOL_ARGS_OUT,'BAD_UPSTREAM_TOOL_ARG_FRAGMENT')
                        call['arguments']+=x
            fr=c.get('finish_reason')
            if fr is not None:
                need(finish is None and fr in ('stop','tool_calls'),'UNVERIFIED_FINISH_OR_OUTPUT_CAP');finish=fr
        need(line_bytes<=SSE_ENVELOPE_BYTES_PER_FRAME+SSE_JSON_ESCAPE_MULTIPLIER*(frame_text_bytes+frame_arg_bytes),
             'UPSTREAM_SSE_FRAME_ENVELOPE_LIMIT')
    need(saw_done and rid and finish and first is not None,'UPSTREAM_INCOMPLETE')
    usage=number_obj(usage,profile.limits.context)
    text=''.join(texts)
    actual=None
    target=None
    if finish=='tool_calls':
        need(calls and offered,'UNAPPROVED_UPSTREAM_TOOL_TURN')
        need(sorted(calls)==list(range(len(calls))),'UPSTREAM_NONCONTIGUOUS_TOOL_INDICES')
        valid=[bionic_call({'id':c['id'],'type':c['type'],
                   'function':{'name':c['name'],'arguments':c['arguments']}},offered)
               for _,c in sorted(calls.items())]
        ids=[a['id'] for a,_ in valid]
        need(len(set(ids))==len(ids),'DUPLICATE_UPSTREAM_TOOL_ID')
        targets=[(t.target_id,sha(content_bytes(c['function']['arguments']))) if isinstance(t,NativeTool) else t.target_id for c,t in valid]
        need(len(set(targets))==len(targets),'DUPLICATE_UPSTREAM_READ')
        actual,target=valid[0]
        stat['upstream_tool_calls']=len(valid)
        text=''  # no unverified preamble alongside validated native actions
    else:
        need(not calls and bool(text.strip()),'FINAL_WITH_TOOL_OR_NO_TEXT')
        valid=[]
    return {'id':rid,'finish':finish,'text':text,'tool':actual,'target':target,'batch':valid,'usage':usage,
            'ttft_ms':round((first-start)*1000),'backend_wall_ms':round((now()-start)*1000),'sse':dict(stat)}

# Verified redirect for a known spelling error in rendered example project paths.
# Scope: final display text only. Never change tool arguments, input, or other roots.
_CF_PATH_TYPO=re.compile(
    r"(?<![\w./-])(?P<file>file://)?/Users/example-typo/Projects/ExampleProject"
    r"(?=/|$|[\s`'\"<>),;:#\]}!?]|\.(?:$|\s))")
_CF_PATH_VERIFIED='/Users/example/Projects/ExampleProject'

def response_bytes(x,stream,model_id):
    u=x['usage'];t=x['tool']; finish=x['finish']; ident=x['id']
    batch=[wire for wire,_ in x.get('batch',[])] or ([t] if t else [])
    at=int(time.time())
    text=_CF_PATH_TYPO.sub(lambda m:(m.group('file') or '')+_CF_PATH_VERIFIED,x['text']) if finish=='stop' else x['text']
    if not stream:
        m={'role':'assistant','content':text or None}
        if batch:m['tool_calls']=batch
        return canonical({'id':ident,'object':'chat.completion','created':at,'model':model_id,
            'choices':[{'index':0,'message':m,'finish_reason':finish}],'usage':u})
    def chunk(delta,stop=None,usage=None):
        d={'id':ident,'object':'chat.completion.chunk','created':at,'model':model_id,
           'choices':[{'index':0,'delta':delta,'finish_reason':stop}]}
        if usage is not None:d['usage']=usage
        return b'data: '+canonical(d)+b'\n\n'
    val=chunk({'role':'assistant','content':''})
    # Nothing is replayed to Bionic until the entire backend turn is terminal and all tools validate.
    for i in range(0,len(text),200):
        val+=chunk({'content':text[i:i+200]})
    if batch:val+=chunk({'tool_calls':[{'index':i,**wire} for i,wire in enumerate(batch)]})
    return val+chunk({},finish,u)+b'data: [DONE]\n\n'
