#!/usr/bin/env python3
"""One pinned, read-only Bionic external provider lease; no shell, model lifecycle, file tools or SSH."""
import argparse
from datetime import datetime, timezone
import hmac
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading
import time

from stage63_profile import (ENVELOPE_BEGIN, ENVELOPE_END, PROFILE_BYTES, SAFE_SYSTEM, Reject,
    canonical, canonical_call, check, content_bytes, content_text, finite_tool_definitions,
    load_authority, load_profile, parse, prove_result, sha)
from stage63_sse import OUTPUT, collect_sse, response_bytes
from stage63_streaming import DISCONNECT_POLL_S, KEEPALIVE_PERIOD_S, SAFE_COMMENT, StreamAbort, Worker, peer_gone

HOST = '127.0.0.1'
AUTH_BYTES = 4096
MAX_HTTP_ENVELOPE = 8192
MAX_LOCAL_GET = 1024 * 1024
MAX_SESSIONS = 8
SAFE_FAILURE = re.compile(r'[A-Z][A-Z0-9_]{1,95}')
STREAM_MODE = 'approved-sse-reattach-and-replay/3'
TERMINAL_REPLAY_S = 20.0

def instant():
    return datetime.now(timezone.utc).isoformat()

def public_error(exc):
    if isinstance(exc,Reject) and SAFE_FAILURE.fullmatch(str(exc)):
        return str(exc)
    if isinstance(exc,TimeoutError):
        return 'DEADLINE_EXCEEDED'
    if isinstance(exc,(OSError,http.client.HTTPException)):
        return 'LOCAL_HTTP_UNAVAILABLE'
    return 'INTERNAL_GUARD_ERROR'

def normalized(text):
    return text.replace('\r\n','\n').strip()

def is_drop_only_envelope(text, marker):
    b = content_bytes(text)
    return (5<=len(b)<=MAX_HTTP_ENVELOPE and marker not in text and
            not any(ord(c)<32 and c not in '\n\r\t' for c in text) and
            ENVELOPE_BEGIN.match(text) is not None and ENVELOPE_END.search(text) is not None)

def attested_payload(body, profile, issued, *, pinned_prompt=None):
    check(type(body) is dict and body.get('model')==profile.model_id,'WRONG_EXACT_MODEL')
    check((type(body.get('n',1)) is int and body.get('n',1)==1) and type(body.get('stream',False)) is bool,
          'BAD_COMPLETION_MODE')
    check(not any(body.get(k) for k in ('functions','function_call','mcp','strata_mcp','strata_predict','logprobs','audio')),
          'UNSUPPORTED_REQUEST_EXTENSION')
    check(body.get('modalities') in (None,[],['text']),'TEXT_ONLY_MODALITIES')
    raw = body.get('messages')
    check(type(raw) is list and 1<=len(raw)<=48,'BAD_MESSAGE_HISTORY')
    users = []
    dropped_system = 0
    for i,m in enumerate(raw):
        check(type(m) is dict and m.get('role') in ('system','developer','user','assistant','tool'),'BAD_MESSAGE_ROLE')
        if m['role']=='user':
            check(len(users)<6,'TOO_MANY_USER_MESSAGES')
            users.append((i,normalized(content_text(m.get('content'),maximum=profile.limits.max_user_bytes))))
        elif m['role'] in ('system','developer'):
            dropped_system += 1
    if profile.kind=='pinned-review-160k':
        # Reuse the owner's real chat, but authorize only the exact pinned user turn.
        # Nothing from an earlier test, tools, or an app envelope goes upstream.
        matches=[(i,t) for i,t in users if t.split('\n',1)[0]==profile.marker and
                 hmac.compare_digest(sha(content_bytes(t)),profile.user_sha)]
        check(len(matches)==1,'REVIEW_PROMPT_NOT_PINNED')
        i,prompt=matches[0]
        check(all(j<i or is_drop_only_envelope(t,profile.marker) for j,t in users if j!=i)
              and all(m['role'] in ('user','system','developer') for m in raw[i+1:]),
              'UNAPPROVED_CONTENT_AFTER_REVIEW_PROMPT')
        request={'model':profile.model_id,'messages':[
                 {'role':'system','content':'Analyze only the REA/Ghidra evidence supplied in the approved read-only request. Do not invent evidence or claim tools ran in this turn. No system changes.'},
                 {'role':'user','content':prompt}], 'temperature':0,'top_p':1,
                 'max_completion_tokens':OUTPUT,'chat_template_kwargs':{'enable_thinking':False},
                 'stream':True,'stream_options':{'include_usage':True},'parallel_tool_calls':False}
        return request,(),body.get('stream',False),{
            'authorized_user_index':i,'user_role_count':len(users),'reconstructed_pinned_user':False,
            'dropped_user_envelope_count':len(users)-1,'discarded_incoming_system_message_count':dropped_system,
            'approved_user_sha256':profile.user_sha,'approved_user_utf8_bytes':len(content_bytes(prompt)),
            'validated_files':[]}
    # New turns in this isolated benchmark cannot accept any new user content.
    # After the first accepted turn, construct a projection of the SAME lease from
    # already attested source bytes, plus the exact issued call and verified result
    # below. Desktop reserialization of the user/system history is not trusted.
    scoped_followup = bool(profile.kind=='native-context-160k' and issued and
                           isinstance(pinned_prompt,str) and
                           pinned_prompt.split('\n',1)[0]==profile.marker and
                           hmac.compare_digest(sha(content_bytes(pinned_prompt)),profile.user_sha))
    if scoped_followup:
        prompt_i,prompt=-1,pinned_prompt
    else:
        allowed = [(i,t) for i,t in users if t.split('\n',1)[0]==profile.marker and
                   hmac.compare_digest(sha(content_bytes(t)),profile.user_sha)]
        check(len(allowed)!=0,'UNAPPROVED_FIRST_USER_MESSAGE')
        check(len(allowed)==1,'MULTIPLE_AUTHORIZED_USER_MESSAGES')
        prompt_i,prompt=allowed[0]
        check(all(i==prompt_i or is_drop_only_envelope(t,profile.marker) for i,t in users),
              'UNRECOGNIZED_USER_ENVELOPE')
    outbound = [{'role':'system','content':SAFE_SYSTEM},{'role':'user','content':prompt}]
    pending = None
    used = []
    proved = []
    for i,m in enumerate(raw):
        role = m['role']
        if role in ('system','developer','user'):
            continue
        check(i>prompt_i,'USER_TURN_REQUIRED')
        if role=='assistant':
            seq = m.get('tool_calls')
            check(pending is None and type(seq) is list and len(seq)==1,'UNISSUED_ASSISTANT_HISTORY')
            c,t = canonical_call(seq[0],profile.targets)
            check(len(used)<len(issued) and tuple(issued)[len(used)]==c['id'] and issued[c['id']]==(c,t),
                  'UNISSUED_TOOL_CALL_REPLAY')
            used.append(c['id'])
            pending = (c['id'],t)
            outbound.append({'role':'assistant','content':None,'tool_calls':[c]})
        else:
            check(pending is not None and m.get('tool_call_id')==pending[0] and not m.get('tool_calls'),
                  'UNBOUND_NATIVE_TOOL_RESULT')
            verified, proof = prove_result(m.get('content'),pending[1])
            outbound.append({'role':'tool','content':verified,'tool_call_id':pending[0]})
            proved.append(proof)
            pending = None
    check(pending is None and len(used)==len(issued),'MISSING_APPROVED_TOOL_HISTORY')
    done_targets = {proof['target_id'] for proof in proved}
    remaining = tuple(t for t in profile.targets if t.target_id not in done_targets)
    choice = body.get('tool_choice','auto')
    check(choice in ('auto','none',None),'FORCED_TOOL_CHOICE_NOT_ALLOWED')
    defs = finite_tool_definitions(body.get('tools'),remaining)
    if remaining:
        check(bool(defs) and choice!='none','REQUIRED_NATIVE_READ_TOOL_UNAVAILABLE')
    permitted_names = {d['function']['name'] for d in defs}
    offered = tuple(t for t in remaining if t.wire_name in permitted_names)
    request = {'model':profile.model_id,'messages':outbound,'temperature':0,'top_p':1,
               'max_completion_tokens':OUTPUT,'chat_template_kwargs':{'enable_thinking':False},
               'stream':True,'stream_options':{'include_usage':True},'parallel_tool_calls':False}
    if defs:
        request.update(tools=defs,tool_choice='auto')
    proof = {'authorized_user_index':prompt_i,'user_role_count':len(users),'reconstructed_pinned_user':scoped_followup,
             'dropped_user_envelope_count':len(users)-(not scoped_followup),'discarded_incoming_system_message_count':dropped_system,
             'approved_user_sha256':profile.user_sha,'approved_user_utf8_bytes':len(content_bytes(prompt)),
             'validated_files':proved}
    return request,offered,body.get('stream',False),proof

def local_json(port,route):
    conn = http.client.HTTPConnection(HOST,port,timeout=4)
    try:
        conn.request('GET',route,headers={'Accept':'application/json','Connection':'close'})
        r = conn.getresponse()
        check(r.status==200 and r.headers.get('Content-Type','').lower().startswith('application/json'),
              'UNVERIFIED_UPSTREAM_CONTROL')
        raw = r.read(MAX_LOCAL_GET+1)
        check(0<len(raw)<=MAX_LOCAL_GET,'UPSTREAM_CONTROL_TOO_LARGE')
        return parse(raw)
    finally:
        conn.close()

def validate_models(profile,raw):
    check(type(raw) is dict and type(raw.get('data')) is list and len(raw['data'])==1,'WRONG_UPSTREAM_ALIAS_LIST')
    m = raw['data'][0]
    check(type(m) is dict and m.get('id')==profile.model_id and m.get('context_length')==profile.limits.context and
          type(m.get('architecture')) is dict and m['architecture'].get('input_modalities')==['text'],
          'WRONG_UPSTREAM_MODEL_CONTEXT_OR_MODALITY')
    return {'object':'list','data':[{'id':profile.model_id,'object':'model','owned_by':'strata',
            'context_length':profile.limits.context,'max_model_len':profile.limits.context,
            'architecture':{'input_modalities':['text']}}]}

def call_upstream(port,request,profile,offered,until,abort=None):
    start = time.monotonic()
    check(until>start,'LEASE_EXPIRED_OR_TERMINAL')
    b = canonical(request)
    check(len(b)<=profile.limits.request_bytes,'UPSTREAM_REQUEST_TOO_LARGE')
    conn = http.client.HTTPConnection(HOST,port,timeout=min(4.0,until-start))
    try:
        if abort:
            check(not abort.requested.is_set(),'STREAM_REQUEST_CANCELLED')
        conn.connect()
        if abort:
            abort.attach(conn.sock)
        remaining=until-time.monotonic()
        check(remaining>0,'UPSTREAM_REQUEST_DEADLINE')
        conn.sock.settimeout(remaining)
        if abort:
            check(not abort.requested.is_set(),'STREAM_REQUEST_CANCELLED')
        conn.request('POST','/v1/chat/completions',b,{'Content-Type':'application/json',
                     'Accept':'text/event-stream','Connection':'close'})
        r = conn.getresponse()
        check(r.status==200 and r.headers.get('Content-Type','').lower().startswith('text/event-stream'),
              'UPSTREAM_CHAT_NOT_SSE_200')
        return collect_sse(r,profile,offered,until,start)
    finally:
        conn.close()
        if abort:
            abort.detach()

class State:
    def __init__(self,profile,bearer,models,upstream):
        self.profile,self.bearer,self.models,self.upstream = profile,bearer,models,upstream
        self.end = time.monotonic()+(360 if profile.project_id=='stage63-v3-short' else profile.limits.active_seconds)
        self.done = threading.Event()
        self.lock = threading.Lock()
        self.issued = {}
        self.seen = set()
        self.jobs = {}
        self.replay_cutoff = None
        self.routes = []
        self.events = []
        self.denials = {}
        self.continuation_denial = None
        self.active = self.delivered = False
        self.terminal = None

    def reject(self,code):
        with self.lock:
            self.denials[code] = self.denials.get(code,0)+1

    def admit(self,body,octets):
        # The authenticated, canonical JSON identity is scoped to this one private lease.
        request_key = sha(canonical(body))
        with self.lock:
            now=time.monotonic()
            check(now<self.end,'LEASE_EXPIRED_OR_TERMINAL')
            previous=self.jobs.get(request_key)
            if previous is not None:
                check(self.replay_cutoff is None or now<=self.replay_cutoff,'LEASE_EXPIRED_OR_TERMINAL')
                worker,stream,index,until=previous
                self.routes[index-1]['identical_reattachments']+=1
                return worker,stream,index,until,True
            check(not self.terminal and not self.done.is_set(),'LEASE_EXPIRED_OR_TERMINAL')
            check(not self.active,'ANOTHER_COMPLETION_IN_FLIGHT')
            check(len(self.routes)<len(self.profile.targets)+1,'LEASE_COMPLETION_LIMIT')
            try:
                request,offered,stream,proof = attested_payload(body,self.profile,self.issued,pinned_prompt=getattr(self,"_pinned_prompt",None))
            except Reject as failure:
                # Finalize only a denied, authenticated continuation whose complete
                # ordered tool-ID list really belongs to this lease. No bodies saved.
                if self.profile.kind=='native-context-160k' and self.issued and isinstance(body,dict):
                    raw=body.get('messages')
                    if isinstance(raw,list) and 1<=len(raw)<=48 and all(isinstance(m,dict) for m in raw):
                        ids=[m.get('tool_call_id') for m in raw if m.get('role')=='tool']
                        why=public_error(failure)
                        if ids==list(self.issued) and why in ('UNAPPROVED_FIRST_USER_MESSAGE','UNRECOGNIZED_USER_ENVELOPE','UNVERIFIED_NATIVE_TOOL_RESULT','NATIVE_TOOL_FILE_CONTENT_OMITTED','UNISSUED_TOOL_CALL_REPLAY','UNBOUND_NATIVE_TOOL_RESULT','MISSING_APPROVED_TOOL_HISTORY'):
                            users=[]
                            for m in raw:
                                if m.get('role')=='user':
                                    try:
                                        t=normalized(content_text(m.get('content'),maximum=self.profile.limits.max_user_bytes))
                                        users.append({'bytes':len(content_bytes(t)), 'contains_marker':self.profile.marker in t,
                                                      'accepted_app_envelope':is_drop_only_envelope(t,self.profile.marker)})
                                    except Reject: users.append({'nontext_or_out_of_bounds':True})
                            self.continuation_denial={'reason':why,'known_issued_ids_matched':len(ids),'user_shapes':users}
                            self.terminal='BOUND_CONTINUATION_REJECTED'
                            self.done.set()
                            self.replay_cutoff=self.end if self.profile.kind=='pinned-review-160k' else min(self.end,time.monotonic()+TERMINAL_REPLAY_S)
                raise
            encoded = canonical(request)
            check(len(encoded)<=self.profile.limits.request_bytes,'UPSTREAM_REQUEST_TOO_LARGE')
            req_sha = sha(encoded)
            check(req_sha not in self.seen,'DUPLICATE_CONVERSATION_TURN')
            self.seen.add(req_sha)
            proof.update(incoming_http_octets=octets,upstream_http_octets=len(encoded),upstream_request_sha256=req_sha,
                         identical_reattachments=0,caller_disconnections=0)
            if not self.routes:
                self._pinned_prompt=request["messages"][1]["content"]
            self.routes.append(proof)
            index=len(self.routes)
            until=min(self.end,now+self.profile.limits.per_request_seconds)
            worker=Worker(lambda:self.run_owned(request,offered,index,until))
            self.jobs[request_key]=(worker,stream,index,until)
            self.active=True
            worker.start()
            return worker,stream,index,until,False

    def run_owned(self,request,offered,index,until):
        try:
            x=self.complete(request,offered,index,until=until)
            return {**x,'wire_nonstream':response_bytes(x,False,self.profile.model_id),
                    'wire_sse':response_bytes(x,True,self.profile.model_id)}
        finally:
            with self.lock:
                self.active=False
                # A browser timeout cannot take ownership of an already authorized run.
                if self.terminal:
                    self.replay_cutoff=self.end if self.profile.kind=='pinned-review-160k' else min(self.end,time.monotonic()+TERMINAL_REPLAY_S)
                    if self.terminal=='UPSTREAM_BLOCKED':
                        self.done.set()

    def note_client(self,index,disconnected=False,final_delivered=False):
        with self.lock:
            if disconnected:
                self.routes[index-1]['caller_disconnections']+=1
            if final_delivered and self.terminal=='COMPLETE_TRANSPORT' and index==len(self.routes):
                self.delivered=True
                self.done.set()

    def complete(self,request,offered,index,abort=None,until=None):
        try:
            if until is None:
                until=min(self.end,time.monotonic()+self.profile.limits.per_request_seconds)
            if abort:
                x=self.upstream(request,self.profile,offered,until,abort)
            else:
                x=self.upstream(request,self.profile,offered,until)
            with self.lock:
                check(self.terminal!='STREAM_INTERRUPTED','STREAM_REQUEST_CANCELLED')
                event = {'post_index':index,'execution_id':x['id'],'finish_reason':x['finish'],'usage':x['usage'],
                         'upstream_ttft_ms':x['ttft_ms'],'backend_wall_ms':x['backend_wall_ms'],'sse':x['sse']}
                if x['tool']:
                    tool = x['tool']
                    read_target = x['target']
                    check(read_target in offered and tool['id'] not in self.issued and index<=len(self.profile.targets),
                          'DUPLICATE_OR_OUT_OF_SCOPE_TOOL_CYCLE')
                    self.issued[tool['id']] = (tool,read_target)
                    event.update(approved_tool_name=read_target.wire_name,approved_target_id=read_target.target_id,
                                 approved_tool_arguments_sha256=sha(canonical(read_target.args())),
                                 approved_tool_range={'start_char':0,'chars_to_read':read_target.count})
                else:
                    check(x['finish']=='stop' and not offered and
                          len(self.routes[-1]['validated_files'])==len(self.profile.targets),
                          'FULL_NATIVE_READ_REQUIRED_BEFORE_FINAL')
                    self.terminal='COMPLETE_TRANSPORT'
                    event['final_visible_text_sha256']=sha(content_bytes(x['text']))
                self.events.append(event)
            return x
        except Exception as exc:
            with self.lock:
                if self.terminal!='STREAM_INTERRUPTED':
                    failure={'post_index':index,'failure':public_error(exc)}
                    if hasattr(exc,'sse_stats'):
                        failure['sse']=exc.sse_stats
                    self.events.append(failure)
                    self.terminal='UPSTREAM_BLOCKED'
            raise

    def stream_note(self,index,**values):
        with self.lock:
            d=self.routes[index-1].setdefault('stream_transport',{'mode':STREAM_MODE})
            d.update(values)

    def stream_failed(self,index,why):
        with self.lock:
            d=self.routes[index-1].setdefault('stream_transport',{'mode':STREAM_MODE})
            d.update(failure=why,client_final_sse_written=False)
            self.terminal='STREAM_INTERRUPTED'
            if not any(event['post_index']==index for event in self.events):
                self.events.append({'post_index':index,'failure':why})

    def finish_call(self,delivered=False):
        with self.lock:
            self.active=False
            if self.terminal:
                self.delivered=delivered and self.terminal=='COMPLETE_TRANSPORT'
                self.done.set()

    def report(self):
        with self.lock:
            return dict(admitted_posts=len(self.routes),approved_tool_calls=len(self.issued),
                        route_profiles=list(self.routes),events=list(self.events),rejection_counts=dict(self.denials),
                        terminal_result=self.terminal,final_reply_forwarded=self.delivered)

class LoopbackGuard(http.server.ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=False
    request_queue_size=8
    block_on_close=False

    def __init__(self, state, port):
        self.state=state
        self.slots=threading.BoundedSemaphore(MAX_SESSIONS)
        super().__init__((HOST,port),Handler,bind_and_activate=False)
        try:
            if os.name=='nt':
                self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
            self.server_bind()
            self.server_activate()
        except BaseException:
            self.server_close()
            raise

    def get_request(self):
        conn,address=super().get_request()
        conn.settimeout(8)
        return conn,address

    def process_request(self,request,client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self,request,client_address):
        try:
            super().process_request_thread(request,client_address)
        finally:
            self.slots.release()

    def handle_error(self,request,client_address):
        pass  # never dump raw request bodies, headers, reasons or file/tool text in server logging

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'BionicStage63'
    sys_version = ''

    def log_message(self,*args):
        pass

    def reply(self,status,data,mime='application/json'):
        self.close_connection = True
        self.send_response(status)
        self.send_header('Content-Type',mime)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('Connection','close')
        self.end_headers()
        if self.command!='HEAD':
            self.wfile.write(data)
            self.wfile.flush()

    def send_error(self,status,message=None,explain=None):
        self.reply(status,canonical({'error':{'code':'REJECTED_HTTP_REQUEST'}}))

    def fail(self,status,code):
        self.server.state.reject(code)
        self.reply(status,canonical({'error':{'type':'bionic_stage63_guard','code':code}}))

    def authorized(self):
        a=self.headers.get_all('Authorization',[])
        if len(a)!=1 or not a[0].startswith('Bearer '):
            return False
        try:
            return hmac.compare_digest(a[0][7:],self.server.state.bearer)
        except TypeError:
            return False

    def handle_expect_100(self):
        self.fail(417,'HTTP_EXPECT_NOT_ALLOWED')
        return False

    def do_GET(self):
        if not self.authorized():
            return self.fail(401,'UNAUTHORIZED')
        st=self.server.state
        if self.path=='/v1/models':
            self.reply(200,canonical(st.models))
        elif self.path=='/health':
            self.reply(200,canonical({'status':'READY','streaming_transport':STREAM_MODE,**st.profile.proof()}))
        else:
            self.fail(403,'HTTP_ROUTE_NOT_ALLOWED')

    def do_POST(self):
        if not self.authorized():
            return self.fail(401,'UNAUTHORIZED')
        if self.path!='/v1/chat/completions':
            return self.fail(403,'HTTP_ROUTE_NOT_ALLOWED')
        st=self.server.state
        try:
            size=self.headers.get_all('Content-Length',[])
            check(len(size)==1 and re.fullmatch(r'[1-9][0-9]{0,7}',size[0]) and
                  not self.headers.get_all('Transfer-Encoding',[]),'BAD_HTTP_CONTENT_LENGTH')
            octets=int(size[0])
            enc=self.headers.get_all('Content-Encoding',[])
            ctype=self.headers.get_all('Content-Type',[])
            check(len(ctype)==1 and ctype[0].split(';',1)[0].strip().lower()=='application/json' and
                  (not enc or enc==['identity']),'NON_JSON_HTTP_REQUEST')
            check(octets<=st.profile.limits.request_bytes,'HTTP_REQUEST_TOO_LARGE')
            raw=self.rfile.read(octets)
            check(len(raw)==octets,'INCOMPLETE_HTTP_REQUEST')
            worker,stream,index,until,reattached=st.admit(parse(raw),octets)
        except Exception as exc:
            return self.fail(403,public_error(exc))
        if stream:
            return self.stream_admitted(st,worker,index,until,reattached)
        try:
            if not worker.done.is_set() and not worker.wait(max(0,until-time.monotonic())):
                return self.reply(202,canonical({'status':'running','post_index':index}))
            if worker.failure:
                return self.fail(502,public_error(worker.failure))
            self.reply(200,worker.result['wire_nonstream'])
            st.note_client(index,final_delivered=worker.result['finish']=='stop')
        except OSError:
            st.note_client(index,disconnected=True)

    def stream_admitted(self,st,w,index,until,reattached):
        # Clients subscribe to one existing validated job; disconnecting cancels only this subscription.
        started=time.monotonic()
        count=0
        def pulse():
            nonlocal count
            self.wfile.write(SAFE_COMMENT)
            self.wfile.flush()
            count+=1
            if not reattached:
                st.stream_note(index,heartbeat_comments=count)
        def stream_error(code):
            data={'error':{'type':'bionic_stage63_guard','code':code,'message':code}}
            self.wfile.write(b'data: '+canonical(data)+b'\n\n')
            self.wfile.flush()
        try:
            self.close_connection=True
            self.send_response(200)
            for k,v in (('Content-Type','text/event-stream; charset=utf-8'),('Cache-Control','no-store, no-transform'),
                        ('Connection','close'),('X-Accel-Buffering','no')):
                self.send_header(k,v)
            self.end_headers()
            if reattached:
                self.wfile.write(b': attached to existing task\n\n')
            pulse()
            if not reattached:
                st.stream_note(index,early_headers=True,first_comment_ms=round((time.monotonic()-started)*1000),
                               keepalive_interval_s=KEEPALIVE_PERIOD_S)
            next_pulse=time.monotonic()+KEEPALIVE_PERIOD_S
            while not w.done.is_set():
                now=time.monotonic()
                if now>=until:
                    stream_error('APPROVED_STREAM_VALIDATION_DEADLINE')
                    return
                if now>=next_pulse:
                    pulse()
                    next_pulse=time.monotonic()+KEEPALIVE_PERIOD_S
                if peer_gone(self.connection,w,min(DISCONNECT_POLL_S,max(0.0,next_pulse-now),until-now)):
                    st.note_client(index,disconnected=True)
                    return
            if w.failure:
                stream_error(public_error(w.failure))
                st.stream_note(index,client_error_sse_written=True)
                return
            self.wfile.write(w.result['wire_sse'])
            self.wfile.flush()
            st.stream_note(index,client_final_sse_written=True)
            st.note_client(index,final_delivered=w.result['finish']=='stop')
        except OSError:
            st.note_client(index,disconnected=True)


def attest_metrics(port,report):
    metrics=local_json(port,'/metrics')
    rows=metrics.get('requests') if type(metrics) is dict else None
    events=report['events']
    check(type(rows) is list and len(rows)==len(events)==report['admitted_posts'] and 2<=len(rows)<=4,
          'ENGINE_METRICS_UNMATCHED_POST_COUNT')
    want=sorted((e['usage']['prompt_tokens'],e['usage']['completion_tokens'],e['usage']['prompt_tokens_details']['cached_tokens']) for e in events)
    got=[]
    for r in rows:
        check(type(r) is dict,'BAD_ENGINE_METRICS_ROW')
        t=tuple(r.get(k) for k in ('prompt_tokens','output_tokens','reused'))
        check(all(type(n) is int and n>=0 for n in t),'BAD_ENGINE_METRICS_TOKEN_COUNTS')
        got.append(t)
    check(sorted(got)==want,'ENGINE_METRICS_UNMATCHED_TOKEN_COUNTS')
    numeric=('prompt_ms','decode_ms','decode_tok_s','first_engine_token_s','prompt_tokens','output_tokens','reused',
             'drafts_offered','drafts_accepted')
    return [{**{k:r[k] for k in numeric if type(r.get(k)) in (int,float)},
             'finish':r.get('finish') if r.get('finish') in ('stop','tool_calls','length') else None} for r in rows]

def read_local_profile(p,expected):
    check(not p.is_symlink() and p.is_file(),'BAD_PROFILE_FILE')
    with p.open('rb') as f:
        return load_profile(f.read(PROFILE_BYTES+1),expected)

def create_receipt(path,value):
    fl=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)
    fd=os.open(path,fl,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(canonical(value)+b'\n')
        f.flush()
        os.fsync(f.fileno())

def preflight_receipt(path):
    check(path.name not in ('','.','..') and not path.exists() and not path.is_symlink() and
          path.parent.is_dir() and path.parent.resolve()==path.parent.absolute(),'RECEIPT_DESTINATION_NOT_FRESH')

def cli(argv=None):
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--profile',required=True,type=Path)
    cli.add_argument('--profile-sha256',required=True)
    cli.add_argument('--inspect-profile',action='store_true')
    cli.add_argument('--listen-port',type=int)
    cli.add_argument('--upstream-port',type=int)
    cli.add_argument('--receipt',type=Path)
    a=cli.parse_args(argv)
    rec=None
    guard=None
    st=None
    status=1
    try:
        profile=read_local_profile(a.profile,a.profile_sha256)
        if a.inspect_profile:
            check(a.listen_port is None and a.upstream_port is None and a.receipt is None,'PROFILE_INSPECT_HAS_SIDE_EFFECT_ARGUMENTS')
            print(canonical(dict(status='PREFLIGHT_PROFILE_ONLY',**profile.proof())).decode(),flush=True)
            return 0
        check(all(type(p) is int and 1024<=p<=65535 for p in (a.listen_port,a.upstream_port)) and
              a.listen_port!=a.upstream_port and a.receipt is not None,'BAD_LOOPBACK_PORTS_OR_RECEIPT')
        preflight_receipt(a.receipt)
        auth=sys.stdin.buffer.readline(AUTH_BYTES+1)
        check(0<len(auth)<=AUTH_BYTES and auth.endswith(b'\n'),'MISSING_BOUNDED_STDIN_AUTHORITY')
        lease,bearer=load_authority(auth,profile)
        rec=dict(schema='bionic.external-provider.receipt/1',status='BLOCKED',lease=lease,started_utc=instant(),
                 listener_host=HOST,listener_port=a.listen_port,upstream_port=a.upstream_port,
                 output_token_limit=OUTPUT,streaming_transport=STREAM_MODE,**profile.proof())
        models=validate_models(profile,local_json(a.upstream_port,'/v1/models'))
        initial_metrics=local_json(a.upstream_port,'/metrics')
        check(type(initial_metrics) is dict and initial_metrics.get('requests')==[],'UPSTREAM_NOT_FRESH_ISOLATED_SLOT')
        st=State(profile,bearer,models,lambda req,p,offer,end,abort=None:call_upstream(a.upstream_port,req,p,offer,end,abort))
        guard=LoopbackGuard(st,a.listen_port)
        t=threading.Thread(target=guard.serve_forever,kwargs={'poll_interval':0.1},daemon=True)
        t.start()
        print(canonical(dict(status='READY',lease=lease,listen_host=HOST,listen_port=a.listen_port,
                             output_token_limit=OUTPUT,**profile.proof())).decode(),flush=True)
        # A terminal lease stays available briefly for authenticated identical retries.
        while time.monotonic()<st.end:
            with st.lock:
                cutoff=st.replay_cutoff
            if profile.kind!='pinned-review-160k' and cutoff is not None and time.monotonic()>=cutoff:
                break
            time.sleep(.2)
        summary=st.report()
        rec['requests']=summary
        if summary['terminal_result']=='BOUND_CONTINUATION_REJECTED':
            rec['continuation_denial']=st.continuation_denial
            raise Reject(st.continuation_denial['reason'])
        if summary['terminal_result']=='UPSTREAM_BLOCKED':
            raise Reject(summary['events'][-1]['failure'])
        if summary['terminal_result']=='STREAM_INTERRUPTED':
            raise Reject(summary['route_profiles'][-1]['stream_transport']['failure'])
        check(summary['terminal_result']=='COMPLETE_TRANSPORT' and summary['final_reply_forwarded'],
              'BIONIC_COMPLETION_NOT_DELIVERED' if st.done.is_set() else 'NO_TERMINAL_BIONIC_TURN_BEFORE_EXPIRY')
        rec['engine_requests']=attest_metrics(a.upstream_port,summary)
        rec['status']='PASS_EXTERNAL_STRATA_TRANSPORT'
        status=0
    except Exception as exc:
        why=public_error(exc)
        if rec is None:
            print(canonical({'status':'BLOCKED','reason':why}).decode(),flush=True)
        else:
            rec['reason']=why
    finally:
        if guard:
            guard.shutdown()
            guard.server_close()
        if rec is not None:
            if st is not None and 'requests' not in rec:
                rec['requests']=st.report()
            rec['guard_listener_stopped']=guard is not None
            rec['upstream_lifecycle_owned']=False
            rec['terminal']=True
            rec['finished_utc']=instant()
            try:
                create_receipt(a.receipt,rec)
            except Exception:
                rec['status']='BLOCKED';rec['reason']='TERMINAL_RECEIPT_NOT_WRITTEN';status=3
            print(canonical(rec).decode(),flush=True)
    return status

if __name__=='__main__':
    raise SystemExit(cli())
