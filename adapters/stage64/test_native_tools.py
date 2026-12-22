"""Offline regression: real production projection/handler/SSE validator, fake engine, no sockets."""
import io
import json
import sys
import time
import unittest
from email.message import Message
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

HERE = Path(__file__).resolve().parent
sys.path.insert(1, str(HERE / 'deployed'))
import production_state as prod
from stage63_profile import Reject, canonical, load_profile
from stage63_sse import collect_sse

def message(role, text):
    return {'role': role, 'content': text}

def parsed_frames(payload):
    return [json.loads(l[6:]) for l in payload.splitlines()
            if l.startswith(b'data: ') and not l.startswith(b'data: [DONE]')]

def engine_frame(req, offered, deadline, answer, n):
    """Parse actual Strata SSE protocol, never short-circuit production validation."""
    usage = {'prompt_tokens': 100, 'completion_tokens': 20, 'total_tokens': 120,
             'prompt_tokens_details': {'cached_tokens': 10},
             'completion_tokens_details': {'reasoning_tokens': 0}}
    base = {'id': 'chatcmpl-' + format(n, '024x'), 'model': req['model']}
    delta = {'content': answer} if isinstance(answer, str) else {'tool_calls': answer if isinstance(answer, list) else [answer]}
    finish = 'stop' if isinstance(answer, str) else 'tool_calls'
    rows = ({**base,'choices':[{'index':0,'delta':delta,'finish_reason':None}]},
            {**base,'usage':usage,'choices':[{'index':0,'delta':{},'finish_reason':finish}]})
    wire = b''.join(b'data: '+canonical(r)+b'\n\n' for r in rows) + b'data: [DONE]\n\n'
    return collect_sse(io.BytesIO(wire), PROFILE, offered, deadline, time.monotonic())

MANIFEST = json.loads((HERE/'deploy.json').read_text())['checksums']
PROFILE = load_profile((HERE/'deployed/profiles/production.json').read_bytes(),
                       MANIFEST['profiles/production.json'])
TARGET = PROFILE.targets[0]

class MemoryLog:
    def __init__(self, value=b''):
        self.data = value
        self.parent = MagicMock()  # in-memory audit/event write sink
    def open(self, mode): return io.BytesIO(self.data)
    def stat(self): return SimpleNamespace(st_size=len(self.data))
    def is_file(self): return True

def read_def():
    return {'type':'function','function':{'name':TARGET.wire_name}}

class OfflineProduction(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.answers = []
        self.entered, self.release = Event(), Event()
        self.release.set()
        self.addCleanup(self.release.set)
        self.logs = MemoryLog()
        self.state = prod.ProductionState(PROFILE, 'fixture-not-a-credential', {}, self.engine,
                                          live_log=self.logs)

    def engine(self, req, profile, offered, deadline, abort):
        self.calls.append(req)
        self.entered.set()
        if not self.release.wait(3): raise RuntimeError('fixture release timed out')
        answer=self.answers.pop(0) if self.answers else 'Ответ'
        if isinstance(answer,Exception): raise answer
        return engine_frame(req,offered,deadline,answer,len(self.calls))

    def body(self,*msgs,**extra): return dict(model=PROFILE.model_id, messages=list(msgs), **extra)
    def admit(self,body): return self.state.admit(body,len(canonical(body)))
    def complete(self,body):
        w,*_=self.admit(body)
        self.assertTrue(w.wait(3))
        if w.failure: raise w.failure
        return json.loads(w.result['wire_nonstream']),parsed_frames(w.result['wire_sse'])

    def get(self, route, auth=None, method='GET'):
        h = object.__new__(prod.ProductionHandler)
        h.path, h.command = route, method
        h.server,h.headers = SimpleNamespace(state=self.state),Message()
        if auth is not None: h.headers['Authorization'] = auth
        h.reply = Mock()
        getattr(h,'do_'+method)()
        status, raw = h.reply.call_args.args
        return status,json.loads(raw)

    def test_unpinned_consecutive_user_turns(self):
        first=message('user','Сравни две локальные версии проекта.')
        reply,_=self.complete(self.body(first))
        assistant=reply['choices'][0]['message']
        second=message('user','Что изменилось во второй версии?')
        self.complete(self.body(first,assistant,second))
        self.assertEqual(self.calls[1]['messages'][-3:],[first,assistant,second])
        self.assertEqual(self.calls[1]['max_completion_tokens'],16000)
        self.assertEqual(PROFILE.limits.context,160000)
        self.assertEqual(len(self.calls),2)

    def test_inflight_and_terminal_reattach(self):
        self.release.clear()
        body=self.body(message('user','Текущее состояние задачи?'),stream=True)
        w,_,i,_,duplicate=self.admit(body)
        self.assertTrue(self.entered.wait(2)); self.assertFalse(duplicate)
        self.state.note_client(i,disconnected=True)
        w2,_,i2,_,again=self.admit(dict(body,stream=False))
        self.assertTrue(again);self.assertIs(w,w2);self.assertEqual(i,i2)
        second=self.body(message('user','Другая задача.'),stream=True)
        wq,_,iq,_,dupe=self.admit(second)
        self.assertFalse(dupe);self.assertNotEqual(i,iq);self.assertFalse(wq.done.is_set())
        self.assertEqual(len(self.calls),1)
        self.assertEqual(self.state.telemetry()['queue_depth'],1)
        same,_,_,_,again=self.admit(second)
        self.assertTrue(again);self.assertIs(same,wq)
        self.release.set();self.assertTrue(w.wait(3));self.assertIsNone(w.failure)
        self.assertTrue(wq.wait(3));self.assertIsNone(wq.failure)
        w3,_,_,_,again=self.admit(body)
        self.assertTrue(again);self.assertIs(w,w3);self.assertEqual(len(self.calls),2)
        self.assertEqual(self.state.events[0]['disconnections'],1)
        self.assertEqual(self.state.telemetry()['queue_depth'],0)

    def test_unauthorized_status_and_completions_are_rejected(self):
        for path,method in [('/stage64/status','GET'),('/v1/chat/completions','POST')]:
            for auth in (None,'Bearer wrong'):
                status,body=self.get(path,auth,method)
                self.assertEqual(status,401);self.assertEqual(body['error']['code'],'UNAUTHORIZED')
        self.assertEqual(self.calls,[])

    def test_authorized_status_and_finite_routes(self):
        auth='Bearer '+self.state.bearer
        code,payload=self.get('/stage64/status',auth)
        self.assertEqual(code,200);self.assertEqual(payload['schema'],'bionic.strata-live/1')
        self.assertNotIn(self.state.bearer,json.dumps(payload))
        code,err=self.get('/not-a-route',auth)
        self.assertEqual(code,403);self.assertEqual(err['error']['code'],'HTTP_ROUTE_NOT_ALLOWED')

    def test_tools_not_offered_by_profile_are_never_forwarded(self):
        read=read_def()
        read['function'].update(description='discard-this-description',parameters={'type':'object'})
        b=self.body(message('user','Разбери '+ ' и '.join(t.path for t in PROFILE.targets)),
                    tools=[read,{'type':'function','function':{'name':'unlisted_test_tool'}}])
        r,offered=prod.project(b,PROFILE,{})
        self.assertEqual(offered,PROFILE.targets)
        self.assertEqual([t['function']['name'] for t in r['tools']],[TARGET.wire_name])
        self.assertNotIn('discard-this-description',str(r))
        spec=r['tools'][0]['function']['parameters']
        self.assertEqual(spec['oneOf'],[t.spec() for t in PROFILE.targets])
        with self.assertRaisesRegex(Reject,'BAD_OR_DUPLICATED_PERMITTED_TOOL'):
            prod.project({**b,'tools':[read,read]},PROFILE,{})

    @staticmethod
    def call():
        return {'id':'stage64-fixture-read','type':'function','function':{
            'name':TARGET.wire_name,'arguments':canonical(TARGET.args()).decode()}}

    def test_two_sequential_distinct_typed_reads(self):
        self.assertGreaterEqual(len(PROFILE.targets),2,'the agreed deployment needs two meaningful read targets')
        first,second=PROFILE.targets[:2]
        order=(second,first)  # named first is *not* profile order
        u=message('user',f'Сверь {second.path} с {first.path} и дай итог.')
        chain=[u]
        for idx,target in enumerate(order):
            call={'id':f'fixture-{idx}','type':'function','function':{
                'name':target.wire_name,'arguments':canonical(target.args()).decode()}}
            self.answers.append(call)
            result,_=self.complete(self.body(*chain,tools=[read_def()]))
            req=self.calls[-1]
            self.assertIs(req['parallel_tool_calls'],False)
            self.assertEqual(len(req['tools']),1)
            expected={'type':'object','oneOf':[x.spec() for x in order]} if idx==0 else target.spec()
            self.assertEqual(req['tools'][0]['function']['parameters'],expected)
            self.assertEqual(result['choices'][0]['finish_reason'],'tool_calls')
            a=result['choices'][0]['message']
            self.assertEqual(a['tool_calls'],[call])
            evidence=(HERE/'workspace'/Path(target.path).name).read_bytes().decode('utf-8')
            chain.extend([a,{'role':'tool','tool_call_id':call['id'],'content':evidence}])
        final,_=self.complete(self.body(*chain,tools=[read_def()]))
        self.assertEqual(final['choices'][0]['finish_reason'],'stop')
        self.assertEqual(len([m for m in self.calls[-1]['messages'] if m['role']=='tool']),2)
        self.assertNotIn('tools',self.calls[-1])

    def test_two_batch_results_are_preserved_and_reconciled_in_call_order(self):
        first,second=PROFILE.targets[:2]
        order=[second,first]
        u=message('user',f'Сверь {second.path} с {first.path}.')
        self.answers.append([
            {'index':idx,'id':f'fixture-read-{idx}','type':'function','function':{
                'name':target.wire_name,'arguments':canonical(target.args()).decode()}}
            for idx,target in enumerate(order)])
        reply,frames=self.complete(self.body(u,tools=[read_def()]))
        a=reply['choices'][0]['message']
        ids=[f'fixture-read-{i}' for i in range(2)]
        self.assertEqual([x['id'] for x in a['tool_calls']],ids)
        self.assertEqual([f['index'] for e in frames for f in e['choices'][0]['delta'].get('tool_calls',[])],[0,1])
        results=[{'role':'tool','tool_call_id':i,
                   'content':(HERE/'workspace'/Path(t.path).name).read_text()} for i,t in zip(ids,order)]
        with self.assertRaisesRegex(Reject,'UNISSUED_TOOL_CALL_REPLAY'):
            self.admit(self.body(message('user','Чужая задача'),a,*results,tools=[read_def()]))
        with self.assertRaisesRegex(Reject,'UNBOUND_NATIVE_TOOL_RESULT'):
            self.admit(self.body(u,a,results[0],results[0],tools=[read_def()]))
        with self.assertRaisesRegex(Reject,'MISSING_CURRENT_USER_OR_RESULT'):
            self.admit(self.body(u,a,results[0],tools=[read_def()]))
        with self.assertRaisesRegex(Reject,'UNVERIFIED_NATIVE_TOOL_RESULT'):
            self.admit(self.body(u,a,results[0],{**results[1],'content':'No permission'},tools=[read_def()]))
        self.complete(self.body(u,a,*reversed(results),tools=[read_def()]))
        self.assertEqual([m['tool_call_id'] for m in self.calls[-1]['messages'] if m['role']=='tool'],ids)
        self.assertNotIn('tools',self.calls[-1])

    def test_native_tool_continuation_waits_behind_title_instead_of_403(self):
        u=message('user',f'Прочитай {TARGET.path}.')
        self.answers.append(self.call())
        first,_=self.complete(self.body(u,tools=[read_def()]))
        a=first['choices'][0]['message']
        valid=(HERE/'workspace'/Path(TARGET.path).name).read_text()
        result={'role':'tool','tool_call_id':self.call()['id'],'content':valid}
        self.release.clear()
        self.entered.clear()
        self.answers.extend(['Служебное название','Рабочий итог'])
        title,*_=self.admit(self.body(message('user','Назови разговор.')))
        self.assertTrue(self.entered.wait(2))
        follow=self.body(u,a,result,tools=[read_def()],stream=True)
        w,_,_,_,new=self.admit(follow)
        self.assertFalse(new)
        self.assertFalse(w.done.is_set())
        same,_,_,_,replayed=self.admit(follow)
        self.assertTrue(replayed)
        self.assertIs(same,w)
        self.assertEqual(len(self.calls),2)
        self.release.set()
        self.assertTrue(title.wait(3))
        self.assertTrue(w.wait(3))
        self.assertIsNone(w.failure)
        self.assertEqual(w.result['text'],'Рабочий итог')
        self.assertEqual(len(self.calls),3)
        self.assertEqual(self.calls[-1]['messages'][-1],result)

    def test_interleaved_sse_fragments_reassemble_all_calls_in_index_order(self):
        def backend(req,profile,offered,deadline,abort):
            rid='chatcmpl-' + 'e'*24
            base={'id':rid,'model':profile.model_id}
            def row(ds):return {**base,'choices':[{'index':0,'delta':{'tool_calls':ds},'finish_reason':None}]}
            f=[];g=[]
            for i,t in enumerate(offered):
                args=canonical(t.args()).decode()
                f.append({'index':i,'id':f'frag-{i}','type':'function','function':{'name':t.wire_name,'arguments':args[:31]}})
                g.append({'index':i,'function':{'arguments':args[31:]}})
            usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220,
                   'prompt_tokens_details':{'cached_tokens':0},'completion_tokens_details':{'reasoning_tokens':0}}
            frames=[row([f[1]]),row([f[0],g[1]]),row([g[0]]),
                    {**base,'usage':usage,'choices':[{'index':0,'delta':{},'finish_reason':'tool_calls'}]}]
            wire=b''.join(b'data: '+canonical(x)+b'\n\n' for x in frames)+b'data: [DONE]\n\n'
            return collect_sse(io.BytesIO(wire),profile,offered,deadline,time.monotonic())
        self.state.upstream=backend
        r,_=self.complete(self.body(message('user','Сверь '+ ' и '.join(t.path for t in PROFILE.targets)),tools=[read_def()]))
        x=r['choices'][0]['message']['tool_calls']
        self.assertEqual([i['id'] for i in x],['frag-0','frag-1'])
        self.assertEqual([json.loads(i['function']['arguments']) for i in x],[t.args() for t in PROFILE.targets])

    def test_failed_call_does_not_make_server_unready_or_relay_partial_batch(self):
        self.state.readiness=lambda:True
        t=PROFILE.targets[0]
        self.answers.append([
            {'index':i,'id':f'dup-{i}','type':'function','function':{
                'name':t.wire_name,'arguments':canonical(t.args()).decode()}} for i in range(2)])
        w,*_=self.admit(self.body(message('user',f'Сверь {TARGET.path}.'),tools=[read_def()]))
        self.assertTrue(w.wait(3))
        self.assertEqual(str(w.failure),'DUPLICATE_UPSTREAM_READ')
        self.assertFalse(self.state.issued)
        self.assertEqual(self.get('/health','Bearer '+self.state.bearer)[0],200)
        reply,_=self.complete(self.body(message('user','Ответь на новый вопрос.')))
        self.assertEqual(reply['choices'][0]['finish_reason'],'stop')

    def test_ordinary_native_tool_with_different_arguments_and_linked_results(self):
        nm='freefall_status_fixture'
        schema={'type':'function','function':{'name':nm,'description':'inspect isolated test app',
                 'parameters':{'type':'object','properties':{'app':{'type':'string'}}}}}
        u=message('user','Проверь тестовый редактор.')
        parts=[{'index':i,'id':f'v-{i}','type':'function','function':{'name':nm,
             'arguments':canonical({'app':app}).decode()}} for i,app in enumerate(('Test 1','Test 2'))]
        self.answers.append(parts)
        first,_=self.complete(self.body(u,tools=[schema]))
        a=first['choices'][0]['message']
        self.assertEqual(len(a['tool_calls']),2)
        self.assertEqual(self.calls[0]['tools'],[schema])
        results=[{'role':'tool','tool_call_id':f'v-{i}','content':[{'type':'text','text':f'status {i}'}]} for i in range(2)]
        with self.assertRaisesRegex(Reject,'UNISSUED_TOOL_CALL_REPLAY'):
            self.admit(self.body(message('user','Чужая задача'),a,*results,tools=[schema]))
        self.complete(self.body(u,a,*results,tools=[schema]))
        self.assertEqual([x['content'] for x in self.calls[-1]['messages'] if x['role']=='tool'],
                         ['status 0','status 1'])

    def test_unchanged_freefall_dry_run_ends_repeat_without_second_native_execution(self):
        nm='call_mcp_tool'
        fd={'type':'function','function':{'name':nm,'parameters':{'type':'object'}}}
        u=message('user','Проверь, подключён ли тестовый Freefall.')
        arg=canonical({'mcp_name':'Freefall','tool_name':'freefall_observe','params_json':'{}'}).decode()
        def obs(i):
            return {'id':f'observe-{i}','type':'function','function':{'name':nm,'arguments':arg}}
        self.answers.extend([obs(1),obs(2)])
        x,_=self.complete(self.body(u,tools=[fd])); ac=x['choices'][0]['message']
        res={'role':'tool','tool_call_id':'observe-1','content':'{"seq":5,"mode":"dry-run","tasks":[]}'}
        w,*_=self.admit(self.body(u,ac,res,tools=[fd]))
        self.assertTrue(w.wait(3))
        self.assertEqual(str(w.failure),'FREEFALL_NO_PROGRESS_DRY_RUN')
        self.assertEqual(set(self.state.issued),{'observe-1'})

    def test_freefall_dry_run_guard_does_not_block_legitimate_continuations(self):
        nm='call_mcp_tool'
        fd={'type':'function','function':{'name':nm,'parameters':{'type':'object'}}}
        u=message('user','Проверь тестовый Freefall.')
        arg={'mcp_name':'Freefall','tool_name':'freefall_observe','params_json':'{}'}
        def obs(i,params):
            return {'id':f'observe-{i}','type':'function','function':{
                'name':nm,'arguments':canonical(params).decode()}}
        cases=[
            ('active',{'seq':5,'mode':'live','tasks':[]},arg,False),
            ('tasks',{'seq':5,'mode':'dry-run','tasks':[{'id':'fixture'}]},arg,False),
            ('changed_args',{'seq':5,'mode':'dry-run','tasks':[]},
             {**arg,'params_json':'{"fixture":true}'},False),
            ('new_user_turn',{'seq':5,'mode':'dry-run','tasks':[]},arg,True),
        ]
        for n,(label,receipt,params,new_turn) in enumerate(cases):
            with self.subTest(label=label):
                self.setUp()
                self.answers.extend([obs(2*n, arg),obs(2*n+1,params)])
                first,_=self.complete(self.body(u,tools=[fd]))
                ac=first['choices'][0]['message']
                result={'role':'tool','tool_call_id':f'observe-{2*n}',
                        'content':canonical(receipt).decode()}
                messages=[u,ac,result]
                if new_turn:messages.append(message('user','Проверь снова.'))
                second,_=self.complete(self.body(*messages,tools=[fd]))
                self.assertEqual(second['choices'][0]['message']['tool_calls'][0]['id'],
                                 f'observe-{2*n+1}')

    def test_freefall_dry_run_guard_rejects_complete_batch_before_issuing(self):
        nm='call_mcp_tool'
        fd={'type':'function','function':{'name':nm,'parameters':{'type':'object'}}}
        u=message('user','Проверь тестовый Freefall.')
        arg=canonical({'mcp_name':'Freefall','tool_name':'freefall_observe','params_json':'{}'}).decode()
        def obs(i):
            return {'id':f'observe-{i}','type':'function','function':{'name':nm,'arguments':arg}}
        other={'id':'other-call','type':'function','function':{
            'name':'fixture_status','arguments':'{}'}}
        extra={'type':'function','function':{'name':'fixture_status','parameters':{'type':'object'}}}
        self.answers.extend([obs(1),[{'index':0,**other},{'index':1,**obs(2)}]])
        first,_=self.complete(self.body(u,tools=[fd,extra]))
        receipt={'role':'tool','tool_call_id':'observe-1','content':'{"seq":5,"mode":"dry-run","tasks":[]}'}
        body=self.body(u,first['choices'][0]['message'],receipt,tools=[fd,extra])
        w,*_=self.admit(body)
        self.assertTrue(w.wait(3))
        self.assertEqual(str(w.failure),'FREEFALL_NO_PROGRESS_DRY_RUN')
        self.assertEqual(set(self.state.issued),{'observe-1'})
        self.assertIsNone(w.result)
        # Reattachment returns the same refused operation, never a new call.
        same,*_=self.admit(body)
        self.assertIs(same,w)
        self.assertEqual(len(self.calls),2)

    def test_unannounced_native_tool_is_not_forwarded(self):
        self.answers.append({'id':'unoffered-1','type':'function','function':{
            'name':'not_installed','arguments':'{}'}})
        w,*_=self.admit(self.body(message('user','Проверь редактор.'),tools=[read_def()]))
        self.assertTrue(w.wait(3))
        self.assertEqual(str(w.failure),'TOOL_ARGUMENT_OUTSIDE_PERMIT')
        self.assertFalse(self.state.issued)

    def test_native_tool_arguments_must_be_an_object(self):
        self.answers.append({'id':'malformed-1','type':'function','function':{
            'name':read_def()['function']['name'],'arguments':'[]'}})
        w,*_=self.admit(self.body(message('user','Проверь редактор.'),tools=[read_def()]))
        self.assertTrue(w.wait(3))
        self.assertEqual(str(w.failure),'BAD_TOOL_ARGS_SHAPE')
        self.assertFalse(self.state.issued)

    def test_batch_without_exact_allowed_read_is_rejected(self):
        second=PROFILE.targets[1]
        self.answers.append([
            {'index':i,'id':f'fixture-wrong-{i}','type':'function','function':{
                'name':second.wire_name,'arguments':canonical(second.args()).decode()}}
            for i in range(2)])
        w,*_=self.admit(self.body(message('user',f'Прочитай только {TARGET.path}.'),tools=[read_def()]))
        self.assertTrue(w.wait(3))
        self.assertIsInstance(w.failure,Reject)
        self.assertEqual(str(w.failure),'TOOL_ARGUMENT_OUTSIDE_PERMIT')
        self.assertIsNone(w.result)
        self.assertFalse(self.state.issued)

    def test_path_not_requested_in_this_turn_is_rejected(self):
        first,second=PROFILE.targets[:2]
        self.answers.append({'id':'fixture-out-of-order','type':'function','function':{
            'name':second.wire_name,'arguments':canonical(second.args()).decode()}})
        w,*_=self.admit(self.body(message('user',f'Прочитай только {first.path}.'),
                                  tools=[read_def()]))
        self.assertTrue(w.wait(3))
        self.assertIsInstance(w.failure,Reject)
        self.assertEqual(str(w.failure),'TOOL_ARGUMENT_OUTSIDE_PERMIT')
        self.assertIsNone(w.result)
        self.assertFalse(self.state.issued)

    def test_health_is_fail_closed_and_fresh(self):
        auth='Bearer '+self.state.bearer
        ready=Mock(side_effect=[False,True,False])
        self.state.readiness=ready
        self.assertEqual(self.get('/health',auth)[0],503)
        self.assertEqual(self.get('/health',auth)[0],200)
        self.assertEqual(self.get('/v1/models',auth)[0],503)
        self.assertEqual(ready.call_count,3)

    def test_current_app_harness_instructions_retained(self):
        msgs=[message('system','system-fixture-harness'),message('developer','developer-fixture-harness'),
              message('user','Приступай.')]
        projected,_=prod.project(self.body(*msgs),PROFILE,{})
        self.assertIn('system-fixture-harness',projected['messages'][0]['content'])
        self.assertIn('developer-fixture-harness',projected['messages'][0]['content'])
        self.assertIn(prod.SAFE_SYSTEM,projected['messages'][0]['content'])

    def test_exact_native_read_then_typed_final_and_new_turn(self):
        user=message('user',f'Прочитай {TARGET.path} и дай вывод.')
        self.answers.extend([self.call(),'Проверка завершена.'])
        reply,sse=self.complete(self.body(user,tools=[read_def()]))
        self.assertEqual(reply['choices'][0]['finish_reason'],'tool_calls')
        a=reply['choices'][0]['message']; self.assertEqual(a['tool_calls'],[self.call()])
        self.assertTrue(any(f['choices'][0]['delta'].get('tool_calls') for f in sse))
        self.state.note_client(1); self.assertEqual(self.state.telemetry()['request']['state'],'TOOL_RUNNING')
        evidence=(HERE/'workspace'/Path(TARGET.path).name).read_bytes().decode('utf-8')
        result={'role':'tool','tool_call_id':self.call()['id'],'content':evidence}
        with self.assertRaisesRegex(Reject,'UNVERIFIED_NATIVE_TOOL_RESULT'):
            self.admit(self.body(user,a,{**result,'content':'not the verified fixture'},tools=[read_def()]))
        final,frames=self.complete(self.body(user,a,result,tools=[read_def()]))
        self.assertEqual(self.calls[1]['messages'][-1],result)
        self.assertNotIn(TARGET.path, json.dumps(self.calls[1].get('tools', [])))
        self.assertEqual(final['choices'][0]['finish_reason'],'stop')
        text=final['choices'][0]['message']['content'];self.assertEqual(text,'Проверка завершена.')
        self.assertEqual(frames[-1]['choices'][0]['finish_reason'],'stop')
        self.assertEqual(frames[-1]['usage']['total_tokens'],120)
        self.state.note_client(2,final_delivered=True)
        self.assertTrue(self.state.telemetry()['request']['delivered'])
        next_=self.body(user,a,result,message('assistant',text),message('user','Проверь снова.'),tools=[read_def()])
        self.complete(next_)
        self.assertEqual(self.calls[2]['tools'][0]['function']['name'],TARGET.wire_name)

    def test_engine_read_outside_exact_range_has_no_user_response(self):
        c=self.call(); c['function']['arguments']=canonical({**TARGET.args(),'chars_to_read':0}).decode()
        self.answers.append(c)
        w,*_=self.admit(self.body(message('user',f'Прочитай {TARGET.path}.'),tools=[read_def()]))
        self.assertTrue(w.wait(3))
        self.assertIsInstance(w.failure,Reject);self.assertEqual(str(w.failure),'TOOL_ARGUMENT_OUTSIDE_PERMIT')
        self.assertIsNone(w.result);self.assertFalse(self.state.issued)

    def test_unverified_completion_reason_has_no_user_response(self):
        def bad(req,profile,offered,deadline,abort):
            evt={'model':profile.model_id,'id':'chatcmpl-'+('a'*24),
                 'choices':[{'index':0,'delta':{'content':'Оборвано'},'finish_reason':'length'}]}
            return collect_sse(io.BytesIO(b'data: '+canonical(evt)+b'\n\ndata: [DONE]\n\n'),
                               profile,offered,deadline,time.monotonic())
        self.state.upstream=bad
        w,*_=self.admit(self.body(message('user','Проанализируй итог.')))
        self.assertTrue(w.wait(3));self.assertIsInstance(w.failure,Reject)
        self.assertIsNone(w.result);self.assertEqual(self.state.telemetry()['request']['state'],'FAILED')

    def test_unissued_tool_call_not_trusted(self):
        a={'role':'assistant','tool_calls':[self.call()]}
        with self.assertRaisesRegex(Reject,'UNISSUED_TOOL_CALL_REPLAY'):
            self.admit(self.body(message('user','Прочитай разрешённый файл.'),a))

    def test_progress_from_current_request_only(self):
        self.logs.data=b'[strata] answering: 451 of max 16000 tokens, 9.0 tok/s, 0 s\n'
        self.release.clear(); w,*_=self.admit(self.body(message('user','Проверь очередь.')))
        self.assertTrue(self.entered.wait(2))
        info=self.state.telemetry();self.assertEqual(info['request']['state'],'PREFILL')
        self.assertNotIn('output_tokens',info['request'])
        self.logs.data+=b'[strata] answering: 9 of max 16000 tokens, 2.5 tok/s, 0 s\n'
        info=self.state.telemetry();self.assertEqual(info['request']['state'],'GENERATING')
        self.assertEqual(info['request']['output_tokens'],9);self.assertEqual(info['request']['decode_tok_s'],2.5)
        self.release.set();self.assertTrue(w.wait(3));self.assertIsNone(w.failure)
        info=self.state.telemetry();self.assertEqual(info['request']['state'],'COMPLETED')
        self.assertEqual(info['request']['usage']['prompt_tokens'],100)

    def test_known_engine_disconnect_not_reported_connected(self):
        self.answers.append(ConnectionRefusedError('offline fixture'))
        with self.assertRaises(ConnectionRefusedError):
            self.complete(self.body(message('user','Проверка состояния.')))
        info=self.state.telemetry()
        self.assertEqual(info['request']['state'],'FAILED')
        self.assertEqual(info['last_error']['code'],'LOCAL_HTTP_UNAVAILABLE')
        self.assertNotEqual(info['connection'],'CONNECTED','engine connection refused, not connected')

if __name__=='__main__': unittest.main()
