"""Offline regression tests; never touch a real Bionic DB or model."""
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid
from token_profiler import CATEGORIES, profile_components, profile_session, engine_usage_from_trace, MAX_ENTRY


def uid():return str(uuid.uuid4())


class TokenProfilerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.base=Path(tmp.name).resolve()
        self.project=uid();self.session=uid();dir=self.base/self.project/'.internal';dir.mkdir(parents=True)
        self.db=dir/'ng-sessions.sqlite';self.rows=[];self.last=None
        self.meta={'baseSystemPrompt':'private-system-data','contextEstimation':{'total':9999},
                   'ngModuleSpecifiers':[{'identifier':'metadata-not-tool-definition'}]}
    def add(self,role,parts,**extra):
        eid=uid();obj={'id':eid,'type':'message','message':{'role':role,'parts':parts},**extra}
        self.rows.append((eid,self.last,json.dumps(obj,ensure_ascii=False)));self.last=eid;return eid
    def text(self,role,text,**extra):return self.add(role,[{'type':'text','text':text}],**extra)
    def create(self):
        with sqlite3.connect(self.db) as c:
            c.execute('CREATE TABLE sessions(session_id TEXT, committed_head_entry_id TEXT, session_json TEXT)')
            c.execute('CREATE TABLE chat_entries(id TEXT, previous_id TEXT, entry_json TEXT)')
            c.execute('INSERT INTO sessions VALUES(?,?,?)',(self.session,self.last,json.dumps(self.meta)))
            c.executemany('INSERT INTO chat_entries VALUES(?,?,?)',self.rows)
    def profile(self,**kwargs):return profile_session(self.project,self.session,base=self.base,**kwargs)
    def trace(self,rows):
        path=self.base/'usage.jsonl';path.write_text('\n'.join(json.dumps(r) if type(r) is dict else r for r in rows));return path
    def engine(self,request='req-1',**extra):
        return {'type':'engine_usage','source':'lmstudio_engine','session_id':self.session,'request_id':request,
                'usage':{'prompt_tokens':1002,'completion_tokens':11,'total_tokens':1013,'cached_input_tokens':100},**extra}

    def test_exact_saved_bytes_and_separate_categories_no_raw_text(self):
        self.text('user','previous-visible')
        self.text('user','hidden repository mixed',hidden=True,source={'type':'ngModule','ngModule':'lmstudio/repo-context-v1'})
        self.text('user','skill-material',hidden=True,source={'type':'ngModule','ngModule':'lmstudio/skills-v1'})
        self.text('user','memory-summary',hidden=True,source={'type':'ngModule','ngModule':'lmstudio/turn-summary-v1'})
        task=self.text('user','задача',rawMessage='do-not-double-count')
        self.add('assistant',[{'type':'reasoning','text':'hidden reasoning'},{'type':'text','text':'visible-answer'},
                              {'type':'toolCallRequest','name':'read','parametersText':'{"p":"a"}','parameters':{'p':'duplicate-not-counted'}}],context={'before':9990,'self':9,'total':9999})
        self.add('tool',[{'type':'toolCallResult','result':'secret-result-text'}]);self.create()
        before=hashlib.sha256(self.db.read_bytes()).digest();result=self.profile(task_entries=[task]);after=hashlib.sha256(self.db.read_bytes()).digest()
        self.assertEqual(before,after);self.assertEqual(set(result['categories']),set(CATEGORIES));m=result['categories']
        self.assertEqual(m['system']['observed_utf8_bytes'],len('private-system-data'.encode()))
        self.assertEqual(m['skills']['observed_utf8_bytes'],len('skill-material'.encode()));self.assertEqual(m['memory']['observed_utf8_bytes'],len('memory-summary'.encode()))
        self.assertEqual(m['task']['observed_utf8_bytes'],len('задача'.encode()));self.assertEqual(m['history']['observed_utf8_bytes'],len('previous-visiblevisible-answer'.encode()))
        self.assertEqual(m['tools']['observed_utf8_bytes'],len('read{"p":"a"}'.encode()));self.assertEqual(m['tool_results']['observed_utf8_bytes'],len('secret-result-text'.encode()))
        self.assertEqual(result['unallocated_saved_sizes']['repo_context_hidden_bytes'],len('hidden repository mixed'.encode()));self.assertEqual(result['unallocated_saved_sizes']['saved_reasoning_bytes'],len('hidden reasoning'.encode()))
        self.assertEqual(result['bionic_context']['total_estimated_tokens'],9999);self.assertIsNone(result['engine_aggregate']['input_tokens'])
        self.assertTrue(all(v['actual_input_tokens'] is None for v in m.values()))
        serialized=json.dumps(result)
        for raw in ('private-system-data','skill-material','memory-summary','secret-result-text','hidden reasoning','do-not-double-count','metadata-not-tool-definition','duplicate-not-counted','hidden repository mixed'):self.assertNotIn(raw,serialized)

    def test_missing_is_unknown_not_zero_and_latest_user(self):
        self.text('user','first');task=self.text('user','current');self.create();r=self.profile()
        self.assertEqual(r['task_entries'],[task]);self.assertEqual(r['categories']['history']['observed_utf8_bytes'],5)
        for category in ('skills','memory','tools','tool_results'):
            self.assertIsNone(r['categories'][category]['observed_utf8_bytes']);self.assertIsNone(r['categories'][category]['estimated_tokens'])
        self.assertEqual(r['categories']['tools']['definition_quality'],'UNKNOWN_SCHEMA_SERIALIZATION')

    def test_explicit_empty_component_and_unicode(self):
        values={k:None for k in CATEGORIES};values['task']='тест';values['skills']=[]
        r=profile_components(values);self.assertEqual(r['categories']['skills']['observed_utf8_bytes'],0);self.assertEqual(r['categories']['task']['observed_utf8_bytes'],8)
        self.assertEqual(r['categories']['task']['estimated_tokens'],2);self.assertIsNone(r['categories']['tools']['estimated_tokens'])
        with self.assertRaises(ValueError):profile_components({'task':'x'})

    def test_exact_engine_aggregate_matches_request_and_session_only(self):
        self.text('user','visible');self.create();one=self.engine();different=self.engine('req-other');different['usage']['prompt_tokens']=1
        path=self.trace(['plain log',self.engine(session_id=uid()),different,one,one]);r=self.profile(engine_trace=path,request_id='req-1')
        self.assertEqual(r['engine_aggregate']['quality'],'ENGINE_REPORTED_AGGREGATE');self.assertEqual(r['engine_aggregate']['input_tokens'],1002)
        self.assertEqual(r['engine_aggregate']['matched_observations'],2);self.assertFalse(r['engine_aggregate']['independently_verified']);self.assertIsNone(r['categories']['task']['actual_input_tokens'])
        self.assertNotEqual(r['engine_aggregate']['input_tokens'],r['bionic_context']['total_estimated_tokens'])
        self.assertIsNone(engine_usage_from_trace(path,self.session,'absent')['input_tokens'])

    def test_engine_conflicts_invalid_counts_and_wrong_source(self):
        a=self.engine();b=copy.deepcopy(a);b['usage']['prompt_tokens']=1000;b['usage']['total_tokens']=1011
        self.assertEqual(engine_usage_from_trace(self.trace([a,b]),self.session,'req-1')['reason'],'CONFLICTING_CORRELATED_COUNTERS')
        bad=copy.deepcopy(a);bad['usage']['prompt_tokens']=True
        self.assertEqual(engine_usage_from_trace(self.trace([bad,a]),self.session,'req-1')['reason'],'INVALID_CORRELATED_COUNTERS')
        fake=copy.deepcopy(a);fake['source']='bionic_estimate'
        self.assertEqual(engine_usage_from_trace(self.trace([fake]),self.session,'req-1')['reason'],'NO_CORRELATED_ENGINE_COUNTERS')
        fake['source']=[];self.assertEqual(engine_usage_from_trace(self.trace([fake]),self.session,'req-1')['reason'],'NO_CORRELATED_ENGINE_COUNTERS')

    def test_partial_chain_does_not_claim_complete(self):
        first=self.text('user','explicit original');self.text('assistant','x'*(MAX_ENTRY+100));self.text('user','last');self.create();r=self.profile()
        self.assertTrue(r['partial_chain']);self.assertEqual(r['partial_reason'],'ENTRY_MISSING_OR_OVERSIZE')
        self.assertEqual(r['categories']['task']['quality'],'OBSERVED_SAVED_BYTES_ROUGH_TOKEN_ESTIMATE_PARTIAL')
        with self.assertRaisesRegex(ValueError,'TASK_ENTRY_NOT_IN_VISIBLE_CHAIN'):self.profile(task_entries=[first])

    def test_invalid_scope_and_symlink_trace(self):
        self.text('user','x');self.create()
        with self.assertRaisesRegex(ValueError,'INVALID_ID'):profile_session('../other',self.session,base=self.base)
        path=self.trace([self.engine()]);link=path.with_name('linked.jsonl');link.symlink_to(path)
        with self.assertRaisesRegex(ValueError,'UNSAFE_ENGINE_TRACE'):engine_usage_from_trace(link,self.session,'req-1')
        with self.assertRaisesRegex(ValueError,'ENGINE_TRACE_AND_REQUEST_REQUIRED'):self.profile(engine_trace=path)

    def test_per_tool_bytes_and_exact_duplicate_read_candidates(self):
        self.text('user','current')
        def pair(n,result,details,arguments=None):
            cid='call-'+str(n)
            args={'path':'sensitive/outside-task.txt','start_line':1} if arguments is None else arguments
            self.add('assistant',[{'type':'toolCallRequest','name':'read_file_lines','uniqueToolCallId':cid,'parameters':args}])
            self.add('tool',[{'type':'toolCallResult','uniqueToolCallId':cid,'result':result,'details':details}])
        pair(1,'private content',{'isError':False});pair(2,'private content',{'isError':False})
        pair(3,'changed content',{'isError':False})
        pair(4,'unknown content',{});pair(5,'unknown content',{})
        pair(6,'private content',{'isError':True})
        pair(7,'private content',{'isError':False},arguments={'path':'other','start_line':1})
        # Unpaired result does not inherit a tool by adjacency.
        self.add('tool',[{'type':'toolCallResult','uniqueToolCallId':'missing','result':'orphan','details':{'isError':False}}])
        self.create();r=self.profile();p=r['tool_profile'];v=p['per_tool']['read_file_lines']
        self.assertEqual(v['requests'],7);self.assertEqual(v['results'],7);self.assertEqual(v['explicit_success_results'],4);self.assertEqual(v['error_results'],1);self.assertEqual(v['unknown_results'],2)
        self.assertEqual(p['duplicate_successful_read_candidates'],1);self.assertEqual(p['duplicate_status_unknown_read_candidates'],1)
        self.assertEqual(p['successful_read_fingerprints'][0]['occurrences'],2);self.assertEqual(p['successful_read_fingerprints'][0]['state'],'CANDIDATE_ONLY');self.assertEqual(p['unknown_outcome_read_fingerprints'][0]['outcome'],'UNKNOWN')
        self.assertEqual(p['per_tool']['unknown']['unpaired_results'],1)
        self.assertEqual(sum(row['request_bytes'] for row in p['per_tool'].values()),r['categories']['tools']['observed_utf8_bytes'])
        self.assertEqual(sum(row['result_bytes'] for row in p['per_tool'].values()),r['categories']['tool_results']['observed_utf8_bytes'])
        serialized=json.dumps(p)
        for raw in ('sensitive/outside-task.txt','private content','changed content','unknown content','orphan','call-1'):self.assertNotIn(raw,serialized)
        again=self.profile()['tool_profile'];self.assertEqual(again['successful_read_fingerprints'],p['successful_read_fingerprints'])

    def test_duplicate_reused_call_id_is_not_paired(self):
        self.text('user','current')
        for _ in range(2):self.add('assistant',[{'type':'toolCallRequest','name':'read_file_lines','uniqueToolCallId':'reused','parameters':{'path':'x'}}])
        self.add('tool',[{'type':'toolCallResult','uniqueToolCallId':'reused','result':'result','details':{'isError':False}}]);self.create()
        p=self.profile()['tool_profile'];self.assertEqual(p['duplicate_successful_read_candidates'],0);self.assertEqual(p['per_tool']['unknown']['unpaired_results'],1)

    def test_db_cycle_fails_closed(self):
        eid=self.text('user','x');self.create()
        with sqlite3.connect(self.db) as c:c.execute('UPDATE chat_entries SET previous_id=?',(eid,))
        with self.assertRaisesRegex(ValueError,'NATIVE_CHAIN_CYCLE'):self.profile()

if __name__=='__main__':unittest.main()
