"""Harness 3.2.1 Token Profiler: read-only local evidence, never prompt contents.

`profile_session(project_uuid, session_id, *, base=SESSION_ROOT, task_entries=None,
                 engine_trace=None, request_id=None)` inspects only the named saved
Bionic session and optionally a trusted, existing local engine usage trace. It
does not retokenize, load models, call an external tokenizer, or modify any DB.

`profile_components(components)` sizes a trusted operator's explicitly partitioned
packet. Keys must be exactly the seven CATEGORIES and values text/list-of-text/
None. None is unknown; an explicitly empty value is observed as zero bytes.

Bionic contextEstimation and saved entry context totals are estimates, not engine
input counters. Individual category counts are rough UTF-8 bytes / 4 estimates
of the saved representation, NOT the serialized prompt, not even exact local
model tokenization. Hidden unclassifiable content and reasoning are reported as
unallocated sizes, not falsely attributed. Tool schemas are unavailable from
module metadata. Actual aggregate engine counters (if present) remain exactly
as reported, separate from category estimates; no proportional allocation.
The session tool_profile includes saved per-tool byte counts and exact canonical
argument/result fingerprints for explicitly successful or unknown-outcome reads
(separately). These are candidates, not proof of wasted actions or unchanged files.

Engine trace contract: one JSONL object per usage event, with exact matching
`session_id`, `request_id`, `type: engine_usage`, `source` from ENGINE_SOURCES,
`usage: {prompt_tokens, completion_tokens?, total_tokens?, cached_input_tokens?}`.
Only strict correlated events from an operator-selected existing trace qualify.
No claim is made that an arbitrary trace is authentic; provenance remains
ENGINE_REPORTED_AGGREGATE/independently_verified=false, not engine replay proof.
Plain Bionic logs with no correlated counters correctly yield UNKNOWN.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import re
import sqlite3
import stat
import uuid
from collections import Counter
from pathlib import Path

CATEGORIES=('system','skills','tools','memory','history','task','tool_results')
SESSION_ROOT=Path.home()/'.lmstudio/apps/bionic/projects'
CAP=256
MAX_ENTRY=1_048_576
MAX_TRACE=8*1024*1024
MAX_TOTAL_BYTES=64*1024*1024
ENGINE_SOURCES={'lmstudio_engine','lmlink_engine','strata_engine','llama_cpp_engine'}
_MEMORY_MODULES={'lmstudio/turn-summary-v1','lmstudio/context-compaction-v1'}
_SKILL_MODULES={'lmstudio/skills-v1'}
_REQUEST=re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
_TOOL=re.compile(r'[A-Za-z][A-Za-z0-9._-]{0,79}\Z')
_READ_ONLY={'read_file_lines','read_file_chars','list_dir','list_directory','search_file_line','find_files'}
MAX_FINGERPRINTS=32
# Reuse existing shared analyzer without adding another import root or cyclic
# dependency on supervisor_live. This is the existing local source module.
_ANALYTICS_PATH=Path(__file__).resolve().parent.parent/'shared/session_analytics.py'
_spec=importlib.util.spec_from_file_location('_h32_session_analytics',_ANALYTICS_PATH)
_analytics=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_analytics)


def _require(ok,reason):
    if not ok:raise ValueError(reason)


def _uuid(value):
    try:valid=type(value) is str and str(uuid.UUID(value))==value
    except (ValueError,TypeError,AttributeError):valid=False
    _require(valid,'INVALID_ID');return value


def _count(value):
    return type(value) is int and 0<=value<=2**53


def _utf8(value):
    if type(value) is str:return len(value.encode('utf-8'))
    # Stored JSON representation of a tool result/arguments, not prompt template.
    return len(json.dumps(value,ensure_ascii=False,separators=(',',':'),sort_keys=True,allow_nan=False).encode('utf-8'))


def _rough(n):return (n+3)//4


def _metric(n,parts,sources,quality):
    return {'observed_utf8_bytes':n,'estimated_tokens':None if n is None else _rough(n),
            'actual_input_tokens':None,'quality':quality if n is not None else 'UNKNOWN_NOT_OBSERVED',
            'token_estimate_method':'ceil(UTF8_BYTES/4) rough; not model tokenization' if n is not None else None,
            'observed_parts':parts,'sources':sorted(sources)}


def profile_components(components):
    """Only explicitly partitioned operator-provided text; no hidden prompt claim."""
    _require(type(components) is dict and set(components)==set(CATEGORIES),'INVALID_COMPONENTS')
    metrics={};total=0
    for category in CATEGORIES:
        value=components[category]
        if value is None:metrics[category]=_metric(None,0,(),'UNKNOWN');continue
        fragments=[value] if type(value) is str else value
        _require(type(fragments) is list and len(fragments)<=256 and all(type(x) is str for x in fragments),'INVALID_COMPONENT_TEXT')
        n=sum(_utf8(x) for x in fragments);total+=n
        _require(total<=MAX_TOTAL_BYTES,'PROFILE_COMPONENTS_TOO_LARGE')
        metrics[category]=_metric(n,len(fragments),('operator_partitioned_text',),'OBSERVED_COMPONENT_BYTES_ROUGH_TOKEN_ESTIMATE')
    return {'schema':'harness.token-profiler/3.2.1','source':'operator_partitioned_text','categories':metrics,
            'engine_aggregate':_unknown_engine('NO_CORRELATED_ENGINE_TRACE'),
            'note':'Explicit component byte counts only; prompt serialization and engine tokens are not measured.'}


def _unknown_engine(reason):
    return {'source':'UNKNOWN','quality':'UNKNOWN','reason':reason,'input_tokens':None,'output_tokens':None,
            'total_tokens':None,'cached_input_tokens':None,'independently_verified':False}


def _valid_usage(usage):
    if type(usage) is not dict or not _count(usage.get('prompt_tokens')):return None
    if any(k in usage and not _count(usage[k]) for k in ('completion_tokens','total_tokens','cached_input_tokens')):return None
    inp=usage['prompt_tokens'];out=usage.get('completion_tokens');total=usage.get('total_tokens');cached=usage.get('cached_input_tokens')
    if cached is not None and cached>inp:return None
    if total is not None and (total<inp or out is not None and total!=inp+out):return None
    return {'input_tokens':inp,'output_tokens':out,'total_tokens':total,'cached_input_tokens':cached}


def _open_trace(path):
    path=Path(path).absolute()
    _require(path.resolve()==path,'UNSAFE_ENGINE_TRACE')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        _require(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=MAX_TRACE,'UNSAFE_OR_LARGE_ENGINE_TRACE')
        with os.fdopen(fd,'rb',closefd=False) as handle:data=handle.read(MAX_TRACE+1)
        b=os.fstat(fd)
        c=os.stat(path,follow_symlinks=False)
        key=lambda s:(s.st_ino,s.st_dev,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        _require(len(data)==a.st_size and key(a)==key(b)==key(c),'ENGINE_TRACE_CHANGED')
        return data
    finally:os.close(fd)


def engine_usage_from_trace(path,session_id,request_id):
    """Explicit request/session match; unknown for plain logs, malformed/conflict.
    Raw lines, file paths and payloads are never returned.
    """
    session_id=_uuid(session_id)
    _require(type(request_id) is str and _REQUEST.fullmatch(request_id),'INVALID_ENGINE_REQUEST_ID')
    data=_open_trace(path);matches=[];matched_invalid=False;parsed_lines=0
    for line in data.splitlines():
        if not line.lstrip().startswith(b'{'):continue
        try:r=json.loads(line)
        except (ValueError,UnicodeError):continue
        parsed_lines+=1
        if type(r) is not dict or r.get('session_id')!=session_id or r.get('request_id')!=request_id:continue
        if r.get('type')!='engine_usage' or not isinstance(r.get('source'),str) or r['source'] not in ENGINE_SOURCES:continue
        usage=_valid_usage(r.get('usage'))
        if usage is None:matched_invalid=True;continue
        matches.append((r['source'],usage))
    if matched_invalid:return dict(_unknown_engine('INVALID_CORRELATED_COUNTERS'),parsed_json_lines=parsed_lines)
    if not matches:return dict(_unknown_engine('NO_CORRELATED_ENGINE_COUNTERS'),parsed_json_lines=parsed_lines)
    first=matches[0]
    if any(row!=first for row in matches[1:]):return dict(_unknown_engine('CONFLICTING_CORRELATED_COUNTERS'),parsed_json_lines=parsed_lines)
    return dict(first[1],source=first[0],quality='ENGINE_REPORTED_AGGREGATE',reason=None,
                request_id=request_id,matched_observations=len(matches),parsed_json_lines=parsed_lines,
                independently_verified=False,scope='exact session_id and request_id; not per-category',
                provenance='operator-selected local trace; engine provenance not independently authenticated')


def _chain(project_uuid,session_id,base):
    project_uuid=_uuid(project_uuid);session_id=_uuid(session_id)
    root=Path(base).absolute();p=root/project_uuid/'.internal/ng-sessions.sqlite'
    _require(root.resolve()==root and p.resolve()==p and p.is_file(),'NATIVE_SESSION_DB_UNAVAILABLE')
    with contextlib.closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN') # consistent snapshot of selected head; no DB writes
        row=db.execute('SELECT committed_head_entry_id,session_json FROM sessions WHERE session_id=? AND length(session_json)<=?',(session_id,MAX_ENTRY)).fetchone()
        _require(row is not None,'NATIVE_SESSION_UNAVAILABLE')
        meta=json.loads(row[1]);head=row[0];chain=[];seen=set();bytes_read=0;reason=None
        _require(type(meta) is dict,'NATIVE_SESSION_SCHEMA')
        for _ in range(CAP):
            if not head:break
            _require(head not in seen,'NATIVE_CHAIN_CYCLE');seen.add(head)
            r=db.execute('SELECT previous_id, CASE WHEN length(entry_json)<=? THEN entry_json END FROM chat_entries WHERE id=?',(MAX_ENTRY,head)).fetchone()
            if not r or r[1] is None:reason='ENTRY_MISSING_OR_OVERSIZE';break
            bytes_read+=len(r[1].encode('utf-8'))
            if bytes_read>MAX_TOTAL_BYTES:reason='CHAIN_BYTE_CAP';break
            row=json.loads(r[1]);_require(type(row) is dict and row.get('id')==head,'NATIVE_ENTRY_SCHEMA')
            chain.append(row);head=r[0]
        if head and reason is None:reason='CHAIN_ENTRY_CAP'
        db.rollback()
    chain.reverse();return meta,chain,reason


def _part_bytes(part,key):
    return _utf8(part[key]) if key in part and part[key] is not None else None


def _tool_name(name):
    return name if type(name) is str and _TOOL.fullmatch(name) and not re.search(r'(?i)^(?:sk-|gh[pousr]_|github_pat_)',name) else 'unknown'


def _tool_row():
    return dict(requests=0,request_bytes=0,results=0,result_bytes=0,explicit_success_results=0,
                error_results=0,unknown_results=0,unpaired_results=0,duplicate_successful_read_candidates=0,
                duplicate_status_unknown_read_candidates=0)


def _call_fingerprint(session_id,tool,request,result):
    # Exact canonical structured parameters (fallback stored text) + result. No prompt/raw path/args
    # or result included in output; session salt avoids cross-session linkage.
    args={'parameters':request['parameters']} if request.get('parameters') is not None else {'parametersText':request.get('parametersText')}
    obj=[session_id,tool,args,result]
    return hashlib.sha256(json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def _outcome(tool,part):
    result=part.get('result');details=part.get('details')
    reported=_analytics.classify(result,tool)
    if type(details) is dict:
        if details.get('isError') is True:return 'error'
        if details.get('isError') is False:return 'error' if reported=='error' else 'success'
    return reported


class _ToolProfile:
    def __init__(self,session_id):
        self.session_id=session_id;self.rows={};self.pending={};self.seen_ids=set()
        self.fingerprints=Counter();self.fingerprint_tools={}
        self.unknown_fingerprints=Counter();self.unknown_tools={}
    def _row(self,tool):return self.rows.setdefault(tool,_tool_row())
    def request(self,part,n):
        tool=_tool_name(part.get('name'));r=self._row(tool);r['requests']+=1;r['request_bytes']+=n
        cid=part.get('uniqueToolCallId')
        if type(cid) is not str or not 1<=len(cid)<=256:return
        if cid in self.seen_ids:
            # Reused IDs are ambiguous; never pair that request/result.
            self.pending.pop(cid,None);return
        self.seen_ids.add(cid);self.pending[cid]=(tool,part)
    def result(self,part,n):
        cid=part.get('uniqueToolCallId');paired=self.pending.pop(cid,None) if type(cid) is str else None
        tool,request=paired if paired else ('unknown',None);r=self._row(tool)
        r['results']+=1;r['result_bytes']+=n if n is not None else 0
        if paired is None:r['unpaired_results']+=1
        outcome=_outcome(tool,part)
        r[{'success':'explicit_success_results','error':'error_results'}.get(outcome,'unknown_results')]+=1
        if tool not in _READ_ONLY or request is None or n is None or outcome=='error':return
        if not any(k in request for k in ('parameters','parametersText')):return
        try:fingerprint=_call_fingerprint(self.session_id,tool,request,part['result'])
        except (ValueError,TypeError,UnicodeError):return
        # Unknown outcome stays distinctly unknown, never promoted to successful.
        counter,owners,key=(self.fingerprints,self.fingerprint_tools,'duplicate_successful_read_candidates') if outcome=='success' else (self.unknown_fingerprints,self.unknown_tools,'duplicate_status_unknown_read_candidates')
        counter[fingerprint]+=1;owners[fingerprint]=tool
        if counter[fingerprint]>1:r[key]+=1
    def finish(self):
        success=[{'tool':self.fingerprint_tools[k],'fingerprint_sha256':k,'occurrences':v,'repeat_count':v-1,'outcome':'EXPLICIT_SUCCESS','state':'CANDIDATE_ONLY'} for k,v in self.fingerprints.items() if v>1]
        unknown=[{'tool':self.unknown_tools[k],'fingerprint_sha256':k,'occurrences':v,'repeat_count':v-1,'outcome':'UNKNOWN','state':'CANDIDATE_ONLY'} for k,v in self.unknown_fingerprints.items() if v>1]
        success.sort(key=lambda x:(-x['repeat_count'],x['tool'],x['fingerprint_sha256']))
        unknown.sort(key=lambda x:(-x['repeat_count'],x['tool'],x['fingerprint_sha256']))
        ordered=sorted(self.rows.items(),key=lambda x:(-(x[1]['request_bytes']+x[1]['result_bytes']),x[0]))
        return {'source':'saved_representation_and_exact_argument_result_fingerprints','per_tool':dict(ordered),
                'unpaired_requests':len(self.pending),'duplicate_successful_read_candidates':sum(v-1 for v in self.fingerprints.values()),
                'duplicate_status_unknown_read_candidates':sum(v-1 for v in self.unknown_fingerprints.values()),
                'successful_read_fingerprints':success[:MAX_FINGERPRINTS],
                'unknown_outcome_read_fingerprints':unknown[:MAX_FINGERPRINTS],
                'fingerprints_omitted':max(0,len(success)-MAX_FINGERPRINTS)+max(0,len(unknown)-MAX_FINGERPRINTS),
                'note':'Candidate only: same stored arguments/result may be justified by intervening file changes or re-verification. Unknown outcome is not success. No raw arguments, paths or result text emitted.'}


def profile_session(project_uuid,session_id,*,base=SESSION_ROOT,task_entries=None,engine_trace=None,request_id=None):
    """Profile saved representation of exactly one authorized session.
    task_entries: exact visible user-entry UUIDs operator selects as current TASK;
    otherwise latest visible user entry is used (earlier user turns are history).
    """
    _require((engine_trace is None)==(request_id is None),'ENGINE_TRACE_AND_REQUEST_REQUIRED')
    if task_entries is not None:
        _require(type(task_entries) in (list,tuple) and 1<=len(task_entries)<=8,'INVALID_TASK_ENTRIES')
        chosen={_uuid(x) for x in task_entries};_require(len(chosen)==len(task_entries),'DUPLICATE_TASK_ENTRY')
        selection='operator_selected_visible_user_entries'
    else:chosen=set();selection='latest_visible_user_entry'
    meta,chain,partial=_chain(project_uuid,session_id,base)
    users=[e['id'] for e in chain if type(e.get('message')) is dict and e['message'].get('role')=='user' and e.get('hidden') is not True]
    if task_entries is None:
        if users:chosen={users[-1]}
    else:_require(chosen.issubset(users),'TASK_ENTRY_NOT_IN_VISIBLE_CHAIN')
    counts={c:0 for c in CATEGORIES};parts={c:0 for c in CATEGORIES};sources={c:set() for c in CATEGORIES}
    unallocated={'repo_context_hidden_bytes':0,'other_hidden_bytes':0,'saved_reasoning_bytes':0,'unmeasured_parts':0}
    def add(category,n,source):
        if n is None:return
        counts[category]+=n;parts[category]+=1;sources[category].add(source)
    system=meta.get('baseSystemPrompt')
    if type(system) is str:add('system',_utf8(system),'saved_baseSystemPrompt')
    total_tokens=[];tool_profile=_ToolProfile(session_id)
    for e in chain:
        context=e.get('context')
        if type(context) is dict and _count(context.get('total')):total_tokens.append(context['total'])
        m=e.get('message')
        if type(m) is not dict:continue
        role=m.get('role');hidden=e.get('hidden') is True
        source=e.get('source');module=source.get('ngModule') if type(source) is dict and source.get('type')=='ngModule' else None
        if type(module) is not str:module=None
        rawparts=m.get('parts')
        if type(rawparts) is not list:continue
        for x in rawparts:
            if type(x) is not dict:unallocated['unmeasured_parts']+=1;continue
            typ=x.get('type')
            if typ=='text' and type(x.get('text')) is str:
                n=_utf8(x['text'])
                if hidden:
                    if module in _SKILL_MODULES:add('skills',n,'saved_hidden_skill_module')
                    elif module in _MEMORY_MODULES:add('memory',n,'saved_hidden_summary_or_compaction_module')
                    elif module=='lmstudio/repo-context-v1':unallocated['repo_context_hidden_bytes']+=n
                    else:unallocated['other_hidden_bytes']+=n
                elif role=='system':add('system',n,'saved_system_message')
                elif role=='user' and e['id'] in chosen:add('task',n,'saved_selected_user_text')
                elif role in ('user','assistant'):add('history',n,'saved_visible_history_text')
                else:unallocated['unmeasured_parts']+=1
            elif typ=='toolCallRequest' and role=='assistant':
                # Prefer exact saved parametersText, otherwise JSON parameters; no double count.
                name=x.get('name');par=x.get('parametersText')
                n=_utf8(name) if type(name) is str else 0
                if type(par) is str:n+=_utf8(par)
                elif x.get('parameters') is not None:n+=_utf8(x['parameters'])
                add('tools',n,'saved_tool_call_name_and_arguments');tool_profile.request(x,n)
            elif typ=='toolCallResult' and role=='tool':
                n=_part_bytes(x,'result')
                if n is None:unallocated['unmeasured_parts']+=1
                else:add('tool_results',n,'saved_tool_result_representation')
                tool_profile.result(x,n)
            elif typ=='reasoning' and type(x.get('text')) is str:
                # Reasoning may not be replayed; only count its saved size separately.
                unallocated['saved_reasoning_bytes']+=_utf8(x['text'])
            else:unallocated['unmeasured_parts']+=1
    quality='OBSERVED_SAVED_BYTES_ROUGH_TOKEN_ESTIMATE_PARTIAL' if partial else 'OBSERVED_SAVED_BYTES_ROUGH_TOKEN_ESTIMATE'
    metrics={c:_metric(counts[c] if parts[c] else None,parts[c],sources[c],quality) for c in CATEGORIES}
    metrics['tools']['definition_tokens']=None;metrics['tools']['definition_quality']='UNKNOWN_SCHEMA_SERIALIZATION'
    metrics['skills']['note']='Explicit hidden skills module only; repo-context may carry mixed instructions and is not allocated.'
    metrics['memory']['note']='Explicit hidden summary/compaction module only; no inferred memory from raw text.'
    metrics['system']['note']='Saved base prompt/system messages; renderer may add, replace or omit text.'
    estimate=meta.get('contextEstimation')
    total=estimate.get('total') if type(estimate) is dict else None
    bionic={'source':'bionic.saved_contextEstimation','quality':'BIONIC_ESTIMATE' if _count(total) else 'UNKNOWN',
            'total_estimated_tokens':total if _count(total) else None,
            'entry_estimate_first':total_tokens[0] if total_tokens else None,
            'entry_estimate_latest':total_tokens[-1] if total_tokens else None,
            'entry_estimate_peak':max(total_tokens) if total_tokens else None,'entry_samples':len(total_tokens),
            'actual_input_tokens':None}
    engine=engine_usage_from_trace(engine_trace,session_id,request_id) if engine_trace is not None else _unknown_engine('NO_CORRELATED_ENGINE_TRACE')
    return {'schema':'harness.token-profiler/3.2.1','source':'named_saved_bionic_session_read_only',
            'session_id':session_id,'categories':metrics,'bionic_context':bionic,'engine_aggregate':engine,
            'task_selection':selection,'task_entries':sorted(chosen),'chain_entries':len(chain),
            'partial_chain':bool(partial),'partial_reason':partial,'unallocated_saved_sizes':unallocated,'tool_profile':tool_profile.finish(),
            'note':'Stored representation is not the final provider prompt. Category estimates do not sum to engine aggregate; no missing category is assigned zero.'}
