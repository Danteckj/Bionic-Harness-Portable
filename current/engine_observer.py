"""Harness 3.2.1: optional bounded LM Studio model-stream observer.

Operator starts immediately before one real prepared Bionic request (never a
probe inference). Uses documented `lms log stream` read-only subscription:
  https://lmstudio.ai/docs/cli/serve/log-stream
CLI: /usr/bin/python3 engine_observer.py --marker CF-TASK-UNIQUE-123 --seconds 180
Stdout is one sanitized JSON report, stderr only an observer-started notice.
Raw input/output is processed in memory and never emitted or persisted here.

A unique exact task marker must be present in a prediction input event and an
explicit prediction/request ID must occur in that input and its corresponding
output. Model name, time adjacency, or singleton loaded model are NOT sufficient.
The installed CLI may strip IDs; in that case report UNKNOWN and stop immediately.
Even marker correlation is not proof of an engine session ID: the operator must
separately bind the task marker to the actual Bionic session record.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import selectors
import stat
import subprocess
import sys
import time
from pathlib import Path

INPUT_TYPE='llm.prediction.input'
OUTPUT_TYPE='llm.prediction.output'
MARKER_RE=re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{7,127}\Z')
ID_RE=re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,191}\Z')
TOKEN_CHARS=r'A-Za-z0-9._:-'
MAX_LINE=8*1024*1024
MAX_TOTAL=32*1024*1024
MAX_EVENTS=512
FIELDS={
    'promptTokensCount':'input_tokens',
    'predictedTokensCount':'output_tokens',
    'totalTokensCount':'total_tokens',
    'tokensPerSecond':'tokens_per_second',
    'timeToFirstTokenSec':'time_to_first_token_sec',
    'totalTimeSec':'total_time_sec',
    'totalDraftTokensCount':'total_draft_tokens',
    'acceptedDraftTokensCount':'accepted_draft_tokens',
    'rejectedDraftTokensCount':'rejected_draft_tokens',
    'ignoredDraftTokensCount':'ignored_draft_tokens',
}
COUNTS=set(FIELDS)-{'tokensPerSecond','timeToFirstTokenSec','totalTimeSec'}


def _hash(s):return hashlib.sha256(s.encode('utf-8')).hexdigest()


def _pairs(pairs):
    out={}
    for key,value in pairs:
        if key in out:raise ValueError('duplicate JSON key')
        out[key]=value
    return out


def _load(line):
    return json.loads(line,object_pairs_hook=_pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('invalid JSON constant')))


def _event(obj):
    # Installed CLI has {timestamp,data:{type,input/output,stats?,...}}.
    if type(obj) is not dict:return None
    if type(obj.get('data')) is dict:return obj['data']
    return obj if obj.get('type') in (INPUT_TYPE,OUTPUT_TYPE) else None


def _ids(obj,data):
    """Only explicit correlated provider fields; data.id is not an identifier contract."""
    found={}
    for name in ('prediction','request'):
        keys=(name+'Id',name+'_id')
        vals=[]
        for source in (obj,data):
            for k in keys:
                if k in source:
                    v=source[k]
                    if type(v) is not str or ID_RE.fullmatch(v) is None:return None
                    vals.append(v)
        if len(set(vals))>1:return None
        if vals:found[name]=vals[0]
    return found


def _numeric_stats(data):
    stats=data.get('stats')
    if type(stats) is not dict or 'promptTokensCount' not in stats:return None
    out={}
    for field,dest in FIELDS.items():
        if field not in stats:continue
        value=stats[field]
        if field in COUNTS:
            if type(value) is not int or not 0<=value<=2**53:return None
        elif type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=2**53:return None
        out[dest]=value
    inp=out['input_tokens'];generated=out.get('output_tokens');total=out.get('total_tokens')
    if total is not None and (total<inp or generated is not None and total!=inp+generated):return None
    return out


class MarkerObserver:
    """Feed one JSONL event at a time; retained state contains no prompt/output."""
    def __init__(self,marker):
        if type(marker) is not str or MARKER_RE.fullmatch(marker) is None:raise ValueError('INVALID_TASK_MARKER')
        self.marker=marker
        self.pattern=re.compile(r'(?<!['+TOKEN_CHARS+r'])'+re.escape(marker)+r'(?!['+TOKEN_CHARS+r'])')
        self.provider=None;self.provider_ids={};self.model_hash=None;self.state=None;self.stats=None
        self.events=0;self.malformed=0;self.inputs=0;self.outputs=0;self.ignored_outputs=0;self.matched_inputs=0
    @property
    def done(self):return self.state is not None
    def feed(self,line):
        if self.done:return
        if type(line) is not bytes or len(line)>MAX_LINE:
            self.state='EVENT_BYTE_CAP';return
        if not line.lstrip().startswith(b'{'):return  # CLI startup notice or blank, not an event
        self.events+=1
        if self.events>MAX_EVENTS:self.state='EVENT_COUNT_CAP';return
        try:obj=_load(line)
        except (ValueError,TypeError,UnicodeError):
            self.malformed+=1
            # A malformed event containing the marker cannot be trusted or ignored silently.
            if self.marker.encode() in line:self.state='MALFORMED_MARKED_EVENT'
            return
        data=_event(obj)
        if data is None:return
        kind=data.get('type')
        if kind==INPUT_TYPE:
            self.inputs+=1
            prompt=data.get('input')
            if type(prompt) is not str or self.pattern.search(prompt) is None:return
            self.matched_inputs+=1
            ids=_ids(obj,data)
            if ids is None:self.state='INVALID_PROVIDER_ID';return
            if not ids:self.state='MARKED_INPUT_HAS_NO_PROVIDER_ID';return
            # Prediction ID is narrower. If present, require it on output too.
            provider=('prediction',ids['prediction']) if 'prediction' in ids else ('request',ids['request'])
            model=data.get('modelIdentifier');model_hash=_hash(model) if type(model) is str and model else None
            if self.provider is not None:
                # Repeated marked input before completion may be another attempt.
                # Duplicated input events are not independently disambiguated.
                self.state='AMBIGUOUS_MULTIPLE_MARKED_INPUTS';return
            self.provider=provider;self.provider_ids=ids;self.model_hash=model_hash
        elif kind==OUTPUT_TYPE:
            self.outputs+=1
            if not self.provider:
                self.ignored_outputs+=1;return
            ids=_ids(obj,data);key,provider_id=self.provider
            if ids is None:
                self.ignored_outputs+=1;return
            if ids.get(key)!=provider_id:
                self.ignored_outputs+=1;return
            if any(name in ids and ids[name]!=value for name,value in self.provider_ids.items()):
                self.state='MATCHED_ID_PROVIDER_CONFLICT';return
            model=data.get('modelIdentifier');output_model_hash=_hash(model) if type(model) is str and model else None
            if self.model_hash and output_model_hash and self.model_hash!=output_model_hash:
                self.state='MATCHED_ID_MODEL_CONFLICT';return
            self.stats=_numeric_stats(data)
            self.state='CORRELATED_ENGINE_COUNTERS' if self.stats is not None else 'MATCHED_OUTPUT_COUNTERS_UNAVAILABLE_OR_INVALID'
    def finish(self,reason='OBSERVATION_ENDED'):
        if not self.done:
            if self.events==0:self.state='NO_MODEL_EVENTS'
            elif self.provider is not None:self.state='MATCHED_INPUT_NO_CORRELATED_OUTPUT'
            else:self.state='NO_EXACT_MARKER_INPUT'
        successful=self.state=='CORRELATED_ENGINE_COUNTERS'
        return {'schema':'harness.engine-observer/3.2.1','source':'lmstudio.cli.log_stream.model',
                'quality':'ENGINE_REPORTED_AGGREGATE_MARKER_CORRELATED' if successful else 'UNKNOWN',
                'status':self.state,'termination':reason,
                'marker_sha256':_hash(self.marker),'provider_id_kind':self.provider[0] if self.provider else None,
                'provider_id_sha256':_hash(self.provider[1]) if self.provider else None,
                'matched_inputs':self.matched_inputs,'input_events':self.inputs,'output_events':self.outputs,
                'ignored_outputs':self.ignored_outputs,'json_lines_observed':self.events,'malformed_json_lines':self.malformed,
                'stats':self.stats if successful else None,'input_tokens':self.stats['input_tokens'] if successful else None,
                'session_id':None,'independently_verified':False,
                'scope':'exact task marker plus explicit provider ID; aggregate, not per-category',
                'raw_prompt_or_output_persisted':False}


def _observer_command():
    # Exactly the existing local binary. No external model, dynamic CLI options,
    # arbitrary executable or model server start in the observation path.
    p=Path.home()/'.lmstudio/bin/lms'
    if p.resolve()!=p or not p.is_file():raise ValueError('LMS_CLI_UNAVAILABLE')
    s=p.stat()
    if not stat.S_ISREG(s.st_mode) or not os.access(p,os.X_OK):raise ValueError('LMS_CLI_UNAVAILABLE')
    return [str(p),'log','stream','--source','model','--filter','input,output','--stats','--json']


def capture(marker,seconds=180,on_started=None):
    """One read-only observer process; bounded time/events/bytes, no other process stops."""
    if type(seconds) is not int or not 1<=seconds<=900:raise ValueError('INVALID_OBSERVATION_SECONDS')
    observer=MarkerObserver(marker);start=time.monotonic();proc=None;termination='TIME_LIMIT';total=0;buffer=bytearray()
    try:
        cmd=_observer_command()
        proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              shell=False,bufsize=0)
        if on_started:on_started()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout,selectors.EVENT_READ)
            while not observer.done:
                remaining=seconds-(time.monotonic()-start)
                if remaining<=0:break
                events=selector.select(min(remaining,0.5))
                if not events:
                    if proc.poll() is not None:termination='OBSERVER_EXITED';break
                    continue
                chunk=os.read(proc.stdout.fileno(),65536)
                if not chunk:
                    if buffer:observer.feed(bytes(buffer))
                    termination='OBSERVER_EOF';break
                total+=len(chunk)
                if total>MAX_TOTAL:observer.state='STREAM_BYTE_CAP';termination='CAP';break
                buffer.extend(chunk)
                while b'\n' in buffer and not observer.done:
                    i=buffer.index(10)
                    observer.feed(bytes(buffer[:i]));del buffer[:i+1]
                if observer.done:termination='MATCH_OR_FAIL_CLOSED';break
                if len(buffer)>MAX_LINE:observer.state='EVENT_BYTE_CAP';termination='CAP';break
    except KeyboardInterrupt:termination='OPERATOR_STOPPED'
    except (OSError,ValueError,subprocess.SubprocessError):observer.state='OBSERVER_UNAVAILABLE';termination='OBSERVER_UNAVAILABLE'
    finally:
        buffer.clear()
        if proc is not None:
            if proc.poll() is None:
                proc.terminate() # exactly our lms log observer, not Bionic/model/server
                try:proc.wait(timeout=2)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=2)
            if proc.stdout:proc.stdout.close()
    report=observer.finish(termination)
    report.update(observation_elapsed_seconds=round(time.monotonic()-start,3),max_seconds=seconds,
                  observer_process_closed=proc is None or proc.poll() is not None)
    return report


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--marker',required=True);parser.add_argument('--seconds',type=int,default=180)
    args=parser.parse_args(argv)
    def started():
        print(json.dumps({'status':'OBSERVER_STARTED','subscription_confirmed':False}),file=sys.stderr,flush=True)
    try:report=capture(args.marker,args.seconds,on_started=started)
    except ValueError:parser.error('invalid marker or observation duration')
    print(json.dumps(report,ensure_ascii=False,indent=2));return 0

if __name__=='__main__':raise SystemExit(main())
