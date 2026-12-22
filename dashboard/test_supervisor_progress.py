"""Offline and isolated HTML checks for the existing Stage 4 dashboard 3.2 panel."""
from copy import deepcopy
from html.parser import HTMLParser
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from supervisor_progress import SCHEMA, RELATIVE, MAX_BYTES, project, phase
from stage4_dashboard import read_progress, render, main

NOW = 1797917000
ID = '11111111-1111-4111-8111-111111111113'

def sample():
    return {'schema': SCHEMA,'source':'LIVE','observed_at':NOW-2,
        'task_id':'EXAMPLE-A1','executor':'Bionic Mac','session_id':ID,
        'last_useful_at':NOW-9,'last_useful_kind':'CODE_CHANGE',
        'context':{'estimated_tokens':47206,'engine_tokens':None,'window_tokens':395520},
        'generation':{'tokens_per_second':17.2,'state':'GENERATING'},
        'activity':{'pending_tools':0,'matching_errors_since_progress':0},
        'changed_files':['app/frontend/src/Overview.tsx','docs/quality/B1.md'],
        'tests':[{'id':'pytest:test_overview','status':'PASS','exit_code':0}],
        'resources':{'host':'SAMEDI','ram_total_mib':32768,'ram_free_mib':1932,
            'vram_total_mib':16384,'vram_free_mib':0},
        'connection':{'mac_bionic':'CONNECTED','samedi':'CONNECTED','lm_link':'CONNECTED'},
        'blocker_code':None}

class HTML(HTMLParser):
    def __init__(self):super().__init__();self.tags=[];self.attrs=[]
    def handle_starttag(self,tag,attrs):self.tags.append(tag);self.attrs.extend(attrs)

class ProgressMonitorTests(unittest.TestCase):
    def test_explicit_known_and_unknown_values(self):
        raw=sample();doc=render({'progress':raw},NOW)
        for s in ('Project Supervisor 3.2','EXAMPLE-A1','Bionic Mac',ID,'WAITING_INFERENCE',
                  '47206','395520','17.2','Overview.tsx','pytest:test_overview','1932','CONNECTED'):
            self.assertIn(s,doc)
        self.assertIn('Контекст — факт движка, токены</td><td>не измерено',doc)
        self.assertIn('VRAM свободно, МиБ (Supervisor)</td><td>0',doc)
        self.assertNotIn('LOOPING',doc)
        # No missing file promotes a fake empty observation or fake zero.
        missing=render({},NOW)
        self.assertIn('RAM всего, МиБ (Supervisor)</td><td>не измерено',missing)
        self.assertIn('Контекст — оценка Bionic, токены</td><td>не измерено',missing)
        self.assertIn('Текущая фаза</td><td>UNKNOWN',missing)
        self.assertNotIn('Изменений не зафиксировано (измерено)',missing)
        raw['changed_files']=[];raw['tests']=[]
        empty=render({'progress':raw},NOW)
        self.assertIn('Изменений не зафиксировано (измерено)',empty)
        self.assertIn('Тесты в снимке отсутствуют (измерено)',empty)

    def test_current_phase_from_fresh_session_bound_evidence(self):
        raw=sample();self.assertEqual(phase(project(raw),NOW)[0],'WAITING_INFERENCE')
        raw['generation']['state']='PROCESSING_PROMPT'
        self.assertEqual(phase(project(raw),NOW)[0],'WAITING_INFERENCE')
        raw['last_useful_at']=NOW-1000;raw['activity']['matching_errors_since_progress']=3
        self.assertEqual(phase(project(raw),NOW)[0],'WAITING_INFERENCE') # long inference is not stuck
        raw['generation']['state']='IDLE';raw['activity']['pending_tools']=1
        self.assertEqual(phase(project(raw),NOW)[0],'WAITING_TOOL')
        raw['activity']['pending_tools']=0
        self.assertEqual(phase(project(raw),NOW)[0],'LOOPING')
        raw['activity']['matching_errors_since_progress']=1
        self.assertEqual(phase(project(raw),NOW)[0],'UNKNOWN') # time alone is not a loop
        raw['last_useful_at']=NOW-5
        self.assertEqual(phase(project(raw),NOW)[0],'WORKING')
        raw['blocker_code']='PEER_KEEPALIVE_TIMEOUT'
        self.assertEqual(phase(project(raw),NOW)[0],'BLOCKED')
        raw['blocker_code']=None;raw['connection']['lm_link']='DISCONNECTED'
        self.assertEqual(phase(project(raw),NOW)[0],'BLOCKED')
        raw['session_id']=None
        self.assertEqual(phase(project(raw),NOW)[0],'UNKNOWN')
        raw=sample();raw['activity']['pending_tools']=2
        self.assertEqual(phase(project(raw),NOW)[0],'UNKNOWN') # inconsistent observation

    def test_stale_future_and_offline_cannot_claim_current_phase(self):
        for t,source in ((NOW-61,'LIVE'),(NOW+3,'LIVE'),(NOW-2,'OFFLINE')):
            raw=sample();raw.update(observed_at=t,source=source)
            self.assertEqual(phase(project(raw),NOW)[0],'UNKNOWN')
            doc=render({'progress':raw},NOW)
            self.assertIn('Текущая фаза</td><td>UNKNOWN',doc)
            self.assertNotIn('Текущая фаза</td><td>WAITING_INFERENCE',doc)
        raw=sample();raw['last_useful_at']=NOW+500
        self.assertIsNone(project(raw)['last_useful_at'])

    def test_raw_content_not_projected_and_html_remains_escaped(self):
        raw=sample();raw['prompt']='SECRET_PROMPT';raw['reasoning']='PRIVATE_REASONING'
        raw['generation'].update(prompt='SECRET_NESTED',state='<script>BAD_PHASE</script>')
        raw.update(task_id='<script>BAD_TASK</script>',executor='RAW_EXECUTOR',session_id='RAW_SESSION',blocker_code='RAW ERROR TEXT')
        raw['changed_files']=['../../OUTSIDE','/Users/private/A','config/.env.prod','secrets/x','app/A&B.py','app/<script>BAD_PATH</script>']
        raw['tests']=[{'id':'<img>BAD_TEST</img>','status':'PASS','exit_code':0,'stdout':'SECRET_OUTPUT'},
                      {'id':'test_regular','status':'PASS','exit_code':4},
                      {'id':'test_good','status':'PASS','exit_code':0,'output':'PRIVATE_OUTPUT'}]
        raw['context'].update(estimated_tokens=True,engine_tokens=-1,window_tokens=float('nan'))
        raw['resources'].update(ram_total_mib=100,ram_free_mib=200)
        doc=render({'progress':raw},NOW);parsed=HTML();parsed.feed(doc)
        for value in ('SECRET_PROMPT','SECRET_NESTED','PRIVATE_REASONING','BAD_PHASE','BAD_TASK','RAW_EXECUTOR',
                      'RAW_SESSION','RAW ERROR TEXT','OUTSIDE','/Users/private/A','.env.prod','secrets/x','BAD_PATH','BAD_TEST',
                      'SECRET_OUTPUT','PRIVATE_OUTPUT','>nan<','>True<'):
            self.assertNotIn(value,doc)
        self.assertIn('app/A&amp;B.py',doc);self.assertIn('test_regular</td><td>не измерено</td><td>4',doc)
        self.assertFalse({'script','img','iframe','base','form','link'}&set(parsed.tags))
        self.assertTrue(all(not k.startswith('on') and k not in ('href','src') for k,v in parsed.attrs))
        self.assertIn('RAM свободно, МиБ (Supervisor)</td><td>не измерено',doc)
        self.assertIn('Часть данных не показана',doc)

    def test_bounded_fixed_path_rejects_bad_json_and_links_without_mutation(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();p=root.joinpath(*RELATIVE);p.parent.mkdir(parents=True)
            before=json.dumps(sample()).encode('utf-8');p.write_bytes(before)
            observed=read_progress(root);self.assertEqual(project(observed)['task_id'],'EXAMPLE-A1')
            self.assertEqual(before,p.read_bytes())
            for broken in (b'{"schema": "harness.progress.v1", "schema": "duplicate"}',b'{"number":NaN}',b'x'*(MAX_BYTES+1),b'[]'):
                p.write_bytes(broken);self.assertIsNone(read_progress(root))
            p.write_bytes(before);other=root/'outside';p.rename(other);p.symlink_to(other)
            self.assertIsNone(read_progress(root));self.assertEqual(other.read_bytes(),before)
            p.unlink();import os;os.link(other,p)
            self.assertIsNone(read_progress(root));self.assertEqual(other.read_bytes(),before)

    def test_list_bound_never_confuses_invalid_list_with_empty(self):
        raw=sample();raw['changed_files']=['app/path%d.py'%i for i in range(45)]
        self.assertEqual(len(project(raw)['changed_files']['items']),30)
        self.assertFalse(project(raw)['changed_files']['complete'])
        self.assertIsNone(project({'schema':'bad'}))

    def test_existing_watch_refreshes_supervisor_snapshot_without_restarting_server(self):
        # Use the existing watch entry, mock the Strata read and write a private
        # local artifact. No network, server, process or active task is changed.
        with tempfile.TemporaryDirectory() as td:
            target=Path(td)/'dashboard.html';first=sample();second=deepcopy(first)
            first['observed_at']=NOW;first['last_useful_at']=NOW-1
            second['observed_at']=NOW;second['last_useful_at']=NOW-1
            second['generation']['state']='IDLE';second['blocker_code']='PEER_KEEPALIVE_TIMEOUT'
            pages=[]
            def stop(_):
                pages.append(target.read_text())
                if len(pages)==2:raise KeyboardInterrupt
            with patch('stage4_dashboard.collect',return_value={}),patch('stage4_dashboard.read_progress',side_effect=[first,second]),\
                 patch('stage64_live.poll',return_value={'connection':'DISCONNECTED','reason':'UNAVAILABLE'}),\
                 patch('stage4_dashboard.time.time',return_value=NOW),patch('stage4_dashboard.time.sleep',side_effect=stop):
                main(['--strata-live','--watch-output',str(target),'--interval','30'])
            self.assertIn('Текущая фаза</td><td>WAITING_INFERENCE',pages[0])
            self.assertIn('Текущая фаза</td><td>BLOCKED',pages[1]);self.assertIn('PEER_KEEPALIVE_TIMEOUT',pages[1])
            self.assertNotIn('Текущая фаза</td><td>WAITING_INFERENCE',pages[1])
            self.assertIn("content='30'",pages[1]);self.assertEqual(target.stat().st_mode & 0o777,0o600)

if __name__=='__main__':unittest.main()
