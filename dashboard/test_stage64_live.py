import os
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from stage4_dashboard import main, render
from stage64_live import poll, rows, write_page, MARK, SCHEMA

class Response:
    def __init__(self,status,body):self.status=status;self.body=body
    def read(self,n):return self.body[:n]

class Client:
    def __init__(self,body,status=200): self.response=Response(status,body);self.routes=[];self.closed=False
    def __call__(self,*args,**kw):self.dst=args;return self
    def request(self,m,path,headers):self.routes.append((m,path));self.headers=headers
    def getresponse(self):return self.response
    def close(self):self.closed=True

class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.key=self.root/'key';self.secret='TESTlocaldummy'+'z'*32
        self.key.write_text(self.secret);os.chmod(self.key,0o600)
        self.data={'schema':SCHEMA,'connection':'CONNECTED','model':'qwen4-35b-a3b-custom-atomicchat-v18-ad-q4-k-m-test200k',
                   'observed_at':'2026-12-21T07:00:00Z','context_window':160000,'output_limit':16000,
                   'request':{'state':'GENERATING','id':'request-17','elapsed_s':0,
                              'decode_tok_s':17.2,'last_engine_progress_s':10,'prompt':'PRIVATE_EVIDENCE',
                              'usage':{'prompt_tokens':1988,'completion_tokens':12,'total_tokens':2000,
                                       'prompt_tokens_details':{'cached_tokens':0}}},
                   'hardware':{'gpu_util_pct':15,'vram_used_mib':100,'cpu_util_pct':113},
                   'last_error':{'code':'LOCAL_ERROR'}}
    def fetch(self,status=200,raw=None):
        client=Client(json.dumps(self.data).encode() if raw is None else raw,status)
        return poll(self.key,client),client
    def test_authenticated_loopback_only(self):
        data,c=self.fetch();self.assertEqual(c.dst,('127.0.0.1',18099))
        self.assertEqual(c.routes,[('GET','/stage64/status')]);self.assertEqual(c.headers['Authorization'],'Bearer '+self.secret)
        self.assertTrue(c.closed);doc=render({},live=data)
        self.assertNotIn(self.secret,doc);self.assertNotIn('PRIVATE_EVIDENCE',doc)
        self.assertIn('GENERATING',doc);self.assertIn('Q4_K_M',doc);self.assertIn('request-17',doc)
    def test_measured_vs_configured(self):
        data,_=self.fetch();r=dict(rows(data,1797836400))
        self.assertEqual(r['Заполнение контекста, токены'],2000);self.assertEqual(r['Окно профиля, токены'],160000)
        self.assertEqual(r['Кешированные токены'],0);self.assertIsNone(r['ID сессии Bionic'])
        self.assertIsNone(r['CPU, %']);self.assertIsNone(r['Первый токен, мс'])
        self.data['request']={'state':'READY'};data,_=self.fetch();self.assertIsNone(dict(rows(data,0))['Заполнение контекста, токены'])
    def test_private_regular_token_required(self):
        os.chmod(self.key,0o644);data,c=self.fetch(); self.assertEqual(data['reason'],'CREDENTIAL_UNAVAILABLE');self.assertFalse(c.routes)
        dup=self.root/'copy';self.key.rename(dup);dup.chmod(0o600);self.key.symlink_to(dup)
        data,c=self.fetch();self.assertEqual(data['reason'],'CREDENTIAL_UNAVAILABLE');self.assertFalse(c.routes)
    def test_redirect_is_not_followed_no_stale_success(self):
        data,c=self.fetch(302,b'https://invalid.example')
        self.assertEqual(len(c.routes),1);doc=render({},live=data);self.assertIn('DISCONNECTED',doc);self.assertNotIn('GENERATING',doc)
    def test_reflected_credential_even_in_allowlisted_field_rejected(self):
        self.data['model']=self.secret
        data,c=self.fetch();self.assertEqual(data['reason'],'INVALID_RESPONSE');self.assertNotIn(self.secret,render({},live=data))
        raw=json.dumps(self.data).replace(self.secret,'\\u0054'+self.secret[1:]).encode()
        self.assertEqual(self.fetch(raw=raw)[0]['reason'],'INVALID_RESPONSE')
    def test_invalid_and_oversize(self):
        for raw in (b'{invalid',b' '*65537,b'[]'):
            data,c=self.fetch(raw=raw);self.assertEqual(data['connection'],'DISCONNECTED');self.assertTrue(c.closed)
    def test_non_numeric_and_arbitrary_inputs_not_displayed(self):
        self.data.update(model='<script>BADTEXT</script>')
        self.data['request'].update(tool='<img src=BADTEXT>',error='unsafe user-provided text',decode_tok_s=float('nan'))
        data,_=self.fetch();doc=render({},live=data)
        self.assertNotIn('BADTEXT',doc);self.assertNotIn('unsafe user-provided text',doc);self.assertNotIn('>nan<',doc)
    def test_watch_loop_publishes_changes_privately_and_never_uses_stale_status(self):
        target=self.root/'live.html'
        pages=[]
        def stop(t):
            pages.append(target.read_text())
            if len(pages)==2:raise KeyboardInterrupt
        with patch('stage64_live.poll',side_effect=[self.data,{'connection':'DISCONNECTED','reason':'HTTP_503'}]), \
              patch('stage4_dashboard.collect',return_value={}),patch('stage4_dashboard.read_progress',return_value=None),patch('stage4_dashboard.time.sleep',side_effect=stop):
            main(['--strata-live','--watch-output',str(target),'--interval','3'])
        self.assertIn('GENERATING',pages[0]);self.assertIn('HTTP_503',pages[1]);self.assertNotIn('GENERATING',pages[1])
        self.assertIn("content='3'",pages[1]);self.assertIn(MARK,pages[1]);self.assertNotIn(self.secret,pages[1])
        self.assertEqual(target.stat().st_mode & 0o777,0o600)
    def test_no_overwrite_of_unrelated_html(self):
        p=self.root/'mine.html';p.write_text('Some existing unrelated HTML')
        with self.assertRaises(ValueError):write_page(p,render({},live=self.data))
        self.assertEqual(p.read_text(),'Some existing unrelated HTML')

if __name__=='__main__':unittest.main()
