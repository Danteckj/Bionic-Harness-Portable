import datetime,json,subprocess,sys,tempfile,unittest
from pathlib import Path
from gateway import Memory
from pre_tool import evaluate
from telemetry import observe
from rollout import Meter
ID='12345678-1234-4234-8234-1234567890ab'
TURN='12345678-1234-4234-9234-1234567890ab'
class Stage3(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.root=Path(self.t.name);self.addCleanup(self.t.cleanup)
 def test_mcp_memory_persistence_conflict_and_secret(self):
    a=Memory(self.root)
    v=a.write('demo','checkpoint',0,'bounded note')
    self.assertEqual(Memory(self.root).read('demo','checkpoint')['sha256'],v['sha256'])
    for args in [('demo','checkpoint',0,'stale'),('demo','secret',0,'password: long-test-secret')]:
      with self.assertRaises(ValueError): a.write(*args)
    with self.assertRaises(ValueError):a.read('other','checkpoint')
 def test_live_stdio_protocol_shape(self):
    def req(n,m,params=None):return dict(jsonrpc='2.0',id=n,method=m,params=params or {})
    events=[req(1,'initialize',{'protocolVersion':'2025-06-18'}),{'jsonrpc':'2.0','method':'notifications/initialized'},
       req(2,'tools/list'),req(3,'tools/call',{'name':'run_fixed_pilot','arguments':{'command':'arbitrary'}})]
    p=subprocess.run([sys.executable,'gateway.py'],input=''.join(json.dumps(x)+'\n' for x in events),text=True,capture_output=True,check=True)
    a,b,c=map(json.loads,p.stdout.splitlines());self.assertEqual(a['result']['protocolVersion'],'2025-06-18')
    self.assertEqual(len(b['result']['tools']),4);self.assertEqual(c['error']['code'],-32602)
 def test_pre_tool(self):
    e={'tool_name':'Bash','tool_input':{'command':"printf '%s\\n' 'hook-smoke-ok'"}}
    self.assertEqual(evaluate(e),{})
    e['tool_input']['command']+='; echo unexpected'
    self.assertEqual(evaluate(e)['hookSpecificOutput']['permissionDecision'],'deny')
 def test_context_official_field_only(self):
    evt={'method':'thread/tokenUsage/updated','params':{'threadId':ID,'turnId':TURN,
         'tokenUsage':{'modelContextWindow':65536,'last':{'totalTokens':50000},'total':{'totalTokens':700000}}}}
    f=self.root/'context.json'
    self.assertIsNone(observe(evt,TURN,f,'demo','resume'))
    self.assertEqual(observe(evt,ID,f,'demo','resume')['decision'],'CHECKPOINT')
    self.assertEqual(json.loads(f.read_text())['used_last_step'],50000)
    evt['params']['tokenUsage']['last']['totalTokens']=53000
    self.assertEqual(observe(evt,ID,f,'demo','resume')['decision'],'ROTATE')
 def test_cli_meter_uses_last_without_contents(self):
    d=self.root/datetime.date.today().strftime('%Y/%m/%d');d.mkdir(parents=True)
    f=d/('rollout-demo-'+ID+'.jsonl')
    f.write_text(json.dumps({'type':'event_msg','payload':{'type':'token_count','info':{'model_context_window':65536,
        'last_token_usage':{'total_tokens':52000},'total_token_usage':{'total_tokens':400000}}}})+'\n')
    m=Meter(ID,self.root)
    self.assertEqual(m.check()['decision'],'CHECKPOINT')
    self.assertEqual(m.check(20000)['decision'],'ROTATE')
if __name__=='__main__':unittest.main()
