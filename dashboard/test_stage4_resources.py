"""OFFLINE regression only. Never contacts SAMEDI or loads a model."""
import dataclasses, multiprocessing, os, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
from stage4_resources import Denied, ResourceManager, Snapshot, TTL, from_probe, issue_owner

def snap(**kw):
    d=dict(source='OFFLINE',observed=time.time(),host='SAMEDI',device='GPU-test-uuid',gpu_name='fixture',
           vram_total_mib=1000,vram_free_mib=900,gpu_percent=0,ram_total_mib=3000,ram_free_mib=2500,
           disk_free_bytes=10000000000,comfy_running=0,comfy_pending=0,blender=0,gpu_apps=(),models=(),instances=())
    return Snapshot(**{**d,**kw})
def record(m):
    t=time.time()-5
    return m.record_budget('cfg1',snap(observed=t),[snap(observed=t+1,vram_free_mib=400,ram_free_mib=2300)])
def contender(path,key,token,barrier,out):
    try:
        m=ResourceManager(path,source='OFFLINE');barrier.wait(6);out.put(m.acquire(key,token,snap()))
    except Exception as e:out.put({'error':str(e)})

class ResourcesTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name)/'q.sqlite';self.m=ResourceManager(self.db,'OFFLINE')
        self.o=issue_owner();self.other=issue_owner()
    def admit(self):record(self.m);self.m.enqueue('a','cfg1',self.o);self.assertTrue(self.m.acquire('a',self.o,snap())['granted'])
    def test_competing_processes_and_fifo(self):
        record(self.m);self.m.enqueue('a','cfg1',self.o);self.m.enqueue('b','cfg1',self.other)
        ctx=multiprocessing.get_context('spawn');barrier=ctx.Barrier(2);out=ctx.Queue()
        ps=[ctx.Process(target=contender,args=(self.db,k,o,barrier,out)) for k,o in [('a',self.o),('b',self.other)]]
        for p in ps:p.start()
        for p in ps:p.join(12);self.assertEqual(p.exitcode,0)
        results=[out.get(timeout=1),out.get(timeout=1)];out.close()
        self.assertEqual(sum(r.get('granted',False) for r in results),1)
        self.assertEqual(self.m.status('a')['state'],'LEASED');self.assertEqual(self.m.status('b')['state'],'QUEUED')
        self.assertEqual(self.m.cancel('a',self.o),'CANCELLED');self.assertTrue(self.m.acquire('b',self.other,snap())['granted'])
    def test_stale_down_wrong_scope_foreign(self):
        record(self.m);self.m.enqueue('a','cfg1',self.o)
        for s in [snap(observed=time.time()-TTL-1),snap(problem='NETWORK_DOWN'),snap(host='OTHER'),snap(source='LIVE'),snap(observed=time.time()+9)]:
            self.assertFalse(self.m.acquire('a',self.o,s)['granted'])
        with self.assertRaises(Denied): self.m.cancel('a',self.other)
        with self.assertRaises(Denied): self.m.acquire('a',self.other,snap())
        with self.assertRaises(Denied): ResourceManager(self.db,'LIVE')
        with self.assertRaises(Denied): self.m.enqueue('a','cfg1',self.other)
    def test_no_guessed_budgets_and_insufficient_memory(self):
        self.m.enqueue('a','cfg1',self.o)
        self.assertEqual(self.m.acquire('a',self.o,snap())['reason'],'NO_MEASURED_PROFILE_BUDGET')
        with self.assertRaises(Denied):self.m.record_budget('cfg1',snap(),[])
        with self.assertRaises(Denied):self.m.record_budget('cfg1',snap(observed=time.time()-3),[snap()])
        with self.assertRaises(Denied):self.m.record_budget('cfg1',snap(observed=time.time()-3),[snap(ram_total_mib=None)])
        record(self.m)
        for kw in [dict(vram_free_mib=499),dict(ram_free_mib=199)]:
            self.assertEqual(self.m.acquire('a',self.o,snap(**kw))['reason'],'INSUFFICIENT_MEMORY')
        self.assertFalse(self.m.acquire('a',self.o,snap(device='GPU-other'))['granted'])
    def test_idle_ambiguity(self):
        for kw in [dict(models=None),dict(instances=None),dict(comfy_running=None),dict(comfy_pending=1),dict(blender=1),dict(gpu_apps=('unknown.exe',)),dict(gpu_percent=1),dict(vram_free_mib=1001),dict(gpu_apps=None),dict(ram_free_mib=None)]:
            self.assertTrue(snap(**kw).blockers())
        local=('m','i','local','idle',0,1024);linked=('m','i','linked','idle',0,1024)
        self.assertTrue(snap(models=(('m',1),),instances=(local,)).blockers())
        self.assertFalse(snap(models=(('m',1),),instances=(linked,),gpu_apps=('@desktop-compositor','@comfy-listener')).blockers())
        self.assertIn('LM_INVENTORY_CHANGED',snap(models=(('m',1),)).blockers())
    def test_start_rechecks_and_owner_recovery_oom(self):
        self.admit()
        with self.assertRaises(Denied):self.m.start('a',self.o,os.getpid(),snap(comfy_running=1))
        with self.assertRaises(Denied):self.m.start('a',self.other,os.getpid(),snap())
        with subprocess.Popen([sys.executable,'-c','import sys; sys.stdin.read()'],stdin=subprocess.PIPE) as child:
            self.assertEqual(self.m.start('a',self.o,child.pid,snap()),'RUNNING')
            self.assertTrue(self.m.status('a')['checkpoint'])
            self.assertEqual(self.m.report_oom('a',self.o),'OOM_PENDING')
            self.m.enqueue('b','cfg1',self.other)
            self.assertEqual(self.m.acquire('b',self.other,snap())['reason'],'LANE_OCCUPIED')
            restarted=ResourceManager(self.db,'OFFLINE')
            self.assertEqual(restarted.reconcile('a',self.o,snap())['reason'],'EXECUTOR_STILL_RUNNING')
            with self.assertRaises(Denied):restarted.reconcile('a',self.other,snap())
            old=snap();child.stdin.close();child.wait(5)
        self.assertFalse(restarted.reconcile('a',self.o,old)['released'])
        self.assertFalse(restarted.reconcile('a',self.o,snap(problem='NETWORK_DOWN'))['released'])
        self.assertEqual(restarted.reconcile('a',self.o,snap())['state'],'OOM')
        self.assertEqual(self.m.acquire('b',self.other,snap())['reason'],'PROFILE_RECALIBRATION_AFTER_OOM_REQUIRED')
        with self.assertRaisesRegex(Denied,'FRESH_CALIBRATION'):record(self.m)
    def test_cancel_does_not_signal_running_executor(self):
        self.admit()
        with subprocess.Popen([sys.executable,'-c','import sys; sys.stdin.read()'],stdin=subprocess.PIPE) as child:
            self.m.start('a',self.o,child.pid,snap());self.assertEqual(self.m.cancel('a',self.o),'CANCEL_REQUESTED')
            self.assertIsNone(child.poll());self.assertFalse(self.m.reconcile('a',self.o,snap())['released']);child.stdin.close();child.wait(5)
        self.assertFalse(self.m.reconcile('a',self.o,snap())['released'])
        self.assertEqual(self.m.reconcile('a',self.o,snap())['state'],'CANCELLED')
    def test_malformed_partial_probe_is_unknown_not_zero(self):
        s=from_probe({'host':'SAMEDI','ram':[0,'??'],'apps':None,'models':{},'blender':False,'queue':[0]},time.time())
        self.assertIsNone(s.ram_free_mib);self.assertIsNone(s.comfy_running);self.assertIsNone(s.blender);self.assertTrue(s.blockers())
        with patch('stage4_resources.subprocess.run',side_effect=subprocess.TimeoutExpired('ssh',18)):
            from stage4_resources import collect_snapshot
            from test_legacy_host_profile import fixture_profile
            self.assertIn('PROBE_TIMEOUT',collect_snapshot(fixture_profile()).blockers())
    def test_dedup_and_reopen_no_ttl_steal(self):
        self.admit();self.assertEqual(self.m.enqueue('a','cfg1',self.o),'LEASED')
        with self.assertRaises(Denied):self.m.enqueue('a','other',self.o)
        self.m.enqueue('b','cfg1',self.other)
        self.assertEqual(ResourceManager(self.db,'OFFLINE').acquire('b',self.other,snap())['reason'],'LANE_OCCUPIED')
if __name__=='__main__':unittest.main()
