"""Offline-only portability guard regressions; no SSH or HTTP is executed."""
import ipaddress,json,tempfile,time,unittest,uuid
from pathlib import Path
from unittest.mock import patch,MagicMock
import stage4_resources as r
import stage4_comfy_smoke as smoke

def fixture_profile(url=None):
    raw={"schema":"bionic.host-profile/v1","ssh_alias":"fixture-alias","host":"worker-example",
         "gpu_name":"Example GPU","gpu_uuid":"GPU-11111111-2222-3333-4444-555555555555",
         "lm_link_peer":"worker-peer","comfy_queue_url":url}
    return r.host_profile_from(json.dumps(raw))
def private_queue():
    return "http://"+str(ipaddress.IPv4Address(0x0A00002A))+":8188/queue"

class LegacyPortable(unittest.TestCase):
 def test_missing_profile_denies_ssh_and_smoke_before_side_effect(self):
    with patch.object(r,"load_host_profile",return_value=None),patch("stage4_resources.subprocess.run") as ssh:
        self.assertEqual(r.collect_snapshot().problem,"HOST_PROFILE_UNCONFIGURED");ssh.assert_not_called()
    with tempfile.TemporaryDirectory() as td,patch.object(smoke,"EVIDENCE",Path(td)/"no-evidence"),patch.object(smoke,"load_host_profile",return_value=None),patch("stage4_comfy_smoke.urllib.request.build_opener") as http:
        with self.assertRaisesRegex(smoke.Stop,"HOST_PROFILE_UNCONFIGURED"):smoke.run(False)
        http.assert_not_called();self.assertFalse((Path(td)/"no-evidence").exists())
 def test_probe_reuses_trusted_current_profile_and_role(self):
    p=fixture_profile()
    data={"host":p.host,"gpu":[f"{p.gpu_name},{p.gpu_uuid},1024,512,0"]}
    s=r.from_probe(data,time.time(),profile=p)
    self.assertTrue(r.verified_worker(s,p));self.assertEqual(s.actual_host,p.host)
    self.assertFalse(r.verified_worker(r.from_probe({**data,"host":"other"},time.time(),profile=p),p))
    self.assertTrue(s.device_binding().startswith(p.fingerprint()))
 def test_smoke_requires_explicit_remote_url_and_no_loopback_alias(self):
    for p in (fixture_profile(),fixture_profile("http://127.0.0.1:8188/queue")):
        with patch("stage4_comfy_smoke.urllib.request.build_opener") as http:
            with self.assertRaisesRegex(smoke.Stop,"COMFY_REMOTE_ENDPOINT_UNCONFIGURED"):smoke.request("/queue",profile=p)
            http.assert_not_called()
 def test_read_only_request_exact_endpoint_and_reject_arbitrary_post(self):
    p=fixture_profile(private_queue())
    res=MagicMock();res.read.return_value=b'{"queue_running":[],"queue_pending":[]}'
    opener=MagicMock();opener.open.return_value.__enter__.return_value=res
    with patch("stage4_comfy_smoke.urllib.request.build_opener",return_value=opener):
        self.assertEqual(smoke.request("/queue",profile=p)["queue_running"],[])
        self.assertEqual(opener.open.call_args.args[0].full_url,private_queue())
        for path in ("/other","//example.invalid","/queue?x=1"):
            with self.assertRaisesRegex(smoke.Stop,"UNAPPROVED_SMOKE_REQUEST"):smoke.request(path,profile=p)
        doc=smoke.graph(smoke.PREFIX+"_"+uuid.uuid4().hex,str(uuid.uuid4()))
        with self.assertRaisesRegex(smoke.Stop,"LIVE_PREFLIGHT_REQUIRED"):smoke.request("/prompt",doc,profile=p)
        self.assertEqual(opener.open.call_count,1)
 def test_profile_identity_mismatch_no_http(self):
    p=fixture_profile(private_queue())
    with patch.object(smoke,"load_host_profile",return_value=p),patch.object(smoke,"collect_snapshot",return_value=r.Snapshot("LIVE",time.time(),problem="HOST_UNVERIFIED")),patch("stage4_comfy_smoke.urllib.request.build_opener") as http:
        with self.assertRaisesRegex(smoke.Stop,"WORKER_IDENTITY_UNVERIFIED"):smoke.run(True)
        http.assert_not_called()

if __name__=="__main__":unittest.main()
