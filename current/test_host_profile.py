import os,json,tempfile,time,unittest,subprocess
from pathlib import Path
from unittest.mock import patch
import stage4_resources as r
PROFILE=r.HostProfile("fixture-alias","fixture-worker","Fixture GPU","GPU-11111111-2222-3333-4444-555555555555","samedi")
def fixture_live(observed=None,**kw):
    return r.Snapshot(**dict(source="LIVE",observed=time.time() if observed is None else observed,host="SAMEDI",
        actual_host=PROFILE.host,profile_sha=PROFILE.fingerprint(),expected_gpu_name=PROFILE.gpu_name,expected_gpu_uuid=PROFILE.gpu_uuid,
        gpu_name=PROFILE.gpu_name,device=PROFILE.gpu_uuid,**kw))
def fixture_config(p=PROFILE):
    import dataclasses
    return json.dumps({"schema":"bionic.host-profile/v1",**dataclasses.asdict(p)})
class HostProfileTests(unittest.TestCase):
 def test_missing_profile_never_runs_ssh(self):
  with patch("stage4_resources.load_host_profile",return_value=None),patch("stage4_resources.subprocess.run") as proc:
   self.assertEqual(r.collect_snapshot().problem,"HOST_PROFILE_UNCONFIGURED");proc.assert_not_called()
 def test_bad_alias_refused(self):
  import dataclasses
  invalid=dataclasses.replace(PROFILE,ssh_alias="-oProxyCommand")
  with patch("stage4_resources.subprocess.run") as proc:
   self.assertEqual(r.collect_snapshot(invalid).problem,"HOST_PROFILE_UNCONFIGURED");proc.assert_not_called()
 def test_profile_and_device_pin(self):
  t=time.time();good={"host":PROFILE.host,"gpu":[f"{PROFILE.gpu_name},{PROFILE.gpu_uuid},1024,512,0"]}
  s=r.from_probe(good,t,profile=PROFILE);self.assertTrue(r.verified_worker(s,PROFILE));self.assertEqual(s.actual_host,PROFILE.host)
  bad=dict(good,host="other");self.assertFalse(r.verified_worker(r.from_probe(bad,t,profile=PROFILE),PROFILE))
  bad=dict(good,gpu=["Other GPU,"+PROFILE.gpu_uuid+",1024,512,0"]);self.assertEqual(r.from_probe(bad,t,profile=PROFILE).problem,"HOST_PROFILE_GPU_MISMATCH")
  self.assertIsNone(r.matching_link_peer([{"deviceName":"samedi"},{"deviceName":"SAMEDI"}],PROFILE))
 def test_optional_private_comfy_endpoint(self):
  raw=json.loads(fixture_config())
  for url in ("http://8.8.8.8:8188/queue","http://user@192.168.0.1:8188/queue","http://192.168.0.1:8188/queue?x=1"):
   with self.assertRaises(ValueError):r.host_profile_from(json.dumps({**raw,"comfy_queue_url":url}))
  self.assertEqual(r.host_profile_from(json.dumps({**raw,"comfy_queue_url":"http://192.168.0.1:8188/queue"})).comfy_queue_url,"http://192.168.0.1:8188/queue")
 def test_private_profile_no_symlink_or_world_read(self):
  if os.name!="posix":self.skipTest("POSIX fixture")
  with tempfile.TemporaryDirectory() as td:
   p=Path(td).resolve()/"profile.json";p.write_text(fixture_config());p.chmod(0o600)
   self.assertEqual(r.load_host_profile(p),PROFILE)
   p.chmod(0o644);self.assertIsNone(r.load_host_profile(p))
   p.chmod(0o600);link=p.with_name("link");link.symlink_to(p);self.assertIsNone(r.load_host_profile(link))
