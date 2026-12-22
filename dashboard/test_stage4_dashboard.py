from html.parser import HTMLParser
import sqlite3
import tempfile
import unittest
from pathlib import Path

from stage4_dashboard import collect, load_owned, render, ROOT, timestamp
from gateway import fixture
from synthetic_test_fixtures import synthetic_pilot_terminal, TEST_TASK
import json

ID="11111111-1111-4111-8111-111111111109"
OTHER="11111111-1111-4111-8111-111111111110"
KEY="accepted-pilot"
HASH="e"*64
class Tags(HTMLParser):
    def __init__(self):
        super().__init__();self.tags=[];self.attrs=[]
    def handle_starttag(self,t,a):
        self.tags.append(t);self.attrs.extend(a)
class DashboardTests(unittest.TestCase):
    def test_strict_statics_and_dynamic_labels_are_escaped(self):
        attacks="<img src=x onerror=alert(1)> & ' \""
        doc=render({"resources":{"worker":{"source":"OFFLINE","gpu_name":attacks,
                                           "instances":[[attacks,"private-path","local","idle",0,2048]]}},
                    "artifact":{"name":attacks,"verified":attacks}},1797785600)
        tags=Tags();tags.feed(doc)
        self.assertNotIn(attacks,doc);self.assertNotIn("private-path",doc)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt; &amp; &#x27; &quot;",doc)
        self.assertFalse({"script","img","iframe","link","form","base"}&set(tags.tags))
        self.assertTrue(all(not k.startswith("on") and k not in {"href","src"} for k,v in tags.attrs))
        self.assertIn("default-src 'none'",doc)
    def test_unknown_resource_and_database_status_are_not_zero_or_pass(self):
        doc=render({"owned":[{"id":ID,"status":"START_OF_UNKNOWN_PRIVATE_PAYLOAD","updated":None}],
                    "resources":{"worker":{"gpu_percent":-1,"ram_total_mib":True,"observed":None}}})
        self.assertIn("НЕИЗВЕСТНО",doc);self.assertIn("не измерено",doc)
        self.assertNotIn("START_OF_UNKNOWN_PRIVATE_PAYLOAD",doc)
        self.assertIn("CPU Windows, %</td><td>не измерено",doc)
        self.assertIn("GPU, %</td><td>не измерено",doc)
        self.assertIn("RAM всего, МиБ</td><td>не измерено",doc)
        self.assertIn("Реестр недоступен",render({"owned":None}))
    def test_where_and_projection_hide_non_owned_rows_without_writes(self):
        with tempfile.TemporaryDirectory() as td:
            state=Path(td).resolve()
            p=state/"registry.sqlite"
            c=sqlite3.connect(p)
            c.execute("CREATE TABLE jobs (id TEXT, key TEXT, spec_hash TEXT, status TEXT, updated REAL, result TEXT)")
            c.executemany("INSERT INTO jobs VALUES (?,?,?,?,?,?)",[
                (ID,KEY,HASH,"QUEUED",1700000000,"never read secret"),
                (OTHER,KEY,"e"*63+"f","PASS",1700000001,"other project"),
                (OTHER,KEY+"-private",HASH,"RUNNING",1700000002,"other project"),
            ])
            c.commit();c.close()
            before=p.read_bytes()
            self.assertEqual(load_owned(state,KEY,HASH),[{"id":ID,"status":"QUEUED","updated":1700000000.0}])
            self.assertEqual(p.read_bytes(),before)
            self.assertEqual(sorted(x.name for x in state.iterdir()),["registry.sqlite"])
            self.assertNotIn(OTHER,render({"owned":load_owned(state,KEY,HASH)}))
    def test_stale_observation_displays_capture_not_render_time(self):
        old=1797785300;now=old+301
        doc=render({"resources":{"worker":{"observed":old,"source":"LIVE","host":"SAMEDI","gpu_percent":0}}},now)
        self.assertIn(timestamp(old),doc)
        self.assertIn(timestamp(now),doc)
        self.assertIn("замер устарел",doc);self.assertIn("GPU, %</td><td>0",doc)
    @unittest.skipUnless(all((ROOT/"evidence"/n).is_file() for n in ("resources/live-readonly.json","analyzer/stage31-replay.json","recovery/stage31-checkpoint-replay.json","gateway-native/local-verification.json","gateway-native/typed-native-proof.json","gateway-native/stage4-mcp-result.txt")),
                         "historical dashboard snapshot excluded from portable distribution")
    def test_saved_local_artifacts_and_snapshot_evidence(self):
        model=collect(skip_registry=True)
        self.assertIsNone(model["owned"]);self.assertEqual(model["artifact"]["bytes"],27)
        out=render(model,1797785700)
        for part in ("RTX 5080 Laptop GPU","файл пересчитан","stage4-mcp-result.txt","1597cb9e",
                     "758c9cd3","41","20736","7f6c4b18","c1fade373cad"):
            self.assertIn(part,out)
        self.assertNotIn("/Users/",out)
    def test_synthetic_artifact_collect_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();spec=fixture()
            here=root/"evidence/gateway-native";here.mkdir(parents=True)
            artifact=here/spec["artifact"];artifact.write_bytes(b"BIONIC STAGE4 MCP PILOT OK\n")
            terminal=synthetic_pilot_terminal(TEST_TASK,artifact,spec)
            proof={"id":TEST_TASK,"key":spec["key"],"status":"PASS","result":terminal,"reverified":terminal["verification"]}
            (here/"local-verification.json").write_text(json.dumps(proof))
            model=collect(root,skip_registry=True)
            self.assertIsNone(model["owned"]);self.assertEqual(model["artifact"]["bytes"],27)
            out=render(model,1797785700)
            for part in ("файл пересчитан",spec["artifact"],spec["sha256"][:8]):self.assertIn(part,out)
            self.assertNotIn(str(root),out)
            artifact.write_bytes(b"corrupted")
            self.assertIsNone(collect(root,skip_registry=True)["artifact"])
if __name__=="__main__":
    unittest.main()
