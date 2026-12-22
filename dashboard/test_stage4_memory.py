import tempfile,unittest
from stage4_memory import Scope,ProjectMemory
class SharedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mem=ProjectMemory(self.tmp.name); self.s=Scope("ExampleCharacterA","r12","jaw")
    def put(self,cat,name,kind,payload,**kwargs):
        return self.mem.put(self.s,cat,name,kind,payload,refs=("qa/measurement-22",),**kwargs)
    def test_all_ten_types_portable_between_clients(self):
        rows={
          "project":{"goal":"new rig"}, "task":{"status":"waiting"},
          "decision":{"choice":"keep original","reason":"not accepted"},
          "tool":{"tool_id":"landmark","method":"read coordinates"},
          "error":{"code":"point-hidden","cause":"occlusion"},
          "success":{"method":"freeze camera","result":"same projection"},
          "artifact":{"relative_path":"qa/r12.json","sha256":"e"*64},
          "checkpoint":{"state":"WAIT","next_step":"compare landmarks"},
          "model":{"model_id":"tested-model","capability":"shell","result":"PASS","mode":"OFFLINE","successes":2,"trials":2},
          "resource":{"host":"samedi","metric":"vram","value":12.5,"unit":"GiB","observed_at":"sample-103"}}
        for c,p in rows.items(): self.put(c,"sample","fact",p)
        other=ProjectMemory(self.tmp.name)
        self.assertEqual({r["category"] for r in other.recall(self.s,limit=10)},set(rows))
    def test_isolation_and_no_cross_project_fallback(self):
        self.put("task","a","fact",{"status":"open"})
        for scope in (Scope("ExampleCharacterB","r12","jaw"),Scope("ExampleCharacterA","r11","jaw"),Scope("ExampleCharacterA","r12"),Scope("ExampleCharacterA","r12","nose")):
            self.assertEqual(self.mem.recall(scope),[])
    def test_hypothesis_separate_from_approval(self):
        self.mem.put(self.s,"decision","angle","hypothesis",{"choice":"guess","reason":"occlusion"})
        self.assertEqual(self.mem.recall(self.s),[])
        self.put("decision","angle","approved",{"choice":"skip","reason":"no stable measurement"})
        self.assertEqual([r["kind"] for r in self.mem.recall(self.s)],["approved"])
        self.assertEqual(self.mem.recall(self.s,kinds=("hypothesis",))[0]["payload"]["choice"],"guess")
    def test_checkpoint_new_session_cas(self):
        self.put("checkpoint","last","fact",{"state":"WAIT","next_step":"fix evidence"})
        self.assertRaisesRegex(ValueError,"conflict",self.put,"checkpoint","last","fact",{"state":"DONE","next_step":"check"})
        self.put("checkpoint","last","fact",{"state":"READY","next_step":"render"},expected=1)
        self.assertEqual(ProjectMemory(self.tmp.name).get(self.s,"checkpoint","last","fact")["revision"],2)
        self.assertEqual(len(self.mem.recall(self.s,categories=("checkpoint",))),1)
    def test_invalid_or_secret_data(self):
        for cat,p in [("task",{"status":"ok","raw_chat":"do not persist"}),
                ("error",{"code":"x","cause":"password=qwerty12345"}),
                ("artifact",{"relative_path":"../asset","sha256":"b"*64}),
                ("model",{"capability":"tool","model_id":"foo","mode":"LIVE","result":"PASS","successes":2,"trials":1})]:
            with self.assertRaises(ValueError):self.put(cat,"sample","fact",p)
        with self.assertRaises(ValueError):self.mem.put(self.s,"task","a","fact",{"status":"ok"})
        with self.assertRaises(ValueError):self.mem.recall(self.s,limit=1000)
    def test_corruption_rejected(self):
        self.put("artifact","mesh","fact",{"relative_path":"qa/mesh.glb","sha256":"c"*64})
        with self.mem.store.conn() as c:
            c.execute("update records set body='{}'");c.commit()
        self.assertRaisesRegex(ValueError,"integrity",self.mem.recall,self.s)
