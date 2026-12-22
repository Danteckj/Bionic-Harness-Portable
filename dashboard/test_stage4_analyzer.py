import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from stage4_analyzer import analyze, adapt_stage31, lines
from synthetic_test_fixtures import write_stage31_synthetic
BASE=Path(__file__).resolve().parent
def events(*data):
    return [dict(seq=n,task="ta",**r) for n,r in enumerate(data,1)]
def ev(t,**fields):
    return dict(type=t,**fields)
def scores(evs):
    return {k:v["value"] for k,v in analyze(evs,"MOCK")["metrics"].items()}
H="b"*64
G="c"*64
class SessionAnalyzerTests(unittest.TestCase):
    def test_fixture_metrics(self):
        path=BASE/"fixtures/analyzer-synthetic.jsonl"
        rows=lines(path);report=analyze(rows,"MOCK")
        for k,w in dict(time_to_first_artifact_ms=110,tool_success_rate=0.5,duplicate_calls=1,context_waste=.2,
                        recovery_count=1,task_completion_rate=1,verification_rate=1,tokens_per_artifact=110,
                        gpu_usage_pct=47,vram_peak_mib=350,model_latency_ms=25,idle_time_ms=12,
                        permission_wait_ms=20,turn_wall_ms=109).items():
            m=report["metrics"][k]
            self.assertEqual(m["value"],w,k); self.assertGreater(m["denominator"],0,k);self.assertTrue(m["evidence"],k)
        self.assertTrue(report["recommendations"])
        self.assertTrue(all(r["mode"]=="PROPOSAL_ONLY" and r["version"] for r in report["recommendations"]))
    def test_no_samples_not_zero(self):
        r=scores(events(ev("task.started",ms=0)))
        self.assertIsNone(r["duplicate_calls"]);self.assertIsNone(r["gpu_usage_pct"])
        self.assertIsNone(r["tokens_per_artifact"]); self.assertIsNone(r["idle_time_ms"]);self.assertIsNone(r["recovery_count"])
    def test_observed_zero(self):
        rows=events(ev("task.started",ms=0),ev("gpu.sample",device="gpu1",gpu_pct=0,vram_mib=0),ev("context.sample",id="c",loaded_tokens=15,reloaded_tokens=0))
        v=scores(rows);self.assertEqual(v["gpu_usage_pct"],0);self.assertEqual(v["context_waste"],0)
    def test_untyped_command_text_is_rejected(self):
        for key in ("text","reasoning","arguments","password","stdout"):
            rows=events(ev("task.started",ms=0),ev("tool.result",id="c",ok=True,**{key:"fake"}))
            with self.assertRaises(ValueError):analyze(rows,"MOCK")
    def test_refuse_payload_malformed_counts_and_clocks(self):
        for bad in (ev("gpu.sample",device="gpu",gpu_pct=101),ev("gpu.sample",device="gpu",gpu_pct=float("nan")),
                    ev("usage.turn",id="t",input_tokens=True,output_tokens=2),ev("task.finished",ok=1),
                    ev("permission.started",ms=7,id="p"),ev("tool.started",id="invalid id"),
                    ev("context.sample",id="q",loaded_tokens=1,reloaded_tokens=2)):
            with self.assertRaises(ValueError):analyze(events(ev("task.started",ms=10),bad),"MOCK")
    def test_orphan_or_repeated_results_not_success(self):
        a,b,c=ev("task.started",ms=0),ev("tool.started",id="c"),ev("tool.result",id="c",ok=True)
        for series in [(a,c),(a,b,c,c),(a,c,b)]:
            with self.assertRaises(ValueError):analyze(events(*series),"MOCK")
    def test_command_no_result_not_passing(self):
        r=analyze(events(ev("task.started",ms=0),ev("tool.started",id="r")),"MOCK")
        self.assertIsNone(r["metrics"]["tool_success_rate"]["value"])
        self.assertEqual(r["coverage"]["tool_calls_requested"],1)
    def test_confirmed_work_resets_duplicates(self):
        rows=events(ev("task.started",ms=0),ev("tool.started",id="a",fingerprint=H,conditions=G),
                    ev("progress.verified"),ev("tool.started",id="b",fingerprint=H,conditions=G))
        self.assertEqual(scores(rows)["duplicate_calls"],0)
    def test_incomplete_permission_intervals_never_guessed(self):
        rows=events(ev("task.started",ms=0),ev("permission.started",id="1",ms=10),ev("permission.finished",id="1",ms=15),
                    ev("permission.started",id="2",ms=25))
        self.assertIsNone(scores(rows)["permission_wait_ms"])
    def test_ttfa_does_not_use_later_artifact_if_first_unknown(self):
        rows=events(ev("task.started",ms=0),ev("artifact.claimed",id="a"),ev("artifact.verified",id="a",ok=True),
                    ev("artifact.created",id="b",ms=100),ev("artifact.claimed",id="b"),ev("artifact.verified",id="b",ok=True))
        self.assertIsNone(scores(rows)["time_to_first_artifact_ms"])
    def test_partial_usage_or_no_verified_artifact(self):
        rows=events(ev("task.started",ms=0),ev("artifact.claimed",id="a"),ev("artifact.verified",id="a",ok=True),
                    ev("usage.turn",id="t",input_tokens=5,output_tokens=0))
        self.assertIsNone(scores(rows)["tokens_per_artifact"]);rows.append(dict(seq=5,task="ta",type="usage.complete"))
        self.assertEqual(scores(rows)["tokens_per_artifact"],5)
        rows+= [dict(task="tb",seq=6,type="task.started",ms=0),dict(task="tb",seq=7,type="usage.turn",id="t",input_tokens=4,output_tokens=0),
                dict(task="tb",seq=8,type="usage.complete"),dict(task="tb",seq=9,type="task.finished",ok=False)]
        self.assertEqual(scores(rows)["tokens_per_artifact"],9)
    @unittest.skipUnless(all((BASE/"evidence/tool-calling"/n).is_file() for n in ("live-events.jsonl","live-verify.json","live-artifact.txt")),
                         "historical LIVE replay evidence excluded from portable distribution")
    def test_stage31_replay_and_intermediate_error(self):
        rows,proof=adapt_stage31(BASE/"evidence/tool-calling")
        r=analyze(rows,"LIVE_ARCHIVE_REPLAY",proof);v={k:m["value"] for k,m in r["metrics"].items()}
        self.assertEqual(v["tokens_per_artifact"],41393);self.assertEqual(v["tool_success_rate"],1)
        self.assertEqual(v["turn_wall_ms"],7719);self.assertEqual(r["error_counts"],{"CLI_ERROR":1})
        for unknown in ("model_latency_ms","time_to_first_artifact_ms","gpu_usage_pct","duplicate_calls"):
            self.assertIsNone(v[unknown])
    def test_synthetic_adapter_metrics_and_tamper(self):
        # Fabricated archive-shaped input, analyzed as MOCK, not a live replay.
        with tempfile.TemporaryDirectory() as d:
            dst=Path(d)
            write_stage31_synthetic(dst)
            rows,proof=adapt_stage31(dst)
            r=analyze(rows,"MOCK",proof);v={k:m["value"] for k,m in r["metrics"].items()}
            self.assertEqual(v["tokens_per_artifact"],100)
            self.assertEqual(v["tool_success_rate"],1)
            self.assertEqual(v["turn_wall_ms"],100)
            self.assertEqual(r["error_counts"],{"CLI_ERROR":1})
            for unknown in ("model_latency_ms","time_to_first_artifact_ms","gpu_usage_pct","duplicate_calls"):
                self.assertIsNone(v[unknown])
            for k in ("artifact","thread","end","rawfield"):
                write_stage31_synthetic(dst)
                path=dst/"live-events.jsonl"
                if k=="artifact":(dst/"live-artifact.txt").write_text("wrong")
                else:
                    vals=lines(path)
                    if k=="thread":vals[0]["thread_id"]="other"
                    elif k=="rawfield":vals[-1]["stdout"]="unwanted"
                    else: vals[-1]["type"]="turn.started"
                    path.write_text("\n".join(json.dumps(v) for v in vals))
                with self.assertRaises(ValueError):adapt_stage31(dst)
    def test_jsonl_duplicate_keys_or_unapproved_format(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"events.jsonl";p.write_text('{"seq":1,"seq":1}')
            with self.assertRaises(ValueError):lines(p)
            p=Path(d)/"sessions.sqlite";p.write_bytes(b"SQLite format 3")
            with self.assertRaises(ValueError):lines(p)
if __name__=="__main__":
    unittest.main()
