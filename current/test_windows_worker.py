from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

import windows_worker as ww

CSV = b"label,value\r\nalpha,2\r\nbeta,-7\r\ngamma,5\r\nzero,0\r\n"
TXT = b"  First  synthetic\r\n\r\n  second\t line \r"
TEXT_OUT = b"First synthetic\nsecond line\n"
SUM = b'{"count":4,"sum":0}\n'
POS = b'{"count":2,"sum":7}\n'


def spec(name, payload):
    return {"name": name, "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.tem = tempfile.TemporaryDirectory()
        self.addCleanup(self.tem.cleanup)
        self.root = Path(self.tem.name).resolve()
        self.f = self.root / "worker-fixture"
        self.f.mkdir()
        (self.f / "inputs").mkdir()
        (self.f / "jobs").mkdir()
        (self.f / "inputs/notes.txt").write_bytes(TXT)
        (self.f / "inputs/numbers.csv").write_bytes(CSV)
        self.worker = ww.Worker(self.f)

    def card(self, kind="csv.sum_positive", data=None, out=None):
        ins, outs = ww.OPERATIONS[kind]
        native = TXT if ins == "notes.txt" else CSV
        target = {"csv.sum_positive": POS, "csv.sum": SUM, "text.normalize": TEXT_OUT}[kind]
        return {"schema": ww.JOB, "task_id": str(uuid4()), "execution_host": "samedi",
                "operation": kind, "input": spec(ins, native if data is None else data),
                "output": spec(outs, target if out is None else out)}

    def job(self, card):
        return self.f / "jobs" / card["task_id"]

    def reconcile(self, card):
        return self.worker.reconcile(card["task_id"], ww.fingerprint(card))

    def test_fixed_typed_operations_and_verified_replay(self):
        for op, out in (("text.normalize", TEXT_OUT), ("csv.sum", SUM), ("csv.sum_positive", POS)):
            with self.subTest(op=op):
                c = self.card(op)
                r = self.worker.run(c)
                self.assertEqual(r["status"], "COMPLETED")
                self.assertFalse(r["replayed"])
                self.assertEqual(r["fingerprint"], ww.fingerprint(c))
                a = self.job(c) / r["artifact"]["name"]
                self.assertEqual(a.read_bytes(), out)
                self.assertEqual(self.reconcile(c), r)
                with patch.object(ww, "_execute", side_effect=AssertionError("must not execute again")):
                    rr = self.worker.run(c)
                self.assertEqual(rr, {**r, "replayed": True})
                self.assertEqual(a.read_bytes(), out)

    def test_idempotency_conflict_changes_nothing(self):
        c = self.card()
        self.worker.run(c)
        j = self.job(c)
        prev = {f.name:(f.read_bytes(), f.stat().st_mtime_ns) for f in j.iterdir()}
        twin = self.card("csv.sum")
        twin["task_id"] = c["task_id"]
        with patch.object(ww, "_execute", side_effect=AssertionError("conflict executed")):
            r = self.worker.run(twin)
        self.assertEqual((r["status"], r["reason"]), ("BLOCKED", "IDEMPOTENCY_CONFLICT"))
        self.assertEqual(prev, {f.name:(f.read_bytes(), f.stat().st_mtime_ns) for f in j.iterdir()})

    def test_ownership_lock_concurrent_run_is_read_only(self):
        c = self.card()
        entered, release = threading.Event(), threading.Event()
        real = ww._execute
        final = []
        def block(*args):
            entered.set()
            if not release.wait(5):
                raise AssertionError("test timed out")
            return real(*args)
        with patch.object(ww, "_execute", side_effect=block) as mock:
            t = threading.Thread(target=lambda:final.append(self.worker.run(c)))
            t.start()
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(self.worker.run(c)["status"], "RUNNING")
                self.assertEqual(self.reconcile(c)["status"], "RUNNING")
                self.assertEqual(mock.call_count, 1)
            finally:
                release.set()
                t.join(5)
        self.assertFalse(t.is_alive())
        self.assertEqual(final[0]["status"], "COMPLETED")

    def test_fault_after_artifact_never_reexecutes_or_self_seals(self):
        c = self.card()
        real = ww._atomic
        class CutPower(Exception):
            pass
        def fail_only_receipt(path, data):
            if path.name == "receipt.json":
                raise CutPower()
            real(path, data)
        with patch.object(ww, "_atomic", side_effect=fail_only_receipt):
            with self.assertRaises(CutPower):
                self.worker.run(c)
        j = self.job(c)
        self.assertEqual((j / "report.json").read_bytes(), POS)
        self.assertFalse((j / "receipt.json").exists())
        with patch.object(ww, "_execute", side_effect=AssertionError("retry re-executed")):
            for r in (self.reconcile(c), self.worker.run(c)):
                self.assertEqual((r["status"], r["reason"]),
                                 ("AWAIT_RECONCILE", "INTERRUPTED_NO_TERMINAL_RECEIPT"))
        self.assertFalse((j / "receipt.json").exists())

    def test_claim_without_intent_is_not_recreated(self):
        c = self.card()
        self.job(c).mkdir()
        self.assertEqual(self.worker.run(c)["reason"], "CLAIM_WITHOUT_INTENT")
        self.assertEqual(list(self.job(c).iterdir()), [])

    def test_lost_terminal_response_reconcile_and_artifact_tampering(self):
        c = self.card()
        self.worker.run(c)
        with patch.object(ww, "_execute", side_effect=AssertionError("reconcile executed")):
            self.assertEqual(self.reconcile(c)["status"], "COMPLETED")
        (self.job(c) / "report.json").write_bytes(b"corrupt")
        self.assertEqual(self.reconcile(c)["reason"], "ARTIFACT_CHANGED")
        self.assertEqual(self.worker.run(c)["reason"], "ARTIFACT_CHANGED")

    def test_receipt_missing_corrupt_or_swapped_fail_closed(self):
        c = self.card()
        self.worker.run(c)
        j = self.job(c)
        rs = j / "receipt.json"
        orig = rs.read_bytes()
        rs.write_bytes(orig.replace(b"COMPLETED", b"SOMETHING"))
        self.assertEqual(self.reconcile(c)["reason"], "CORRUPT_RECEIPT")
        rs.unlink()
        self.assertEqual(self.reconcile(c)["reason"], "INTERRUPTED_NO_TERMINAL_RECEIPT")

    def test_input_sha_mismatch_and_output_mismatch_terminal_failure(self):
        for c, reason in ((self.card(data=b"label,value\nx,99\n"), "INPUT_CONTRACT_MISMATCH"),
                          (self.card(out=b'{"count":22,"sum":17}\n'), "OUTPUT_CONTRACT_MISMATCH")):
            r = self.worker.run(c)
            self.assertEqual((r["status"], r["reason"], r["artifact"]), ("FAILED", reason, None))
            self.assertFalse((self.job(c) / "report.json").exists())
            self.assertEqual(self.reconcile(c), r)
            self.assertTrue(self.worker.run(c)["replayed"])

    def test_no_positive_rows_is_empty_aggregation(self):
        csvdata = b"label,value\none,-1\ntwo,0\n"
        (self.f / "inputs/numbers.csv").write_bytes(csvdata)
        c = self.card(data=csvdata, out=b'{"count":0,"sum":0}\n')
        self.assertEqual(self.worker.run(c)["status"], "COMPLETED")

    def test_reject_arbitrary_card_paths_and_commands_before_claim(self):
        c = self.card()
        variants = [dict(c, command="extract unrelated data"), dict(c, operation="not-allowed"),
                    dict(c, task_id="../outside"), dict(c, execution_host="mac"),
                    dict(c, input=dict(c["input"],name="../numbers.csv")),
                    dict(c, output=dict(c["output"],name="report.json:stream")),
                    dict(c, input=dict(c["input"],bytes=4097)),
                    dict(c, output=dict(c["output"],bytes=True)), dict(c, operation=[])]
        for spec in variants:
            self.assertEqual(self.worker.run(spec)["status"], "BLOCKED")
        self.assertEqual(list((self.f/"jobs").iterdir()), [])

    def test_invalid_fixtures_are_logged_without_contents(self):
        for b in (b"label,value\nnegative,08\n", b"Label,value\none,1\n",
                  b"label,value\none,1\none,2\n", b"label,value\none,1000001\n",
                  b'label,value\none,=SUM(1)\n', b"label,value\nx,\x00\n",
                  b"label,value\n"+b"".join(f"a{i},1\n".encode() for i in range(65))):
            (self.f / "inputs/numbers.csv").write_bytes(b)
            c = self.card(data=b)
            got = self.worker.run(c)
            self.assertEqual(got["status"], "FAILED")
            self.assertIn(got["reason"], {"INVALID_CSV", "INVALID_FIXTURE_ENCODING"})
            self.assertEqual(set(p.name for p in self.job(c).iterdir()), {"intent.json","receipt.json","lease"})
            self.assertEqual(self.reconcile(c)["reason"], got["reason"])

    def test_unknown_reconcile_does_not_create_state(self):
        c = self.card()
        self.assertEqual(self.reconcile(c)["status"], "UNKNOWN")
        self.assertEqual(list((self.f / "jobs").iterdir()), [])

    def test_symlink_read_denied(self):
        p = self.f / "inputs/numbers.csv"
        p.unlink()
        target = self.root/"outside"
        target.write_bytes(CSV)
        try:
            p.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unsupported for this account")
        c = self.card()
        self.assertEqual(self.worker.run(c)["reason"], "UNSAFE_PATH")
        self.assertEqual(target.read_bytes(), CSV)
        self.assertFalse((self.job(c) / "receipt.json").exists())

    def test_hardlinked_file_denied(self):
        p = self.f / "inputs/numbers.csv"
        p.unlink()
        target = self.root / "outside"
        target.write_bytes(CSV)
        try:
            os.link(target, p)
        except OSError:
            self.skipTest("hardlinks unsupported for this account")
        self.assertEqual(self.worker.run(self.card())["reason"], "UNSAFE_PATH")

    def test_cli_one_json_result_no_internal_path(self):
        script = self.root / "windows_worker.py"
        shutil.copyfile(ww.__file__, script)
        c = self.card()
        def execute(mode, raw):
            p = subprocess.run([sys.executable, str(script), mode], input=raw,
                               capture_output=True, check=False, timeout=5)
            self.assertEqual(p.stderr, b"")
            self.assertEqual(len(p.stdout.splitlines()), 1)
            self.assertNotIn(str(self.root).encode(), p.stdout)
            return p.returncode, json.loads(p.stdout)
        rc, data = execute("run", ww.canonical(c))
        self.assertEqual((rc,data["status"]), (0,"COMPLETED"))
        q = {"schema":ww.RECONCILE,"task_id":c["task_id"],"fingerprint":ww.fingerprint(c)}
        self.assertEqual(execute("reconcile", ww.canonical(q)), (0,data))
        self.assertEqual(execute("run", b'{"x":1,"x":2}')[1]["reason"], "INVALID_JSON")
        self.assertEqual(execute("run", b'{"x":NaN}')[1]["reason"], "INVALID_JSON")
        self.assertEqual(execute("run", b" "*8193)[1]["reason"], "REQUEST_TOO_LARGE")


if __name__ == "__main__":
    unittest.main()
