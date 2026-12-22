#!/usr/bin/env python3
"""Stage 5.2 bounded synthetic fixture worker. No subprocess, network or model."""
from __future__ import annotations

import csv
import errno
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
from uuid import UUID

JOB = "stage52.worker.job/v1"
RECONCILE = "stage52.worker.reconcile/v1"
INTENT = "stage52.worker.intent/v1"
RECEIPT = "stage52.worker.receipt/v1"
MAX_REQUEST = 8192
MAX_DATA = 4096
MAX_STATE = 8192
MAX_ROWS = 64
OPERATIONS = {
    "text.normalize": ("notes.txt", "normalized.txt"),
    "csv.sum": ("numbers.csv", "report.json"),
    "csv.sum_positive": ("numbers.csv", "report.json"),
}
HEX = re.compile(r"[a-f0-9]{64}\Z")
LABEL = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
INTEGER = re.compile(r"-?(?:0|[1-9][0-9]{0,6})\Z")
PRINTABLE = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]*\Z")
FAILURES = {
    "INPUT_MISSING", "INPUT_CONTRACT_MISMATCH", "INVALID_FIXTURE_ENCODING",
    "EMPTY_NORMALIZED_TEXT", "INVALID_CSV", "OUTPUT_CONTRACT_MISMATCH",
}


class Denied(Exception):
    pass


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(card):
    return _sha(canonical(card))


def _digest_ok(v):
    return type(v) is str and bool(HEX.fullmatch(v))


def _id_ok(v):
    try:
        return type(v) is str and UUID(v).version == 4 and str(UUID(v)) == v
    except ValueError:
        return False


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Denied("INVALID_JSON")
        result[key] = value
    return result


def _constant(_):
    raise Denied("INVALID_JSON")


def parse(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise Denied("INVALID_JSON") from None


def _file_contract(obj, name):
    return (
        type(obj) is dict and set(obj) == {"name", "sha256", "bytes"}
        and obj["name"] == name and _digest_ok(obj["sha256"])
        and type(obj["bytes"]) is int and 0 < obj["bytes"] <= MAX_DATA
    )


def validate(card):
    keys = {"schema", "task_id", "execution_host", "operation", "input", "output"}
    if (type(card) is not dict or set(card) != keys or card["schema"] != JOB
            or card["execution_host"] != "samedi" or not _id_ok(card["task_id"])):
        raise Denied("INVALID_JOB_CARD")
    op = card["operation"]
    if type(op) is not str or op not in OPERATIONS:
        raise Denied("OPERATION_NOT_ALLOWED")
    names = OPERATIONS[op]
    if not (_file_contract(card["input"], names[0]) and _file_contract(card["output"], names[1])):
        raise Denied("INVALID_FILE_CONTRACT")
    return card


def _digest_matches(data, spec):
    return len(data) == spec["bytes"] and _sha(data) == spec["sha256"]


def _reply(status, task_id=None, fp=None, *, reason=None, artifact=None, replayed=False):
    return {"status": status, "task_id": task_id, "fingerprint": fp,
            "reason": reason, "artifact": artifact, "replayed": replayed}


def _linked(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def _pathstat(path):
    s = path.lstat()
    if _linked(s):
        raise Denied("UNSAFE_PATH")
    return s


def _directory(path):
    s = _pathstat(path)
    if not stat.S_ISDIR(s.st_mode):
        raise Denied("UNSAFE_PATH")
    return s


def _same(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) and not _linked(b)


def _regular(st):
    return stat.S_ISREG(st.st_mode) and not _linked(st) and st.st_nlink == 1


def _open_existing(path, flags=os.O_RDONLY):
    first = _pathstat(path)
    if not _regular(first):
        raise Denied("UNSAFE_PATH")
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    try:
        if not (_regular(os.fstat(fd)) and _same(first, os.fstat(fd)) and _same(first, _pathstat(path))):
            raise Denied("UNSAFE_PATH")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read(path, limit):
    fd = _open_existing(path)
    with os.fdopen(fd, "rb") as f:
        if os.fstat(f.fileno()).st_size > limit:
            raise Denied("FILE_TOO_LARGE")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise Denied("FILE_TOO_LARGE")
    return data


def _sync_directory(path):
    # Windows has no portable directory fsync. Files are flushed before replace;
    # caller must not auto-dispatch on ambiguous transport or machine failure.
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _atomic(path, data):
    tmp = path.with_name("." + path.name + ".pending")
    try:
        _pathstat(path)
    except FileNotFoundError:
        pass
    else:
        raise Denied("UNEXPECTED_EXISTING_JOB_FILE")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    # The per-job directory is private and the caller holds its lease.
    os.replace(tmp, path)
    _sync_directory(path.parent)


@contextmanager
def _lease_file(path, *, writer=False):
    fd = _open_existing(path, os.O_RDWR)
    locked = False
    try:
        if os.fstat(fd).st_size != 1:
            raise Denied("INVALID_LEASE")
        if os.name == "nt":
            import msvcrt
            try:
                msvcrt.locking(fd, msvcrt.LK_LOCK if writer else msvcrt.LK_NBLCK, 1)
                locked = True
            except OSError as err:
                if writer or (err.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK)
                              and getattr(err, "winerror", None) != 33):
                    raise
        else:
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if writer else fcntl.LOCK_NB))
                locked = True
            except BlockingIOError:
                if writer:
                    raise
        yield locked
    finally:
        try:
            if locked:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _execute(operation, data):
    if not PRINTABLE.fullmatch(data):
        raise Denied("INVALID_FIXTURE_ENCODING")
    text = data.decode("ascii")
    if operation == "text.normalize":
        lines = []
        for line in text.splitlines():
            norm = " ".join(line.split())
            if norm:
                lines.append(norm)
        if not lines:
            raise Denied("EMPTY_NORMALIZED_TEXT")
        return ("\n".join(lines) + "\n").encode("ascii")
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except csv.Error:
        raise Denied("INVALID_CSV") from None
    if not (2 <= len(rows) <= MAX_ROWS + 1 and rows[0] == ["label", "value"]):
        raise Denied("INVALID_CSV")
    seen = set()
    values = []
    for row in rows[1:]:
        if (len(row) != 2 or not LABEL.fullmatch(row[0]) or row[0] in seen
                or not INTEGER.fullmatch(row[1]) or abs(int(row[1])) > 1_000_000):
            raise Denied("INVALID_CSV")
        seen.add(row[0])
        value = int(row[1])
        if operation != "csv.sum_positive" or value > 0:
            values.append(value)
    return canonical({"count": len(values), "sum": sum(values)}) + b"\n"


class Worker:
    """Bound to the coordinator-provisioned fixture; no execution path in cards."""
    def __init__(self, path):
        self.base = Path(path).absolute()
        self.inputs = self.base / "inputs"
        self.jobs = self.base / "jobs"

    def _directories(self):
        for p in reversed((self.base, *self.base.parents)):
            _directory(p)
        for p in (self.base, self.inputs, self.jobs):
            s = _directory(p)
            if os.name != "nt" and (s.st_uid != os.geteuid() or s.st_mode & 0o022):
                raise Denied("INSECURE_FIXTURE_PERMISSIONS")

    def _intent(self, job, ident):
        raw = parse(_read(job / "intent.json", MAX_STATE))
        if (type(raw) is not dict or set(raw) != {"schema", "card", "fingerprint"}
                or raw["schema"] != INTENT):
            raise Denied("CORRUPT_INTENT")
        card = validate(raw["card"])
        if card["task_id"] != ident or raw["fingerprint"] != fingerprint(card):
            raise Denied("CORRUPT_INTENT")
        return card, raw["fingerprint"]

    def _receipt(self, job, card, fp, replayed):
        st = parse(_read(job / "receipt.json", MAX_STATE))
        if (type(st) is not dict or set(st) != {"schema", "task_id", "fingerprint", "status", "reason", "artifact"}
                or st["schema"] != RECEIPT or st["task_id"] != card["task_id"] or st["fingerprint"] != fp):
            raise Denied("CORRUPT_RECEIPT")
        if st["status"] == "COMPLETED" and st["reason"] is None and st["artifact"] == card["output"]:
            try:
                current = _read(job / card["output"]["name"], MAX_DATA)
            except (OSError, Denied):
                raise Denied("ARTIFACT_CHANGED") from None
            if not _digest_matches(current, card["output"]):
                raise Denied("ARTIFACT_CHANGED")
        elif not (st["status"] == "FAILED" and type(st["reason"]) is str and
                  st["reason"] in FAILURES and st["artifact"] is None):
            raise Denied("CORRUPT_RECEIPT")
        return _reply(st["status"], card["task_id"], fp, reason=st["reason"], artifact=st["artifact"], replayed=replayed)

    def reconcile(self, ident, fp, *, replayed=False):
        if not _id_ok(ident) or not _digest_ok(fp):
            return _reply("BLOCKED", reason="INVALID_RECONCILE_CARD")
        try:
            self._directories()
            job = self.jobs / ident
            try:
                _directory(job)
            except FileNotFoundError:
                return _reply("UNKNOWN", ident, fp, reason="NO_JOB_RECORD")
            try:
                card, bound = self._intent(job, ident)
            except FileNotFoundError:
                return _reply("AWAIT_RECONCILE", ident, fp, reason="CLAIM_WITHOUT_INTENT")
            if bound != fp:
                return _reply("BLOCKED", ident, fp, reason="IDEMPOTENCY_CONFLICT")
            try:
                return self._receipt(job, card, fp, replayed)
            except FileNotFoundError:
                pass
            try:
                with _lease_file(job / "lease") as available:
                    if not available:
                        return _reply("RUNNING", ident, fp, reason="LEASE_HELD")
                    try:
                        return self._receipt(job, card, fp, replayed)
                    except FileNotFoundError:
                        return _reply("AWAIT_RECONCILE", ident, fp, reason="INTERRUPTED_NO_TERMINAL_RECEIPT")
            except FileNotFoundError:
                return _reply("AWAIT_RECONCILE", ident, fp, reason="MISSING_LEASE")
        except Denied as e:
            return _reply("BLOCKED", ident, fp, reason=str(e))
        except OSError:
            return _reply("BLOCKED", ident, fp, reason="STATE_READ_FAILED")

    def run(self, card):
        try:
            validate(card)
        except Denied as e:
            return _reply("BLOCKED", reason=str(e))
        ident, fp = card["task_id"], fingerprint(card)
        claimed = False
        try:
            self._directories()
            job = self.jobs / ident
            try:
                job.mkdir(mode=0o700)
            except FileExistsError:
                return self.reconcile(ident, fp, replayed=True)
            claimed = True
            _sync_directory(self.jobs)
            _atomic(job / "lease", b"1")
            with _lease_file(job / "lease", writer=True) as owned:
                if not owned:
                    raise Denied("LEASE_NOT_ACQUIRED")
                _atomic(job / "intent.json", canonical({"schema": INTENT, "card": card, "fingerprint": fp}) + b"\n")
                why = None
                try:
                    try:
                        source = _read(self.inputs / card["input"]["name"], MAX_DATA)
                    except FileNotFoundError:
                        raise Denied("INPUT_MISSING") from None
                    if not _digest_matches(source, card["input"]):
                        raise Denied("INPUT_CONTRACT_MISMATCH")
                    out = _execute(card["operation"], source)
                    if len(out) > MAX_DATA or not _digest_matches(out, card["output"]):
                        raise Denied("OUTPUT_CONTRACT_MISMATCH")
                except Denied as e:
                    if str(e) not in FAILURES:
                        raise
                    why = str(e)
                if why is None:
                    _atomic(job / card["output"]["name"], out)
                _atomic(job / "receipt.json", canonical({"schema": RECEIPT, "task_id": ident, "fingerprint": fp,
                    "status": "FAILED" if why else "COMPLETED", "reason": why,
                    "artifact": None if why else card["output"]}) + b"\n")
                return self._receipt(job, card, fp, False)
        except Denied as e:
            return _reply("AWAIT_RECONCILE" if claimed else "BLOCKED", ident, fp, reason=str(e))
        except OSError:
            return _reply("AWAIT_RECONCILE" if claimed else "BLOCKED", ident, fp, reason="STATE_IO_FAILED")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv not in (["run"], ["reconcile"]):
        result = _reply("BLOCKED", reason="INVALID_CLI_MODE")
    else:
        try:
            raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
            if len(raw) > MAX_REQUEST:
                raise Denied("REQUEST_TOO_LARGE")
            card = parse(raw)
            worker = Worker(Path(__file__).absolute().parent / "worker-fixture")
            if argv == ["run"]:
                result = worker.run(card)
            else:
                if type(card) is not dict or set(card) != {"schema", "task_id", "fingerprint"} or card["schema"] != RECONCILE:
                    raise Denied("INVALID_RECONCILE_CARD")
                result = worker.reconcile(card["task_id"], card["fingerprint"])
        except Denied as e:
            result = _reply("BLOCKED", reason=str(e))
    print(canonical(result).decode("ascii"), flush=True)
    return {"COMPLETED": 0, "FAILED": 4, "RUNNING": 5, "AWAIT_RECONCILE": 5, "UNKNOWN": 6}.get(result["status"], 3)


if __name__ == "__main__":
    sys.exit(main())
