"""Read-only projection of an owned Project Supervisor snapshot (v3.2).

Producer: Dot / current harness, atomic UTF-8 JSON at
  evidence/supervisor/progress.json (64 KiB maximum).
Schema: harness.progress.v1. ``source`` must be LIVE or OFFLINE and
``observed_at`` an epoch timestamp in seconds. Other keys are optional:
  task_id, executor, session_id, last_useful_at, last_useful_kind,
  context: estimated_tokens, engine_tokens, window_tokens;
  generation: tokens_per_second, state;
  activity: pending_tools, matching_errors_since_progress;
  changed_files: list of project-relative paths;
  tests: list of {id,status,exit_code}; resources: RAM/VRAM total/free MiB;
  connection: mac_bionic, samedi, lm_link; blocker_code.
Counts must be actual observations: null means unmeasured, [] explicitly empty.
``matching_errors_since_progress`` means repeated *matching* failures since the
last independently confirmed useful action, not merely a long delay. The
producer must bind all activity fields and context to the same session ID.
Do not put prompts, reasoning, credentials, command text or arbitrary errors in
this record. Unknown keys never reach HTML. No process, network or DB access.
"""
from pathlib import PurePosixPath
import math
import re
import time
import uuid

SCHEMA = 'harness.progress.v1'
RELATIVE = ('evidence', 'supervisor', 'progress.json')
MAX_BYTES = 65536
TTL = 60                   # two proposed 30-second observations
MAX_ITEMS = 30
UNKNOWN = 'не измерено'
SOURCES = {'LIVE', 'OFFLINE'}
GENERATION = {'PROCESSING_PROMPT', 'GENERATING', 'IDLE', 'UNKNOWN'}
CONNECTION = {'CONNECTED', 'DISCONNECTED', 'UNKNOWN'}
USEFUL = {'TOOL_RESULT', 'CODE_CHANGE', 'TEST_RESULT', 'ARTIFACT'}
TEST_STATUS = {'PASS', 'FAIL', 'SKIP', 'NOT_RUN'}
EXECUTORS = {'Bionic Mac', 'Bionic SAMEDI', 'Bionic', 'Codex', 'Dot',
             'Blender', 'ComfyUI', 'mac_agent', 'samedi_agent', 'codex',
             'local_model', 'comfyui', 'blender', 'dot'}
SENSITIVE = re.compile(r'(?i)(?:^|[/._-])(?:\.?(?:env|credentials?|secrets?|tokens?|passwords?|ssh|git)|id_rsa|id_ed25519)(?:$|[/._-])')
KEY = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/\[\]()-]{0,119}\Z')
CODE = re.compile(r'[A-Z][A-Z0-9_]{0,79}\Z')


def _get(obj, key):
    return obj.get(key) if type(obj) is dict else None


def _num(v, high=2**53, low=0):
    return v if type(v) in (int, float) and math.isfinite(v) and low <= v <= high else None


def _count(v, high=2**53):
    return v if type(v) is int and 0 <= v <= high else None


def _time(v):
    return _num(v, 4102444800, 1)


def _flag(v, allowed):
    return v if type(v) is str and v in allowed else None


def _key(v):
    # Structured identifiers only, never raw shell/error strings or URL keys.
    if type(v) is str and KEY.fullmatch(v) and not v.startswith('/') and '://' not in v and '..' not in v and not SENSITIVE.search(v):
        return v
    return None


def _session(v):
    try:
        x = uuid.UUID(v) if type(v) is str else None
        return v if x is not None and x.int and str(x) == v else None
    except (ValueError, AttributeError):
        return None


def _path(v):
    # Never render an absolute/escaping path, private config, or control chars.
    if (type(v) is not str or not 1 <= len(v) <= 220 or not v.isprintable()
            or any(c in v for c in '\\:<>') or v.startswith('/') or SENSITIVE.search(v)
            or v.lower().endswith(('.pem', '.key', '.p12', '.pfx', '.keystore'))):
        return None
    parts = v.split('/')
    if any(p in ('', '.', '..') for p in parts) or PurePosixPath(v).is_absolute():
        return None
    return v


def _files(v):
    if type(v) is not list:
        return None
    # An invalid/truncated list does not become an observed empty list.
    out = []
    for x in v[:MAX_ITEMS]:
        p = _path(x)
        if p is not None and p not in out:
            out.append(p)
    return {'items': out, 'complete': len(v) <= MAX_ITEMS and all(_path(x) is not None for x in v)}


def _tests(v):
    if type(v) is not list:
        return None
    result, complete = [], len(v) <= MAX_ITEMS
    for x in v[:MAX_ITEMS]:
        key = _key(_get(x, 'id'))
        st = _flag(_get(x, 'status'), TEST_STATUS)
        ec = _get(x, 'exit_code')
        ec = ec if type(ec) is int and -255 <= ec <= 255 else None
        if not key or not st:
            complete = False
            continue
        # An inconsistent machine receipt is not a successful test result.
        if (st == 'PASS' and ec not in (0, None)) or (st == 'FAIL' and ec == 0):
            st = None
            complete = False
        result.append({'id': key, 'status': st, 'exit_code': ec})
    return {'items': result, 'complete': complete}


def project(raw):
    """Allowlist and validate at the rendering boundary, no raw content returned."""
    if type(raw) is not dict or raw.get('schema') != SCHEMA:
        return None
    observed = _time(raw.get('observed_at'))
    source = _flag(raw.get('source'), SOURCES)
    if observed is None or source is None:
        return None
    last = _time(raw.get('last_useful_at'))
    kind = _flag(raw.get('last_useful_kind'), USEFUL)
    if last is None or last > observed or kind is None:
        last, kind = None, None
    c = raw.get('context')
    g = raw.get('generation')
    a = raw.get('activity')
    rs = raw.get('resources')
    link = raw.get('connection')
    resource = {'host': _flag(_get(rs,'host'),{'SAMEDI','Mac'})}
    for name in ('ram', 'vram'):
        total = _num(_get(rs, name + '_total_mib'), low=1)
        free = _num(_get(rs, name + '_free_mib'))
        if total is not None and free is not None and free > total:
            free = None
        resource[name + '_total_mib'] = total
        resource[name + '_free_mib'] = free
    code = raw.get('blocker_code')
    # Exact machine code only: no message, path, arbitrary error text.
    code = code if type(code) is str and CODE.fullmatch(code) and not SENSITIVE.search(code) else None
    return {'source': source, 'observed_at': observed, 'task_id': _key(raw.get('task_id')),
            'executor': _flag(raw.get('executor'), EXECUTORS), 'session_id': _session(raw.get('session_id')),
            'last_useful_at': last, 'last_useful_kind': kind,
            'context': {k: _count(_get(c, k)) for k in ('estimated_tokens','engine_tokens','window_tokens')},
            'generation': {'tokens_per_second': _num(_get(g, 'tokens_per_second'),1e6),
                           'state': _flag(_get(g, 'state'), GENERATION)},
            'activity': {k: _count(_get(a, k),1e6) for k in ('pending_tools','matching_errors_since_progress')},
            'changed_files': _files(raw.get('changed_files')), 'tests': _tests(raw.get('tests')),
            'resources': resource,
            'connection': {k: _flag(_get(link,k),CONNECTION) for k in ('mac_bionic','samedi','lm_link')},
            'blocker_code': code}


def phase(p, now=None):
    """A phase is derived only from fresh observations; delay alone is no signal.

    Return (phase, reason) with machine-sized, non-sensitive fixed labels.
    The working indication is recent confirmed progress, not a claim that a
    model is currently busy. A generator running for a long time stays waiting
    on inference; even a stale snapshot is unknown, never automatically stuck.
    """
    now = time.time() if now is None else now
    if not p or p['source'] != 'LIVE' or not 0 <= now-p['observed_at'] <= TTL:
        return ('UNKNOWN', 'нет свежего LIVE-замера')
    if not all(p.get(k) for k in ('task_id','executor','session_id')):
        return ('UNKNOWN', 'нет подтверждённой привязки к задаче и сессии')
    st = p['generation']['state']
    pending = p['activity']['pending_tools']
    errors = p['activity']['matching_errors_since_progress']
    if p['blocker_code']:
        return ('BLOCKED','зафиксирован код блокировки')
    if 'DISCONNECTED' in p['connection'].values():
        return ('BLOCKED','зафиксирован разрыв соединения')
    if st in ('PROCESSING_PROMPT','GENERATING') and pending not in (None,0):
        return ('UNKNOWN','противоречивый снимок инструментов и движка')
    if st in ('PROCESSING_PROMPT','GENERATING'):
        return ('WAITING_INFERENCE','движок обрабатывает запрос или генерирует')
    if pending is not None and pending > 0:
        return ('WAITING_TOOL','есть незавершённый сопоставленный вызов инструмента')
    if errors is not None and errors >= 2:
        return ('LOOPING','повторяются одинаковые ошибки без полезного прогресса')
    last = p['last_useful_at']
    if last is not None and 0 <= now-last <= TTL:
        return ('WORKING','недавно подтверждено полезное действие')
    return ('UNKNOWN','активность не доказана; длительность не означает зависание')
