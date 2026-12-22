"""Authenticated, read-only view of the existing Stage 6.4 adapter. No server."""
import http.client
import json
import math
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path

TOKEN = Path.home() / "Library/Application Support/Bionic-Strata-Q4-160K-Replay/bearer"
LIMIT = 65536
SCHEMA = "bionic.strata-live/1"
STATES = set("LOADING READY PREFILL GENERATING TOOL_CALL TOOL_RUNNING TOOL_RESULT WAITING COMPLETED BLOCKED FAILED".split())
MARK = "<!-- bionic-stage64-live: read-only local dashboard -->"

def private_token(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        if not (stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077 and s.st_size<=257):
            raise ValueError()
        token=f.read(258).strip()
    if not re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,256}={0,2}', token):
        raise ValueError()
    return token.decode('ascii')

def unavailable(reason):
    return {'connection':'DISCONNECTED','reason':reason}

def poll(token_file=TOKEN, connect=http.client.HTTPConnection):
    try:
        token=private_token(token_file)
    except (ValueError,OSError):
        return unavailable("CREDENTIAL_UNAVAILABLE")
    conn=None
    try:
        # Fixed origin only; http.client neither follows redirects nor consults proxy settings.
        conn=connect("127.0.0.1",18099,timeout=3)
        conn.request("GET","/stage64/status",headers={"Authorization":"Bearer "+token,"Accept":"application/json"})
        r=conn.getresponse()
        if r.status != 200:
            return unavailable("HTTP_"+str(r.status) if type(r.status) is int else "HTTP_ERROR")
        raw=r.read(LIMIT+1)
        if len(raw)>LIMIT or token.encode() in raw:
            return unavailable("INVALID_RESPONSE")
        data=json.loads(raw)
        if token in json.dumps(data,ensure_ascii=True):return unavailable("INVALID_RESPONSE")
        if type(data) is not dict or data.get("schema")!=SCHEMA or data.get("connection")!="CONNECTED":
            return unavailable("UNRECOGNIZED_TELEMETRY")
        # Only the allowlisted view below reaches a file. Never render unstructured error strings.
        return data
    except (ValueError,TypeError,RecursionError):
        return unavailable("INVALID_RESPONSE")
    except (http.client.HTTPException,OSError):
        return unavailable("ENDPOINT_UNAVAILABLE")
    finally:
        if conn is not None: conn.close()

def d(obj): return obj if type(obj) is dict else {}
def tag(obj):
    return obj if type(obj) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/@+\-]{0,149}',obj) else None
def num(obj, maximum=2**53):
    return obj if type(obj) in (float,int) and 0<=obj<=maximum and math.isfinite(obj) else None
def integer(obj):
    return obj if type(obj) is int and 0<=obj<=2**53 else None
def code(obj):
    return obj if type(obj) is str and re.fullmatch('[A-Z][A-Z_0-9]{0,68}',obj) else None
def iso(obj):
    if not isinstance(obj,str) or len(obj)>42: return None
    try:
        t=datetime.fromisoformat(obj.replace("Z","+00:00"))
        return t if t.tzinfo else None
    except ValueError: return None
def stamp(obj):
    t=iso(obj)
    return t.astimezone(timezone.utc).isoformat(timespec='seconds') if t else None
def freshness(obj,now):
    t=iso(obj)
    if t:
        age=now-t.timestamp()
        return ("время источника впереди" if age < -5 else
                "только сохранённый замер" if age>30 else "свежий замер")

def rows(data,now):
    q=d(data.get('request')); h=d(data.get('hardware')); u=d(q.get('usage'))
    model=tag(data.get('model')); st=q.get('state')
    ni=integer(q.get('input_tokens',u.get('prompt_tokens')))
    no=integer(q.get('output_tokens',u.get('completion_tokens')))
    ca=integer(q.get('cached_tokens',d(u.get('prompt_tokens_details')).get('cached_tokens')))
    ctx=integer(data.get('context_window'))
    actual=integer(q.get('actual_context_tokens',u.get('total_tokens')))
    # Do not infer e.g. 160k measured tokens from a 160k window.
    quant=tag(data.get('quantization'))
    if not quant and model:
        z=re.search(r'(?<![A-Z0-9])(?:IQ[1-4][_-](?:XXS|XS|S|M|NL)|Q[2-8][_-](?:K[_-][SML]|K|[01]))(?![A-Z0-9])',model.upper())
        quant=z.group().replace('-', '_') if z else None
    connected=data.get('connection')=='CONNECTED'
    why=code(data.get('reason')) if not connected else None
    if not connected:
        return [('Связь с адаптером','DISCONNECTED'),('Причина',why),('Работа движка','не подтверждена')]
    return [
        ('Связь с адаптером','CONNECTED'),('Снимок адаптера, UTC',stamp(data.get('observed_at'))),
        ('Свежесть снимка адаптера',freshness(data.get('observed_at'),now)),
        ('ID задачи',tag(q.get('task_id'))),('ID сессии Bionic',tag(q.get('session_id'))),
        ('ID запроса адаптера',tag(q.get('id'))),('ID запроса движка',tag(q.get('engine_request_id'))),
        ('Модель',model),('Квантизация',quant),('Этап запроса',st if isinstance(st,str) and st in STATES else None),
        ('Вход, токены',ni),('Выход, токены',no),('Кешированные токены',ca),
        ('Заполнение контекста, токены',actual),
        ('Заполнение контекста, %',round(actual*100/ctx,2) if ctx and actual is not None and actual<=ctx else None),
        ('Окно профиля, токены',ctx),('Лимит выхода, токены',integer(data.get('output_limit'))),
        ('Обработано prefill, токены',integer(q.get('prefill_tokens'))),('Prefill, токенов/с',num(q.get('prefill_tok_s'))),
        ('Генерация, токенов/с',num(q.get('decode_tok_s'))),('Первый токен, мс',num(q.get('ttft_ms'))),
        ('Текущая операция, с',num(q.get('elapsed_s'))),('Длительность обработки движком, мс',num(q.get('backend_wall_ms'))),
        ('Текущий инструмент',tag(q.get('tool'))),('Последний прогресс, с от старта',num(q.get('last_engine_progress_s'))),
        ('Последняя ошибка',code(q.get('error')) or code(d(data.get('last_error')).get('code'))),
        ('Измерение ресурсов SAMEDI, UTC',stamp(h.get('at'))),('Свежесть ресурсов',freshness(h.get('at'),now)),
        ('RAM доступно, МиБ',num(h.get('ram_available_mib'))),('Запас commit, МиБ',num(h.get('commit_headroom_mib'))),
        ('VRAM занято, МиБ',num(h.get('vram_used_mib'))),('VRAM свободно, МиБ',num(h.get('vram_free_mib'))),
        ('VRAM всего, МиБ',num(h.get('vram_total_mib'))),('CPU, %',num(h.get('cpu_util_pct'),100)),
        ('GPU, %',num(h.get('gpu_util_pct'),100))]

def write_page(path,html):
    """Atomic owner-only publication; do not overwrite unrelated user reports."""
    p=Path(path).expanduser()
    if p.suffix.lower() not in ('.html','.htm') or p.is_symlink(): raise ValueError('Нужен собственный HTML-файл монитора')
    if p.exists():
        if not p.is_file(): raise ValueError('Ожидался файл')
        with p.open('rb') as f:
            if MARK.encode() not in f.read(500): raise ValueError('Файл уже занят другим отчётом')
    temp=None
    try:
        with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=p.parent,delete=False) as f:
            temp=f.name;f.write(html)
        os.replace(temp,p)
    finally:
        if temp is not None:
            try:os.unlink(temp)
            except FileNotFoundError:pass
