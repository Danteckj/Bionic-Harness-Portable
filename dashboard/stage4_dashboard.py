#!/usr/bin/env python3
"""Read-only, static dashboard for explicitly owned Stage 4 pilot evidence."""
import argparse
from datetime import datetime, timezone
from html import escape
import json
import math
from pathlib import Path
import sqlite3
import time

from gateway import PILOT_HASH, REASONS, STATES, Denied, fixture, safe_record
from guards import VerificationEngine
from harness import valid_id
from supervisor_progress import RELATIVE as PROGRESS_PATH, MAX_BYTES as PROGRESS_LIMIT, TTL as PROGRESS_TTL, project as project_progress, phase as progress_phase

ROOT=Path(__file__).resolve().parent
LIMIT=20
MISSING="не измерено"
METRICS=(
    ("time_to_first_artifact_ms","Первый проверенный артефакт, мс"),("tool_success_rate","Успех инструментов"),
    ("duplicate_calls","Повторные вызовы"),("context_waste","Повторная загрузка контекста"),
    ("recovery_count","Восстановления"),("task_completion_rate","Успех задач"),("verification_rate","Проверка артефактов"),
    ("tokens_per_artifact","Токенов на артефакт"),("gpu_usage_pct","Выборка GPU, %"),("vram_peak_mib","Наблюдавшийся пик VRAM, МиБ"),
    ("model_latency_ms","Задержка до вывода модели, мс"),("idle_time_ms","Простой, мс"),("permission_wait_ms","Ожидание разрешения, мс"),
    ("turn_wall_ms","Длительность хода, мс"),
)
CODES={"EXTERNAL_COMPUTE_PROCESS","LOCAL_MODEL_RESIDENT_DEPENDENCIES_UNVERIFIED","SSH_OR_REMOTE_PROBE_FAILED",
       "PROBE_TIMEOUT","UNVERIFIED_DEVICE","STALE_SNAPSHOT","HOST_UNVERIFIED","UNKNOWN_GPU_ACTIVITY","TELEMETRY_UNAVAILABLE",
       "CLI_ERROR","TIMEOUT","REFUSED","UNAVAILABLE","INVALID","OTHER"} | REASONS

def number(v,hi=2**53):
    return v if type(v) in (int,float) and math.isfinite(v) and 0<=v<=hi else None
def lookup(o,key):
    return o.get(key) if type(o) is dict else None
def arr(v,max_n):
    return v[:max_n] if type(v) is list else []
def flag(v,statuses):
    return v if type(v) is str and v in statuses else None
def numstr(v):
    return v if number(v) is not None else None
def label(x):
    return x if type(x) is str and 0<len(x)<=130 and all(c.isprintable() for c in x) else None
def digest(x):
    return x if type(x) is str and len(x)==64 and all(c in "0123456789abcdef" for c in x) else None
def timestamp(v):
    if number(v,4102444800) is None:return MISSING
    return datetime.fromtimestamp(v,timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
def fmt(x):
    return escape(str(x) if x is not None else MISSING,quote=True)
def row(cells,element="td"):
    return "<tr>"+"".join("<{0}>{1}</{0}>".format(element,fmt(x)) for x in cells)+"</tr>"
def table(head,data):
    if not data:return "<p>"+MISSING+"</p>"
    return "<table><thead>"+row(head,"th")+"</thead><tbody>"+"".join(row(r) for r in data)+"</tbody></table>"
def allowed_read(path,maximum):
    try:
        # Fixed evidence paths only; intermediate directories must belong to this staged repo.
        if path.resolve()!=path.absolute():return None
        return safe_record(path,maximum)
    except (OSError,ValueError,TypeError,RecursionError):return None
def read_progress(root=ROOT):
    """Fixed supervisor evidence file; the dashboard never touches session DBs."""
    return allowed_read(root.joinpath(*PROGRESS_PATH),PROGRESS_LIMIT)

def load_owned(state,key,spec_hash):
    """No connection to Bionic session DB. Projected columns only, bounded by key/hash."""
    p=state/"registry.sqlite"
    try:
        if p.resolve()!=p.absolute():return None
        import os,stat
        with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:return None
            hdr=f.read(20)
        if hdr[:16]!=b"SQLite format 3\0" or hdr[18:20]!=b"\x01\x01":return None
        db=sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=1)
        try:
            db.execute("PRAGMA query_only=ON")
            return [{"id":x[0],"status":x[1],"updated":x[2]} for x in db.execute(
                "SELECT id,status,updated FROM jobs WHERE key=? AND spec_hash=? ORDER BY updated DESC LIMIT ?",
                (key,spec_hash,LIMIT)) if valid_id(x[0])]
        finally:db.close()
    except (OSError,sqlite3.Error,ValueError):return None

def collect(root=ROOT,skip_registry=False):
    ev=root/"evidence"
    resources=allowed_read(ev/"resources"/"live-readonly.json",65536)
    analyzer=allowed_read(ev/"analyzer"/"stage31-replay.json",32768)
    rec=allowed_read(ev/"recovery"/"stage31-checkpoint-replay.json",16384)
    proof=allowed_read(ev/"gateway-native"/"local-verification.json",32768)
    transport=allowed_read(ev/"gateway-native"/"typed-native-proof.json",32768)
    try:known=fixture()
    except Denied:
        # Portable checkout intentionally excludes historical pilot data.
        # Only evidence-only projection may continue without that archive;
        # no registry lookup or artifact verification can occur in this branch.
        if not skip_registry:raise
        known=None;proof=None;transport=None
    owned=None if skip_registry else load_owned(root/"state",known["key"],PILOT_HASH)
    result=lookup(proof,"result"); task=lookup(proof,"id")
    artifact=None
    if (known is not None and valid_id(task) and flag(lookup(proof,"status"),{"PASS"}) and lookup(proof,"key")==known["key"]
        and lookup(result,"turn_completed") is True and type(lookup(result,"executor_exit_code")) is int
        and lookup(result,"executor_exit_code")==0 and lookup(result,"task_id")==task
        and valid_id(lookup(result,"codex_thread_id")) and lookup(result,"spec_expected_sha256")==known["sha256"]):
        try:
            here=ev/"gateway-native"
            if here.resolve()==here.absolute():
                actual=VerificationEngine.digest_at(here,known["artifact"],10240)
                if (actual.get("sha256")==known["sha256"] and actual==lookup(proof,"reverified")
                    and actual==lookup(result,"verification")):
                    artifact=dict(id=task,name=known["artifact"],thread=lookup(result,"codex_thread_id"),
                                  verified="файл пересчитан; архивная квитанция PASS",**actual)
        except (OSError,ValueError):pass
    return dict(resources=resources,analyzer=analyzer,recovery=rec,proof=proof,transport=transport,
                owned=owned,artifact=artifact,progress=read_progress(root))

def progress_cards(raw,now):
    """Render projected fields only; every value uses the existing escaped table."""
    p=project_progress(raw)
    st,why=progress_phase(p,now)
    if p is None:
        # Preserve every field in an unavailable snapshot, do not synthesize zeroes.
        p={k:None for k in ("task_id","executor","session_id","source","observed_at",
            "last_useful_at","last_useful_kind","changed_files","tests","blocker_code")}
        p.update(context=dict.fromkeys(("estimated_tokens","engine_tokens","window_tokens")),
            generation=dict.fromkeys(("tokens_per_second","state")),
            activity=dict.fromkeys(("pending_tools","matching_errors_since_progress")),
            resources=dict.fromkeys(("host","ram_total_mib","ram_free_mib","vram_total_mib","vram_free_mib")),
            connection=dict.fromkeys(("mac_bionic","samedi","lm_link")))
    age=now-p["observed_at"] if p["observed_at"] is not None else None
    fresh=p["source"]=="LIVE" and age is not None and 0<=age<=PROGRESS_TTL
    age_label=("LIVE снимок; не старше 60 с" if fresh else
        "OFFLINE доказательство; текущее состояние неизвестно" if p["source"]=="OFFLINE" else
        "снимок устарел или имеет неверное время; текущее состояние неизвестно" if age is not None else MISSING)
    ctx=p["context"]; gen=p["generation"]; a=p["activity"]; rs=p["resources"]; c=p["connection"]
    summary=table(("Поле","Значение при замере"),[("ID задачи",p["task_id"]),("Исполнитель",p["executor"]),
        ("ID сессии",p["session_id"]),("Снимок Supervisor, UTC",timestamp(p["observed_at"])),("Источник",p["source"]),
        ("Свежесть",age_label),("Возраст снимка, с",round(age,2) if age is not None and age>=0 else None),
        ("Текущая фаза",st),("Основание фазы",why),
        ("Последнее полезное действие, UTC",timestamp(p["last_useful_at"])),("Тип полезного действия",p["last_useful_kind"]),
        ("Контекст — оценка Bionic, токены",ctx["estimated_tokens"]),("Контекст — факт движка, токены",ctx["engine_tokens"]),
        ("Окно модели, токены",ctx["window_tokens"]),("Генерация, токенов/с",gen["tokens_per_second"]),
        ("Состояние движка",gen["state"]),("Открытые вызовы инструментов",a["pending_tools"]),
        ("Повторы одинаковой ошибки после прогресса",a["matching_errors_since_progress"]),
        ("Устройство ресурсов (Supervisor)",rs.get("host")),
        ("RAM всего, МиБ (Supervisor)",rs["ram_total_mib"]),("RAM свободно, МиБ (Supervisor)",rs["ram_free_mib"]),
        ("VRAM всего, МиБ (Supervisor)",rs["vram_total_mib"]),("VRAM свободно, МиБ (Supervisor)",rs["vram_free_mib"]),
        ("Связь Bionic Mac",c["mac_bionic"]),("Связь SAMEDI",c["samedi"]),("LM Link",c["lm_link"]),
        ("Причина блокировки (код)",p["blocker_code"])])
    def listing(data,head,rows,empty):
        if data is None: return "<p>"+fmt(MISSING)+"</p>"
        out=table(head,rows) if rows else "<p>"+fmt(empty if data["complete"] else MISSING)+"</p>"
        if not data["complete"]:out+="<p>Часть данных не показана: предел или неподтверждённое поле.</p>"
        return out
    f=p["changed_files"]; t=p["tests"]
    return (summary+"<h3>Изменённые файлы задачи</h3>"+listing(f,("Относительный путь",),
        [(x,) for x in f["items"]] if f is not None else [],"Изменений не зафиксировано (измерено).")+
        "<h3>Результаты тестов задачи</h3>"+listing(t,("Тест","Статус в снимке","Код выхода"),
        [(x["id"],x["status"],x["exit_code"]) for x in t["items"]] if t is not None else [],
        "Тесты в снимке отсутствуют (измерено)."))

def render(model,now=None,live=None,refresh=None):
    now=time.time() if now is None else now
    r=model.get("resources"); worker=lookup(r,"worker");mac=lookup(r,"controller")
    used=number(lookup(worker,"observed"),4102444800)
    src=flag(lookup(worker,"source"),{"LIVE","OFFLINE","MOCK"})
    win=("доступен при замере" if used is not None and src=="LIVE" and lookup(worker,"host")=="SAMEDI"
         and lookup(worker,"problem") is None else "доступность не подтверждена")
    snap_age=now-used if used is not None and 0<=now-used else None
    age_note=("замер устарел (>30 с); текущее состояние неизвестно" if snap_age is not None and snap_age>30
              else "замер сохранён; текущее состояние отдельно не опрашивается" if snap_age is not None else MISSING)
    vc=number(lookup(worker,"vram_total_mib"));vf=number(lookup(worker,"vram_free_mib"))
    controller=[("Mac","данные сохранены без отдельного времени замера" if lookup(mac,"os")=="Darwin" else MISSING),
        ("RAM Mac, МиБ", round(lookup(mac,"ram_bytes")/1048576) if number(lookup(mac,"ram_bytes")) is not None else None),
        ("CPU Mac, %",None),("GPU / VRAM Mac",None)]
    wrows=[("Windows SAMEDI",win),("Снимок Windows",timestamp(used)),("Свежесть",age_note),("Источник",src),
        ("Доказательство",digest(lookup(worker,"evidence_id"))),("CPU Windows, %",None),
        ("GPU",label(lookup(worker,"gpu_name"))),("GPU, %",number(lookup(worker,"gpu_percent"),100)),
        ("VRAM всего, МиБ",vc),("VRAM свободно, МиБ",vf),
        ("VRAM занято, МиБ",vc-vf if vc is not None and vf is not None and vc>=vf else None),
        ("RAM всего, МиБ",numstr(lookup(worker,"ram_total_mib"))),("RAM свободно, МиБ",numstr(lookup(worker,"ram_free_mib"))),
        ("ComfyUI: запущено",numstr(lookup(worker,"comfy_running"))),("ComfyUI: ожидают",numstr(lookup(worker,"comfy_pending"))),
        ("Причина отсутствия",flag(lookup(worker,"problem"),CODES))]
    models=[]
    for o in arr(lookup(worker,"instances"),20):
        if type(o) is list and len(o)==6 and label(o[0]):
            models.append((label(o[0]),flag(o[2],{"local","linked"}),flag(o[3],{"idle","busy","loading","unloading"}),
                           numstr(o[4]),numstr(o[5])))
    owned=model.get("owned")
    jobs=[];active=[];queue=[]
    for x in arr(owned,LIMIT):
        if not valid_id(lookup(x,"id")):continue
        status=flag(lookup(x,"status"),STATES) or "НЕИЗВЕСТНО"
        z=(x["id"],status,timestamp(lookup(x,"updated")));jobs.append(z)
        if status=="RUNNING":active.append(z)
        if status=="QUEUED":queue.append(z)
    p=model.get("proof"); pr=lookup(p,"result")
    artifact=model.get("artifact"); run_context=lookup(pr,"context") if artifact else None
    rec=model.get("recovery"); recovered=lookup(rec,"history")=="ARCHIVED_LIVE_STAGE31" and lookup(rec,"status")=="VERIFIED"
    old_context=lookup(rec,"observed_context") if recovered else None
    m=model.get("analyzer")
    mrows=[]
    if lookup(m,"source")=="LIVE_ARCHIVE_REPLAY":
        for key,title in METRICS:
            metric=lookup(lookup(m,"metrics"),key)
            mrows.append((title,numstr(lookup(metric,"value")),numstr(lookup(metric,"denominator"))))
    errors=[]
    for d,tag in ((lookup(pr,"event_error_codes"),"Stage 4 native"),(lookup(m,"error_counts"),"Stage 3.1 архив")):
        if type(d) is dict:
            errors.extend((tag,k,numstr(v)) for k,v in sorted(d.items()) if k in CODES and numstr(v) is not None)
    if flag(lookup(pr,"reason"),CODES):errors.append(("Stage 4 native",pr["reason"],None))
    proof_session=lookup(model.get("transport"),"session_id")
    scope="Сохранённый LIVE Stage 4 через MCP stdio" if valid_id(proof_session) and flag(lookup(model.get("transport"),"evidence"),{"LIVE"}) else MISSING
    kheading=("ID","Состояние","Обновлено в реестре")
    nodata="Реестр недоступен; число записей неизвестно." if owned is None else "В разрешённом реестре нет записей этого типа."
    xhead="<section><h2>{}</h2>{}</section>"
    def sec(title,content):return xhead.format(fmt(title),content)
    cards=[
        sec("Project Supervisor 3.2 · Progress Monitor",progress_cards(model.get("progress"),now)),
        sec("В работе",table(kheading,active) if active else "<p>"+fmt(nodata)+"</p>"),
        sec("В очереди",table(kheading,queue) if queue else "<p>"+fmt(nodata)+"</p>"),
        sec("История разрешённого пилота",table(kheading,jobs) if jobs else "<p>"+fmt(nodata)+"</p>"),
        sec("Ресурсы",table(("Поле","Измерение"),controller+wrows)),
        sec("Наблюдавшиеся исполнители и модели Windows",table(("Модель","Размещение","Состояние","Очередь","Окно"),models)),
        sec("Контекст, чекпоинт и верификация",table(("Поле","Подтверждённое значение"),[
            ("Канал",scope),("Тестовая сессия Bionic",proof_session if valid_id(proof_session) else None),
            ("Последний известный контекст Stage 4, токены",numstr(lookup(run_context,"used_last_step"))),
            ("Окно Stage 4, токены",numstr(lookup(run_context,"window"))),
            ("Чекпоинт Stage 3.1, SHA-256",digest(lookup(rec,"archived_checkpoint_sha256")) if recovered else None),
            ("Чекпоинт Stage 3.1, токены",numstr(lookup(old_context,"used"))),
            ("Тестовый бюджет Stage 3.1",numstr(lookup(old_context,"test_budget"))),
            ("Артефакт",lookup(artifact,"name")),("Подтверждение артефакта",lookup(artifact,"verified")),
            ("Размер артефакта, Б",numstr(lookup(artifact,"bytes"))),("SHA-256 артефакта",digest(lookup(artifact,"sha256"))),
            ("Текущая сессия / фактический активный контекст",None)])),
        sec("Последние доступные категории ошибок",table(("Источник","Код","Число"),errors)),
        sec("Метрики сохранённого LIVE Stage 3.1",table(("Метрика","Измерение","Знаменатель"),mrows)),
    ]
    if live is not None:
        from stage64_live import MARK, rows
        cards.insert(0,sec("Strata LIVE · Stage 6.4",table(("Показатель","Значение"),rows(live,now))))
    marker=MARK if live is not None else ""
    reload_tag=("<meta http-equiv='refresh' content='%d'>"%refresh
                if type(refresh) is int and 2<=refresh<=3600 else "")
    intro=(" Панель Strata показывает последний снимок локального адаптера. Если время сборки перестало меняться, наблюдение остановлено. Остальные разделы содержат сохранённые данные."
           if live is not None else " Панель Supervisor показывает только последний локальный снимок. Без фонового наблюдения, действий или подключения к сети.")
    return ("<!doctype html>"+marker+"<html lang='ru'><head>"+reload_tag+"<meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
            "<title>Bionic · Локальный отчёт</title><style>"
            ":root{color-scheme:light dark}body{font:16px/1.53 system-ui;margin:clamp(1rem,4vw,4rem);max-width:1100px}"
            "section{border:1px solid #87909a;border-radius:12px;padding:1rem;margin:1.2rem 0;overflow:auto}"
            "h1{font-size:clamp(1.7rem,5vw,3rem)}h2{font-size:1.2rem;margin-top:0}"
            "table{border-collapse:collapse;width:100%;text-align:left}th,td{padding:.35rem .55rem;border-bottom:1px solid #87909a;overflow-wrap:anywhere}"
            "</style></head><body><main><h1>Bionic Harness 2.0 · Stage 4</h1>"
            "<p>Локальный отчёт только для чтения. Архивные разделы — один разрешённый синтетический пилот, не весь Bionic."
            +intro+"</p><p>Отчёт собран: "+fmt(timestamp(now))+"</p>"+
            "".join(cards)+"</main></body></html>\n")
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence-only",action="store_true",help="do not open even the owned adapter registry")
    p.add_argument("--strata-live",action="store_true",help="read the current Stage 6.4 status from the existing local adapter")
    p.add_argument("--watch-output",type=Path,metavar="FILE.html",help="refresh a private local HTML file until Ctrl+C; requires --strata-live")
    p.add_argument("--interval",type=int,default=5,help="poll period in seconds, 2..3600 (default 5)")
    p.add_argument("--refresh",type=int,help="auto-refresh local static page, seconds 2..3600")
    a=p.parse_args(argv)
    if a.refresh is not None and not 2<=a.refresh<=3600:p.error("--refresh must be in 2..3600")
    if not 2<=a.interval<=3600 or (a.watch_output and not a.strata_live):
        p.error("--watch-output requires --strata-live; --interval must be in 2..3600")
    evidence=collect(skip_registry=a.evidence_only)
    if not a.strata_live:
        print(render(evidence,refresh=a.refresh),end=""); return
    from stage64_live import poll, write_page
    if not a.watch_output:
        print(render(evidence,live=poll()),end=""); return
    try:
        while True:
            evidence["progress"]=read_progress()
            write_page(a.watch_output,render(evidence,live=poll(),refresh=a.interval))
            time.sleep(a.interval)
    except KeyboardInterrupt:
        return
    except (ValueError,OSError) as exc:
        p.exit(2,"Не удалось обновить локальный HTML: "+type(exc).__name__+"\n")
if __name__=="__main__":
    main()
