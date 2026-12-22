"""Stage 6 local MCP intake. Durable requests, no dispatch or arbitrary tool execution."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import unicodedata
from uuid import UUID, uuid4

import plan_task as planner

REQUEST_MAX = 32768
PLAN_MAX = 32768
STATE_CAP = 512
SCHEMA = "stage6.intake/v1"
APP_ID = 0x4236494E
KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
NONCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")
LANG_ACTIONS = {
    "stats":"windows.csv_stats","code":"codex.csv_check",
    "image":"comfy.image","scene":"blender.copy_edit",
}
PHASES = {"PLANNED","WAITING","RUNNING","CHECKPOINTED","BLOCKED","VERIFIED"}
ACTIONS = {"REGISTER_AND_OBSERVE_READY_NODES","WAIT_FOR_NEW_RESOURCE_OBSERVATION","CHECK_SAME_EXECUTION_STATUS",
           "RECONCILE_SAME_DISPATCH","VERIFY_EXPECTED_ARTIFACT","RETURN_VERIFIED_RESULT","RESOLVE_BLOCKER"}
RESUME = re.compile(r"(?:пожалуйста[, ]+)?(?:продолжи|возобнови)"
                    r"(?:\s+(?:разработку проекта|работу(?: над проектом)?|задачу|проект))?"
                    r"\s+с последн(?:ей (?:контрольной точки|сохран[её]нной точки)|его чекпоинта)[.!]?",re.I)
SECRET_PATTERNS = [
    re.compile(r"(?im)^[ \t]*(?:export[ \t]+)?[a-z0-9_-]*(?:api[_-]?key|token|password|secret|cookie|credentials?|authorization)[a-z0-9_-]*[ \t]*=[ \t]*[^\r\n]+"),
    re.compile(r"-----BEGIN [^-\n]{1,60}PRIVATE KEY-----[\s\S]*?(?:-----END [^-\n]{1,60}PRIVATE KEY-----|\Z)",re.I),
    re.compile(r"(?im)(?:\b(?:api[\s_-]*key|secret|password|access[\s_-]*token|refresh[\s_-]*token|authorization|client[\s_-]*secret|session[\s_-]*cookie)\b|(?:апи.?ключ|пароль|токен доступа|секретный ключ))\s*(?:[:=]|—)\s*[^\r\n]+"),
    re.compile(r"(?im)\b(?:пароль|api[\s_-]*key|password)\s+(?:это\s+|is\s+)[^\r\n]+"),
    re.compile(r"(?i)\b(?:bearer\s+|basic\s+)[a-z0-9_.+/-]{5,}={0,2}"),
    re.compile(r"(?i)\b(?:sk-[a-z0-9_-]{8,}|gh[pousr]_[a-z0-9]{8,}|github_pat_[a-z0-9_]{8,}|xox[baprs]-[a-z0-9-]{8,}|akia[a-z0-9]{16}|eyJ[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+)"),
    re.compile(r"(?i)[a-z][a-z0-9+.-]*://[^/\s:@]+:[^@\s]+@"),
]
REASONS = {
    "SENSITIVE_REQUEST_REDACTED":("Сохранена обезличенная заявка. Обнаружены данные авторизации.",
                                  "Переформулируйте без ключей и паролей; используйте штатную авторизацию."),
    "OUTSIDE_AUTOMATION_SCOPE":("Для этой операции нет безопасного автоматического маршрута.",
                                "Назовите допустимое действие и зарегистрированный вход; запрос уже сохранён для ручного разбора."),
    "AMBIGUOUS_OR_UNSUPPORTED_CLAUSE":("В поручении есть нераспознанная или двусмысленная часть; частичный запуск запрещён.",
                                      "Разбейте задачу на ясные действия или передайте её на ручной разбор."),
    "WORKFLOW_NOT_ALLOWED":("Поручение распознано, но этот маршрут не включён в каталог проекта.",
                            "Используйте разрешённый маршрут или попросите владельца добавить и проверить новый."),
    "SCOPED_INPUT_UNAVAILABLE":("У зарегистрированного проекта нет нужного безопасно читаемого входа.",
                                "Привяжите утверждённую копию файла в каталоге проекта; не передавайте абсолютный путь в чат."),
    "INPUT_CHANGED":("Входной файл изменился во время чтения или не совпадает с утверждённым хешем.",
                     "Обновите подтверждённую версию файла, затем подайте отдельный запрос."),
    "LONG_INTAKE_REQUIRES_SCOPING":("Длинное поручение сохранено, но превысило предел автоматического разбора.",
                                   "Выделите один измеримый этап и его утверждённые входы; исходное поручение оставлено в реестре."),
    "NO_CHECKPOINT":("В текущей версии проекта нет подходящего сохранённого чекпоинта.",
                     "Укажите существующую задачу с чекпоинтом или создайте новую."),
    "PROJECT_REVISION_CHANGED":("Каталог проекта изменился после принятия запроса.",
                                "Сначала согласуйте новую версию и проверьте прежнее выполнение; повторная отправка запрещена."),
    "CLOUD_FIXTURE_OPT_IN_REQUIRED":("Для этого набора не подтверждена безопасная отправка Codex.",
                                     "Подтвердите публичный или синтетический набор в каталоге либо выберите локальную проверку."),
    "APPROVED_COMFY_WORKFLOW_REQUIRED":("У проекта не зарегистрирован разрешённый ComfyUI workflow.",
                                       "Добавьте измеренную конфигурацию workflow/model в каталог, не произвольный граф из чата."),
    "SCOPED_SCENE_TARGET_REQUIRED":("Запрашиваемый объект не совпадает с утверждённой копией Blender-сцены.",
                                    "Назовите зарегистрированную цель или подтвердите новую копию сцены."),
    "IMAGE_OUT_OF_BOUNDS":("Параметры изображения выходят за разрешённые границы.",
                           "Укажите размер 64–1024 пикселей, кратный 8, и короткое визуальное описание."),
    "SCENE_CHANGE_OUT_OF_BOUNDS":("Изменение сцены превышает допуск рабочего профиля.",
                                  "Уточните дельту в пределах 5 единиц и масштаб 0,1–4."),
    "CSV_SOURCE_INTEGRITY":("CSV не совпадает с зарегистрированной версией.",
                            "Сверьте утверждённый входной файл перед повторной подачей."),
    "BUG_TRIAGE_NEEDS_BOUND_CASE":("Произвольное исследование и изменение репозитория не входит в ограниченный автоматический маршрут.",
                                  "Укажите проверяемый симптом, затронутую часть проекта и допустимую рабочую копию для отдельного разбора."),
    "REFERENCE_WORKFLOW_REQUIRED":("В проекте не подтверждён автоматический маршрут для указанного референса.",
                                   "Зарегистрируйте утверждённый референс и совместимый workflow, либо явно опишите изображение словами."),
    "SCENE_OPERATION_REQUIRED":("Без точной правки и разрешённой цели не меняю существующую сцену Blender.",
                                "Назовите объект, измеримую правку и способ проверить остальную сцену."),
    "DELEGATION_REQUIRES_SUBTASKS":("Указаны исполнители, но нет проверяемых границ программной и визуальной задач.",
                                   "Добавьте исходные данные и ожидаемый результат для каждого исполнителя."),
    "NO_SUPPORTED_DELIVERABLE":("У запроса нет поддерживаемого измеримого результата.",
                                 "Укажите артефакт или конкретную операцию в зарегистрированном проекте."),
}
CLI_NAMES = {"submit_request","get_request_status","continue_request"}


class Denied(ValueError):
    pass


def require(ok,reason):
    if not ok: raise Denied(reason)


def match(r,x):
    return type(x) is str and bool(r.fullmatch(x))


def exact(o,required,optional=()):
    return type(o) is dict and set(required)<=set(o)<=set(required)|set(optional)


def dump(obj):
    return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)


def sha(obj):
    return hashlib.sha256(dump(obj).encode("ascii")).hexdigest()


def is_uuid(value):
    try:return type(value) is str and str(UUID(value))==value and UUID(value).int>0
    except ValueError:return False


def redact_request(raw):
    require(type(raw) is str and raw.strip() and len(raw)<=REQUEST_MAX,"INVALID_REQUEST_TEXT")
    require(len(raw.encode("utf-8"))<=REQUEST_MAX and
            all(c.isprintable() or c in "\t\r\n" for c in raw),"INVALID_REQUEST_TEXT")
    out=unicodedata.normalize("NFC",raw.replace("\r\n","\n").replace("\r","\n")).strip()
    hits=0
    for pattern in SECRET_PATTERNS:
        out,n=pattern.subn("[REDACTED]",out)
        hits+=n
    return out, bool(hits)


def project(config,project_id):
    require(match(KEY,project_id) and type(config) is dict and type(config.get("projects")) is dict,"INVALID_PROJECT_ID")
    p=config["projects"].get(project_id)
    require(p is not None,"UNKNOWN_PROJECT")
    require(exact(p,{"root","spec","workspaces","allowed_workflows"},
                  {"inputs","profiles","allow_codex_public_fixture","mode"}) and match(KEY,p["spec"]) and
            type(p["root"]) is str and len(p["root"])<=1024 and Path(p["root"]).is_absolute() and
            type(p["allowed_workflows"]) is list and len(p["allowed_workflows"])<=5 and
            all(type(k) is str and k in planner.KINDS for k in p["allowed_workflows"]) and
            type(p.get("mode","LIVE")) is str and p.get("mode","LIVE") in ("LIVE","OFFLINE","MOCK"),
            "INVALID_PROJECT_CATALOG")
    ws=p["workspaces"]; bindings=p.get("inputs",{})
    require(exact(ws,{"mac"},{"samedi","codex","comfyui","blender"}) and
            all(match(KEY,value) for value in ws.values()) and
            exact(bindings,set(),{"numbers.csv","source.blend"}) and
            type(p.get("profiles",{})) is dict and type(p.get("allow_codex_public_fixture",False)) is bool,
            "INVALID_PROJECT_CATALOG")
    root=Path(p["root"])
    require(".." not in root.parts,"INVALID_PROJECT_CATALOG")
    return p


def local_input(root, rel, cap, read_body):
    """Pinned relative config only. O_NOFOLLOW on every component; no traversal or FIFOs."""
    require(type(rel) is str and 0<len(rel)<=512,"SCOPED_INPUT_UNAVAILABLE")
    parts=rel.split("/")
    require(1<=len(parts)<=12 and all(match(KEY,c) for c in parts),"SCOPED_INPUT_UNAVAILABLE")
    if os.name=="nt":
        from win_security import safe_read
        data=safe_read(Path(root).joinpath(*parts),cap)
        require(bool(data),"SCOPED_INPUT_UNAVAILABLE")
        return {"sha256":hashlib.sha256(data).hexdigest(),"bytes":len(data)},data if read_body else None
    current=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for directory in parts[:-1]:
            nxt=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=current)
            os.close(current)
            current=nxt
        fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=current)
        with os.fdopen(fd,"rb") as f:
            before=os.fstat(f.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=cap,
                    "SCOPED_INPUT_UNAVAILABLE")
            digest=hashlib.sha256(); body=None
            if read_body:
                body=f.read(cap+1);digest.update(body); count=len(body)
            else:
                count=0
                while True:
                    data=f.read(min(262144,cap+1-count))
                    if not data:break
                    count+=len(data);digest.update(data)
                    require(count<=cap,"INPUT_CHANGED")
            after=os.fstat(f.fileno())
            current_stat=os.stat(parts[-1],dir_fd=current,follow_symlinks=False)
            stable=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            require(count==before.st_size and stable(before)==stable(after)==stable(current_stat),"INPUT_CHANGED")
            return {"sha256":digest.hexdigest(),"bytes":count},body
    finally:
        os.close(current)


def build_plan(text,p,project_id,request_id):
    if len(text)>1600:return None,"LONG_INTAKE_REQUIRES_SCOPING"
    try:
        intents=planner.parse_request(text)
    except planner.Denied as e:
        code=str(e)
        if code in REASONS:return None,code
        low=text.casefold()
        if re.search(r"ошибк|баг|дефект в коде",low) and re.search(r"изуч|проект|репозитор|исправ",low):
            return None,"BUG_TRIAGE_NEEDS_BOUND_CASE"
        if re.search(r"comfyui|комф",low) and re.search(r"референс|фото|картинк[еи] из",low):
            return None,"REFERENCE_WORKFLOW_REQUIRED"
        if re.search(r"blender|блендер|сцен[ауе]",low) and re.search(r"исправ|недостатк|передел",low):
            return None,"SCENE_OPERATION_REQUIRED"
        if re.search(r"codex|кодекс",low) and re.search(r"визуал|часть|распредел",low):
            return None,"DELEGATION_REQUIRES_SUBTASKS"
        if code in ("UNSUPPORTED_OR_AMBIGUOUS_CLAUSE","UNSUPPORTED_CODEX_CLAUSE","UNSUPPORTED_WINDOWS_CLAUSE",
                    "AMBIGUOUS_CSV_FILTER","CODEX_REQUIRES_MATCHING_CSV_SPEC","DUPLICATE_INTENT","TOO_MANY_CLAUSES"):
            return None,"AMBIGUOUS_OR_UNSUPPORTED_CLAUSE"
        return None,"OUTSIDE_AUTOMATION_SCOPE"
    needed={LANG_ACTIONS[k] for k in intents if k in LANG_ACTIONS}
    if not needed<=set(p["allowed_workflows"]):return None,"WORKFLOW_NOT_ALLOWED"
    ctx={"project":project_id,"spec":p["spec"],"idempotency_key":"i6-"+request_id,
         "mode":p.get("mode","LIVE"),"workspaces":p["workspaces"],"inputs":{},
         "profiles":p.get("profiles",{}),"allow_codex_public_fixture":p.get("allow_codex_public_fixture",False)}
    root=p["root"]; bindings=p.get("inputs",{})
    try:
        rp=Path(root)
        require(rp.resolve()==rp and rp.is_dir() and not rp.is_symlink(),"SCOPED_INPUT_UNAVAILABLE")
        if "stats" in intents:
            src=bindings.get("numbers.csv")
            if type(src) is str:src={"path":src}
            require(exact(src,{"path"},{"sha256"}),"SCOPED_INPUT_UNAVAILABLE")
            meta,body=local_input(root,src["path"],4096,True)
            require("sha256" not in src or src["sha256"]==meta["sha256"],"INPUT_CHANGED")
            ctx["inputs"]["numbers.csv"]={**meta,"data":body.decode("ascii")}
        if "scene" in intents:
            src=bindings.get("source.blend")
            require(exact(src,{"path","object"},{"sha256"}) and match(KEY,src["object"]),"SCOPED_INPUT_UNAVAILABLE")
            meta,_=local_input(root,src["path"],67108864,False)
            require("sha256" not in src or src["sha256"]==meta["sha256"],"INPUT_CHANGED")
            ctx["inputs"]["source.blend"]={**meta,"object":src["object"]}
    except Denied as e:return None,str(e)
    except (OSError,ValueError,TypeError):return None,"SCOPED_INPUT_UNAVAILABLE"
    r=planner.plan_task(text,ctx)
    if r["status"]!="PLANNED":return None,r["reason"]
    require(planner.validate_plan(r) and len(dump(r))<=PLAN_MAX,"PLAN_INVALID_OR_OVERSIZE")
    return r,None


class Store:
    def __init__(self,state,*,create=True):
        base=Path(state).absolute()
        require(create or (base/"stage6-intake.sqlite").exists(),"NO_INTAKE_STATE")
        if os.name=="nt":
            from win_security import assert_private
            assert_private(base,directory=True)
        else:
            if not base.exists():base.mkdir(mode=0o700,parents=True,exist_ok=True)
            s=base.lstat()
            require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and base.resolve()==base and
                    not s.st_mode&0o022,"UNSAFE_INTAKE_DIRECTORY")
        self.base=base
        self.path=base/"stage6-intake.sqlite"
        if not self.path.exists():
            require(create,"NO_INTAKE_STATE")
            try:
                if os.name=="nt":
                    from win_security import create_private_file
                    create_private_file(self.path)
                    fd=None
                else:fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            except FileExistsError:pass
            else:
                if fd is not None:os.close(fd)
        if os.name=="nt":
            from win_security import assert_private
            assert_private(self.path)
        else:
            m=self.path.lstat()
            require(stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and m.st_nlink==1 and
                    not m.st_mode&0o077 and self.path.resolve()==self.path,"UNSAFE_INTAKE_DATABASE")
        if not create:
            with self.conn() as c:
                require(c.execute("PRAGMA application_id").fetchone()[0]==APP_ID,"UNSAFE_INTAKE_DATABASE")
            return
        with self.conn(write=True) as c:
            appid=c.execute("PRAGMA application_id").fetchone()[0]
            if appid==0:
                tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                require(tables<={"intake_requests"},"UNSAFE_INTAKE_DATABASE")
                c.execute(f"PRAGMA application_id={APP_ID}")
            else:
                require(appid==APP_ID,"UNSAFE_INTAKE_DATABASE")
            c.execute("""CREATE TABLE IF NOT EXISTS intake_requests(
                      seq INTEGER PRIMARY KEY, request_id TEXT UNIQUE NOT NULL, project TEXT NOT NULL,
                      nonce TEXT NOT NULL, config_sha TEXT NOT NULL, request_sha TEXT NOT NULL,
                      text_redacted TEXT NOT NULL, status TEXT NOT NULL, reason TEXT, plan TEXT,
                      checkpoint TEXT, checkpoint_sha TEXT, resume_of TEXT, created REAL NOT NULL,
                      updated REAL NOT NULL, UNIQUE(project,nonce))""")
            if "updated" not in {r[1] for r in c.execute("PRAGMA table_info(intake_requests)")}:
                c.execute("ALTER TABLE intake_requests ADD COLUMN updated REAL")
                c.execute("UPDATE intake_requests SET updated=created")

    @contextmanager
    def conn(self,write=False):
        from contextlib import nullcontext
        scope=nullcontext()
        if os.name=="nt":
            from win_security import sqlite_guard
            scope=sqlite_guard(self.path)
        with scope:
            c=sqlite3.connect(self.path.as_uri()+("?mode=rw" if write else "?mode=ro"),uri=True,
                              timeout=4,isolation_level=None)
            c.row_factory=sqlite3.Row
            try:
                c.execute("PRAGMA trusted_schema=OFF")
                if write:c.execute("BEGIN IMMEDIATE")
                yield c
                if write:c.commit()
            except BaseException:
                if c.in_transaction:c.rollback()
                raise
            finally:c.close()

    def find(self,project_id,ident,c=None):
        def query(conn):return conn.execute(
            "SELECT * FROM intake_requests WHERE project=? AND request_id=?",(project_id,ident)).fetchone()
        if c is not None:return query(c)
        with self.conn() as conn:return query(conn)

    def newest_resume(self,project_id,stamp,c=None,exclude=None):
        def query(conn):return conn.execute(
            """SELECT * FROM intake_requests WHERE project=? AND config_sha=? AND resume_of IS NULL
               AND checkpoint IS NOT NULL AND status IN ('PLANNED','WAITING','RUNNING','CHECKPOINTED')
               AND (? IS NULL OR request_id<>?)
               ORDER BY CASE status WHEN 'PLANNED' THEN 1 ELSE 0 END, updated DESC, seq DESC LIMIT 1""",(project_id,stamp,exclude,exclude)).fetchone()
        if c is not None:return query(c)
        with self.conn() as conn:return query(conn)


def stamped(p):
    return sha(p)


def checkpoint_of(record):
    if record["checkpoint"] is None:return None
    cp=json.loads(record["checkpoint"])
    require(sha(cp)==record["checkpoint_sha"] and exact(cp,{"revision","phase","next_action"},
            {"node_id","receipt_sha256"}) and type(cp["revision"]) is int and cp["revision"]>0 and
            cp["phase"] in PHASES and cp["next_action"] in ACTIONS,"CHECKPOINT_INTEGRITY")
    return cp


def snapshot(record,stamp,*,reused=False):
    changed=record["config_sha"]!=stamp
    cp=checkpoint_of(record)
    code="PROJECT_REVISION_CHANGED" if changed else record["reason"]
    out={"schema":SCHEMA,"status":"BLOCKED" if changed else record["status"],"project_id":record["project"],
         "request_id":record["request_id"],"reused":reused,"dispatch_allowed":False}
    if code:
        fallback=("Автомаршрут остановлен на проверке входа или параметров.",
                  "Сверьте ограничения зарегистрированного проекта и скорректируйте запрос.")
        out["reason"]=code; out["explanation"],out["next_action"]=REASONS.get(code,fallback)
    elif cp is not None:
        out["checkpoint"]=cp;out["next_action"]=cp["next_action"]
    if record["resume_of"] is not None and not changed:
        out["resume_request_id"]=record["resume_of"]
    if record["plan"] is not None and not changed:
        plan=json.loads(record["plan"])
        require(planner.validate_plan(plan),"PLAN_STATE_INTEGRITY")
        out["plan_sha256"]=plan["plan_sha256"]
        out["planned_nodes"]=len(plan["nodes"])
    return out


def _submit(store,p,project_id,text,nonce):
    require(match(NONCE,nonce) and not any(p.search(nonce) for p in SECRET_PATTERNS),"INVALID_NONCE")
    text,redacted=redact_request(text)
    digest=sha({"redacted":redacted,"text":text}); stamp=stamped(p)
    def previous(c):
        return c.execute("SELECT * FROM intake_requests WHERE project=? AND nonce=?",(project_id,nonce)).fetchone()
    def reused(record):
        require(digest==record["request_sha"],"NONCE_CONFLICT")
        return snapshot(record,stamp,reused=True)
    with store.conn() as c:
        old=previous(c)
        if old is not None:return reused(old)
    key=str(uuid4()); resume_request=bool(RESUME.fullmatch(text)) and not redacted
    result,reason=(None,"SENSITIVE_REQUEST_REDACTED") if redacted else (
        (None,None) if resume_request else build_plan(text,p,project_id,key))
    with store.conn(write=True) as c:
        old=previous(c)
        if old is not None:return reused(old)
        require(c.execute("SELECT count(*) FROM intake_requests").fetchone()[0]<STATE_CAP,"INTAKE_CAP_REACHED")
        prior=store.newest_resume(project_id,stamp,c) if resume_request else None
        resume=prior["request_id"] if prior else None
        if resume_request and prior is None:reason="NO_CHECKPOINT"
        if result is not None:
            status="PLANNED"
            cp={"revision":1,"phase":"PLANNED","next_action":"REGISTER_AND_OBSERVE_READY_NODES"}
        elif resume:
            status="CONTINUATION_AVAILABLE"
            cp=checkpoint_of(prior)
        else:
            status="BLOCKED";cp=None
        c.execute("""INSERT INTO intake_requests(request_id,project,nonce,config_sha,request_sha,text_redacted,
                  status,reason,plan,checkpoint,checkpoint_sha,resume_of,created,updated)
                  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (key,project_id,nonce,stamp,digest,text,status,reason,dump(result) if result else None,
                   dump(cp) if cp else None,sha(cp) if cp else None,resume,time.time(),time.time()))
        return snapshot(store.find(project_id,key,c),stamp)


def load_plan(state,config,project_id,request_id):
    """Trusted local coordinator only. Never expose under tools/list."""
    require(is_uuid(request_id),"INVALID_REQUEST_ID")
    p=project(config,project_id);r=Store(state,create=False).find(project_id,request_id)
    require(r is not None,"UNKNOWN_REQUEST")
    require(r["config_sha"]==stamped(p),"PROJECT_REVISION_CHANGED")
    if r["resume_of"]:
        r=Store(state,create=False).find(project_id,r["resume_of"])
        require(r is not None and r["config_sha"]==stamped(p),"UNKNOWN_REQUEST")
    require(r["plan"] is not None,"NO_EXECUTABLE_PLAN")
    plan=json.loads(r["plan"])
    require(planner.validate_plan(plan),"PLAN_STATE_INTEGRITY")
    return plan


def record_checkpoint(state,config,project_id,request_id,expected_revision,phase,next_action,*,node_id,receipt_sha256):
    """Trusted completion/runner seam. Events/caps from MCP callers cannot promote status."""
    require(is_uuid(request_id) and is_uuid(node_id) and match(SHA,receipt_sha256) and
            type(expected_revision) is int and expected_revision>0 and phase in PHASES and
            next_action in ACTIONS,"INVALID_CHECKPOINT_RECEIPT")
    plan=load_plan(state,config,project_id,request_id)
    require(any(n["task_id"]==node_id for n in plan["nodes"]),"CHECKPOINT_NODE_SCOPE")
    require(phase!="VERIFIED" or (node_id==plan["final_task_id"] and next_action=="RETURN_VERIFIED_RESULT"),
            "CHECKPOINT_FINAL_PROOF_REQUIRED")
    require(next_action not in ("RETURN_VERIFIED_RESULT","REGISTER_AND_OBSERVE_READY_NODES") or
            (phase=="VERIFIED" and next_action=="RETURN_VERIFIED_RESULT"),"CHECKPOINT_PHASE_MISMATCH")
    require(phase!="PLANNED","CHECKPOINT_CANNOT_RESTART")
    store=Store(state,create=False); p=project(config,project_id); stamp=stamped(p)
    with store.conn(write=True) as c:
        r=store.find(project_id,request_id,c)
        require(r is not None and r["resume_of"] is None and r["config_sha"]==stamp,"CHECKPOINT_OWNER_SCOPE")
        prior=checkpoint_of(r)
        require(prior is not None and prior["revision"]==expected_revision,"CHECKPOINT_REVISION_CONFLICT")
        require(r["status"] not in ("VERIFIED","BLOCKED"),"CHECKPOINT_ALREADY_TERMINAL")
        cp={"revision":expected_revision+1,"phase":phase,"next_action":next_action,
            "node_id":node_id,"receipt_sha256":receipt_sha256}
        c.execute("UPDATE intake_requests SET status=?,checkpoint=?,checkpoint_sha=?,updated=? WHERE request_id=?",
                  (phase,dump(cp),sha(cp),time.time(),request_id))
        return snapshot(store.find(project_id,request_id,c),stamp)


def handle(name,args,state,config):
    """Only these three typed tools are safe to expose through the local MCP server."""
    try:
        require(type(name) is str and name in CLI_NAMES,"UNKNOWN_INTAKE_TOOL")
        if name=="submit_request":
            require(exact(args,{"project_id","text","nonce"}),"INVALID_TOOL_ARGUMENTS")
        elif name=="get_request_status":
            require(exact(args,{"project_id","request_id"}) and is_uuid(args["request_id"]),"INVALID_TOOL_ARGUMENTS")
        else:
            require(exact(args,{"project_id"},{"request_id"}) and
                    ("request_id" not in args or is_uuid(args["request_id"])),"INVALID_TOOL_ARGUMENTS")
        pid=args["project_id"]; p=project(config,pid); stamp=stamped(p)
        if name=="submit_request":return _submit(Store(state),p,pid,args["text"],args["nonce"])
        try:store=Store(state,create=False)
        except Denied as e:
            if str(e)!="NO_INTAKE_STATE":raise
            raise Denied("UNKNOWN_REQUEST" if "request_id" in args else "NO_CHECKPOINT")
        row=store.find(pid,args["request_id"]) if "request_id" in args else store.newest_resume(pid,stamp)
        require(row is not None,"UNKNOWN_REQUEST" if "request_id" in args else "NO_CHECKPOINT")
        if name=="continue_request" and row["resume_of"] and row["config_sha"]==stamp:
            row=store.find(pid,row["resume_of"]);require(row is not None,"UNKNOWN_REQUEST")
        out=snapshot(row,stamp,reused=True)
        if name=="continue_request":
            out["continue_only_same_request"]=True
            if out["status"] not in ("VERIFIED","BLOCKED") and "checkpoint" in out:
                out["status"]="CONTINUATION_AVAILABLE"
        return out
    except Denied as e:
        code=str(e)
        out={"schema":SCHEMA,"status":"BLOCKED","reason":code,"dispatch_allowed":False}
        if code in REASONS:out["explanation"],out["next_action"]=REASONS[code]
        return out
    except (OSError,sqlite3.Error,ValueError,TypeError,AttributeError,KeyError,OverflowError):
        return {"schema":SCHEMA,"status":"BLOCKED","reason":"INTAKE_STATE_OR_CATALOG_UNAVAILABLE","dispatch_allowed":False}
