#!/usr/bin/env python3
"""Stage52 bounded Russian intake and immutable, typed DAG. Does not dispatch."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import unicodedata
from uuid import UUID

import agent_router
from stage51_registry import Registry, secure_read, decode

SCHEMA="stage52.plan/v1"
ROOT=Path(__file__).resolve().parent
LIMIT=32768
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
SHA=re.compile(r"[a-f0-9]{64}\Z")
NUM=r"[+-]?\d{1,2}(?:[.,]\d{1,3})?"
WORDS=re.compile(r"[a-zа-я0-9]+(?:\.[a-z0-9]+)?",re.I)
COLORS={"оранжевый":"#E66B24","синий":"#276ACD","красный":"#C43D3D","зелёный":"#319857","зеленый":"#319857"}
KINDS={"windows.csv_stats","codex.csv_check","comfy.image","blender.copy_edit","mac.verify_report"}
CODEX_WORDS=set(("codex кодекс кодексу попроси пусть в на отдельно независимо независимую независимый "
                 "проверку проверит проверь напиши написать пишет код скрипт тест тесты протестируй "
                 "сумму суммы количество итога результат результаты вычислений числа чисел те же исходные "
                 "и для по тот же csv numbers.csv положительные положительных из в файла файл независимой "
                 "проверки проверять отчета отчёта сделай используй реализуй использует тестами").split())
WINDOWS_WORDS=set(("пусть windows samedi винде виндовс на в возьми выбери отбери оставь учитывай только "
                   "положительные положительных строго числа чисел значения значений больше нуля из файла "
                   "файл csv numbers.csv таблицы таблице таблицу собери посчитает подсчитает вычислит посчитай "
                   "подсчитай вычисли суммируй найди сумму суммирует сумма количество строк чисел записей "
                   "сосчитай фильтруй отфильтруй подсчёт подсчет и а затем после этого сложи всех все").split())


class Denied(ValueError):
    pass


def need(ok,reason):
    if not ok: raise Denied(reason)


def matches(regex,x):
    return type(x) is str and bool(regex.fullmatch(x))


def exact(o,required,optional=()):
    return type(o) is dict and set(required)<=set(o)<=set(required)|set(optional)


def dump(o):
    return json.dumps(o,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def body_sha(o):
    return sha(dump(o))


def stable_id(value):
    return str(UUID(bytes=hashlib.sha256(dump(value)).digest()[:16],version=4))


def is_uuid(value):
    try:return type(value) is str and str(UUID(value))==value and UUID(value).version==4
    except ValueError:return False


def artifact(name,data):
    return {"name":name,"sha256":sha(data),"bytes":len(data)}


def description(value):
    return (type(value) is str and 0<len(value)<=200 and
            bool(re.fullmatch(r"[A-Za-zА-Яа-яЁё0-9 ,.!?«»()'_-]+",value)) and
            not re.search(r"(?i)sk-|парол|секрет|токен|(?:^|\W)(?:удали|выгрузи|скачай|запусти|отправь|переустанови|выполни|открой|shell|http|powershell)(?:\W|$)",value))


def parse_request(text):
    need(type(text) is str and 1<=len(text)<=1600 and all(c.isprintable() or c in "\r\n\t" for c in text),"INVALID_REQUEST")
    text=unicodedata.normalize("NFC",text)
    need(not re.search(r"[`\\|{}\[\]<>$]|://|(?i:password|bearer|секретн.*ключ)",text),"UNSAFE_REQUEST_SYNTAX")
    # Keep decimal points and filename suffixes; everything else must match an intent.
    parts=[p.strip().strip(" .!?") for p in re.split(r"[;\r\n]+|[.!?]\s+|"
        r",\s*(?=(?:а\s+)?(?:попроси\s+codex|пусть\s+codex|codex\s|затем\s+собери|"
        r"потом\s+собери|собери\s+(?:итоговый|общий|отч[её]т)))",text,flags=re.I) if p.strip(" .!?\t")]
    need(0<len(parts)<=9,"TOO_MANY_CLAUSES")
    intents={}
    for s in parts:
        z=" ".join(s.lower().split())
        z=re.sub(r"^(?:(?:пожалуйста|затем|потом|а|и)\s+)+","",z)
        bits=set(WORDS.findall(z))
        def put(k,v):
            need(k not in intents,"DUPLICATE_INTENT")
            intents[k]=v
        im=re.fullmatch(r"(?:создай|сгенерируй|сделай) (?:в comfyui )?(?:изображение|картинку) "
                        r"(\d{2,4})\s*[xх×]\s*(\d{2,4})(?: в comfyui)?\s*[:—-]\s*(.+)",z)
        if im and "comfyui" in z.split(":",1)[0]:
            w,h=int(im[1]),int(im[2]); desc=im[3]
            need(all(64<=v<=1024 and v%8==0 for v in (w,h)) and description(desc),"IMAGE_OUT_OF_BOUNDS")
            put("image",{"width":w,"height":h,"description":desc});continue
        bm=re.fullmatch(r"в (?:тестовой )?копии (?:blender[- ]?)?сцены сдвинь "
                        r"([a-z][a-z0-9_.-]{0,40}) на ("+NUM+r") по ([xyzхуз])"
                        r"(?:,\s*(?:увеличь|измени) (?:его )?высоту в ("+NUM+r") раза?)?"
                        r"(?:\s*[,]?\s*(?:и )?перекрась(?: его)? в ([а-яё]+|#[a-f0-9]{6}))?",z)
        if bm:
            obj,delta,axis,factor,color=bm.groups()
            axis={"х":"x","у":"y","з":"z"}.get(axis,axis)
            delta=float(delta.replace(",", ".")); factor=None if factor is None else float(factor.replace(",", "."))
            need(abs(delta)<=5 and delta!=0 and (factor is None or 0.1<=factor<=4),"SCENE_CHANGE_OUT_OF_BOUNDS")
            color=None if color is None else (color.upper() if color.startswith("#") else COLORS.get(color))
            need(bm[5] is None or color is not None,"UNKNOWN_SCENE_COLOR")
            put("scene",{"object_input":obj,"translation":{"axis":axis,"delta":delta},
                        "scale":None if factor is None else {"axis":"z","factor":factor},
                        "color":color,"preserve_other_objects":True});continue
        if z in ("остальные объекты не меняй","не меняй остальные объекты","остальное не меняй"):
            put("preserve",True);continue
        if re.fullmatch(r"(?:собери|сведи|выведи|подготовь) (?:общий |итоговый )?(?:отч[её]т|результат|итог)"
                       r"(?:\s+(?:на mac|на маке|на мак))?",z):
            put("summary",True);continue
        if "codex" in bits or bits&{"кодекс","кодексу"}:
            need(bits<=CODEX_WORDS and bool(bits&{"проверку","проверит","проверь","тест","тесты","скрипт","код"}),"UNSUPPORTED_CODEX_CLAUSE")
            put("code",{"positive":bool(bits&{"положительные","положительных"})});continue
        if bits&{"csv","numbers.csv","windows","винде","samedi","виндовс"}:
            need(bits<=WINDOWS_WORDS and not re.search(r"[^a-zа-яё .,:()«»-]",z) and
                 bool(bits&{"сумму","суммируй","суммирует","сложи"}),"UNSUPPORTED_WINDOWS_CLAUSE")
            positive=bool(bits&{"положительные","положительных"}) or "больше нуля" in z
            need("только" not in bits or positive,"AMBIGUOUS_CSV_FILTER")
            put("stats",{"positive":positive});continue
        raise Denied("UNSUPPORTED_OR_AMBIGUOUS_CLAUSE")
    need(any(k in intents for k in ("stats","image","scene")),"NO_SUPPORTED_DELIVERABLE")
    need("preserve" not in intents or "scene" in intents,"NO_TARGET_SCENE")
    need("code" not in intents or ("stats" in intents and
         (not intents["code"]["positive"] or intents["stats"]["positive"])),"CODEX_REQUIRES_MATCHING_CSV_SPEC")
    return intents


def csv_reference(c,positive):
    need(exact(c,{"data"},{"sha256","bytes"}) and type(c["data"]) is str,"MISSING_SCOPED_CSV")
    try:data=c["data"].encode("ascii")
    except UnicodeError:raise Denied("CSV_UNSUPPORTED_ENCODING")
    need(0<len(data)<=4096 and data.endswith(b"\n") and b'"' not in data and re.fullmatch(rb'[\x09\x0a\x0d\x20-\x7e]*',data),"CSV_OUT_OF_BOUNDS")
    try: rows=list(csv.reader(io.StringIO(c["data"],newline=""),strict=True))
    except csv.Error:raise Denied("CSV_MALFORMED")
    need(2<=len(rows)<=65 and rows[0]==["label","value"],"CSV_SCHEMA")
    seen=set(); numbers=[]
    for row in rows[1:]:
        need(len(row)==2 and re.fullmatch(r"[a-z][a-z0-9_]{0,31}",row[0]) and row[0] not in seen and
             re.fullmatch(r"-?(?:0|[1-9][0-9]{0,6})",row[1]),"CSV_INVALID_ROW")
        n=int(row[1]);need(abs(n)<=1000000,"CSV_VALUE_OUT_OF_BOUNDS")
        seen.add(row[0])
        if not positive or n>0:numbers.append(n)
    inp=artifact("numbers.csv",data)
    need(all(c[k]==inp[k] for k in ("sha256","bytes") if k in c),"CSV_SOURCE_INTEGRITY")
    result={"count":len(numbers),"sum":sum(numbers)}
    return inp,artifact("report.json",dump(result)+b"\n")


def scope(ctx):
    required={"project","spec","idempotency_key","mode","workspaces"}
    need(exact(ctx,required,{"inputs","profiles","allow_codex_public_fixture"}),"INVALID_TRUSTED_CONTEXT")
    need(all(matches(ID,ctx[k]) for k in ("project","spec","idempotency_key")) and
         type(ctx["mode"]) is str and ctx["mode"] in ("OFFLINE","MOCK","LIVE"),"INVALID_PROJECT_SCOPE")
    ws=ctx["workspaces"]
    need(exact(ws,{"mac"},{"samedi","codex","comfyui","blender"}) and all(matches(ID,v) for v in ws.values()),
         "INVALID_WORKSPACES")
    need(type(ctx.get("allow_codex_public_fixture",False)) is bool and
         exact(ctx.get("inputs",{}),set(),{"numbers.csv","source.blend"}) and
         exact(ctx.get("profiles",{}),set(),{"windows","comfy","blender"}),"INVALID_CATALOG")
    return ctx


def task_card(ctx,key,tid,parent,executor,execution,inference,model,workspace,expected,gpu_profile=None):
    need(workspace in ctx["workspaces"],"WORKSPACE_MISSING")
    card={"schema":"stage51.task/v1","project":ctx["project"],"spec":ctx["spec"],
          "idempotency_key":"s52-"+sha((ctx["idempotency_key"]+":"+key).encode())[:38],
          "executor":executor,"execution_host":execution,"inference_host":inference,
          "model":model,"workspace":ctx["workspaces"][workspace],"session_id":None,
          "task_id":tid,"parent_task_id":parent,
          "resource_requirements":({"gpu":True,"profile":gpu_profile} if gpu_profile else {"gpu":False}),
          "verification_policy":{"required":True,"mode":ctx["mode"],"artifact":expected}}
    need(agent_router.route_task(card)["status"]=="MANUAL_REQUIRED","TYPED_ROUTE_REJECTED")
    return card


def plan_task(text: str, context: dict) -> dict:
    try:
        ctx=scope(context); intents=parse_request(text)
        key=[ctx[k] for k in ("project","spec","idempotency_key")]
        root=stable_id(["plan",*key]); nodes=[]
        inputs=ctx.get("inputs",{}); profiles=ctx.get("profiles",{})
        def add(kind,backend,action,acceptance,depends_on=(),route=None,work=None):
            tid=stable_id([root,kind])
            identity=route or work or ({"execution_host":"samedi","inference_host":"none",
                "workspace":ctx["workspaces"]["samedi"]} if backend=="windows_typed_worker" else
                {"execution_host":"mac","inference_host":"none","workspace":ctx["workspaces"]["mac"]})
            node={"task_id":tid,"kind":kind,"execution_backend":backend,"action":action,"acceptance":acceptance,
                  "depends_on":list(depends_on),"task":route,"lease_task":work,
                  **{k:identity[k] for k in ("execution_host","inference_host","workspace")}}
            nodes.append(node)
            return tid
        if "stats" in intents:
            positive=intents["stats"]["positive"]; inp,out=csv_reference(inputs.get("numbers.csv"),positive)
            tid=stable_id([root,"windows.csv_stats"])
            win=profiles.get("windows",{"backend":"typed_worker"})
            need(exact(win,{"backend"},{"model","profile"}) and win["backend"] in ("typed_worker","native_bionic"),
                 "INVALID_WINDOWS_PROFILE")
            need("samedi" in ctx["workspaces"],"WORKSPACE_MISSING")
            operation="csv.sum_positive" if positive else "csv.sum"
            policy={"artifact":out,"required_checks":["content_hash","input_hash","worker_terminal","independent_check"]}
            if win["backend"]=="typed_worker":
                need(set(win)=={"backend"},"TYPED_WORKER_HAS_NO_MODEL_OR_GPU")
                job={"schema":"stage52.worker.job/v1","execution_host":"samedi","task_id":tid,
                     "operation":operation,"input":inp,"output":out}
                add("windows.csv_stats","windows_typed_worker",job,policy)
            else:
                need(set(win)=={"backend","model","profile"} and matches(ID,win["profile"]),"INVALID_WINDOWS_PROFILE")
                card=task_card(ctx,"windows.csv_stats",tid,root,"samedi_agent","samedi","samedi",
                               win["model"],"samedi",out,win["profile"])
                add("windows.csv_stats","native_bionic_windows",{"operation":operation,"input":inp},policy,route=card,work=card)
            if "code" in intents:
                need(ctx.get("allow_codex_public_fixture") is True,"CLOUD_FIXTURE_OPT_IN_REQUIRED")
                tid=stable_id([root,"codex.csv_check"])
                card=task_card(ctx,"codex.csv_check",tid,root,"codex","mac","cloud","codex-provider-default","codex",out)
                add("codex.csv_check","typed_codex",{"operation":"independent_recompute_csv",
                    "input":inp,"filter":"positive" if positive else "all",
                    "checks":["recompute_from_scoped_bytes","run_unit_tests","write_exact_json_report"]},
                    {"artifact":out,"required_checks":["tool_terminal","tests_passed","independent_recompute","content_hash"]},route=card)
        if "image" in intents:
            p=profiles.get("comfy")
            need(exact(p,{"workflow","profile","model"}) and matches(ID,p["workflow"]) and matches(ID,p["profile"]),
                 "APPROVED_COMFY_WORKFLOW_REQUIRED")
            params=intents["image"]; tid=stable_id([root,"comfy.image"])
            action={"operation":"typed_workflow_image","workflow":p["workflow"],"model":p["model"],
                    **params,"seed":int(sha(dump([root,params]))[:7],16),"on_ambiguous_submit":"reconcile_no_resubmit"}
            policy={"artifact":{"name":"output.png","width":params["width"],"height":params["height"],"format":"PNG"},
                    "required_checks":["workflow_terminal","format","dimensions","visual_review","independent_hash"]}
            # Hash this pre-render control ticket for the permit only, not the unknown PNG.
            ticket=artifact("plan-intent-v1.json",dump({"task_id":tid,"action":action,"acceptance":policy}))
            work=task_card(ctx,"comfy.image",tid,root,"comfyui","samedi","samedi",p["model"],"comfyui",ticket,p["profile"])
            add("comfy.image","existing_comfyui_workflow",action,policy,work=work)
        if "scene" in intents:
            p=inputs.get("source.blend"); fields=dict(intents["scene"])
            need(exact(p,{"sha256","bytes","object"}) and matches(SHA,p["sha256"]) and
                 type(p["bytes"]) is int and 0<p["bytes"]<=67108864 and matches(ID,p["object"]) and
                 p["object"].casefold()==fields.pop("object_input"),"SCOPED_SCENE_TARGET_REQUIRED")
            need("blender" in ctx["workspaces"],"WORKSPACE_MISSING")
            backend=profiles.get("blender",{"execution_host":"mac"})
            need(exact(backend,{"execution_host"},{"profile"}) and backend["execution_host"] in ("mac","samedi"),
                 "INVALID_BLENDER_PROFILE")
            need((backend["execution_host"]=="samedi" and matches(ID,backend.get("profile"))) or
                 (backend["execution_host"]=="mac" and "profile" not in backend),"BLENDER_GPU_PROFILE_REQUIRED")
            tid=stable_id([root,"blender.copy_edit"])
            operation={"object":p["object"],**fields}
            action={"operation":"isolated_scene_edit","params":operation,
                    "input":{"name":"source.blend","sha256":p["sha256"],"bytes":p["bytes"]}}
            policy={"artifact":{"name":"updated.blend","format":"BLEND"},
                    "required_checks":["tool_terminal","source_unchanged","expected_transform","untouched_objects","visual_review","independent_hash"]}
            ticket=artifact("plan-intent-v1.json",dump({"task_id":tid,"action":action,"acceptance":policy}))
            work=task_card(ctx,"blender.copy_edit",tid,root,"blender",backend["execution_host"],"none",
                           None,"blender",ticket,backend.get("profile"))
            add("blender.copy_edit","isolated_blender_runner",action,policy,work=work)
        final_id=stable_id([root,"mac.verify_report"])
        add("mac.verify_report","deterministic_mac",
            {"operation":"aggregate_verified_receipts","report_requested":"summary" in intents},
            {"artifact":{"name":"acceptance.json","format":"JSON"},
             "required_checks":["all_dependencies_verified","independent_scope_hash_check","no_repeated_dispatch"]},
            [n["task_id"] for n in nodes])
        payload={"schema":SCHEMA,"status":"PLANNED","parent_task_id":root,"final_task_id":final_id,
                 "scope":{k:ctx[k] for k in ("project","spec","idempotency_key","mode")},"nodes":nodes,
                 "dispatch_allowed":False}
        payload["plan_sha256"]=body_sha(payload)
        need(validate_plan(payload),"INVALID_DAG")
        return payload
    except (Denied,TypeError,KeyError,AttributeError,ValueError,OverflowError) as e:
        return {"schema":SCHEMA,"status":"BLOCKED",
                "reason":str(e) if isinstance(e,Denied) else "INVALID_REQUEST_OR_CONTEXT",
                "nodes":[],"dispatch_allowed":False}


def artifact_descriptor(o,name):
    return exact(o,{"sha256","bytes","name"}) and o["name"]==name and matches(SHA,o["sha256"]) and (
        type(o["bytes"]) is int and 0<o["bytes"]<=67108864)


def action_valid(n):
    k=n["kind"]; a=n["action"]; p=n["acceptance"]
    if not exact(p,{"artifact","required_checks"}) or not type(p["required_checks"]) is list:return False
    if k=="windows.csv_stats":
        if not artifact_descriptor(p["artifact"],"report.json") or p["required_checks"]!=[
            "content_hash","input_hash","worker_terminal","independent_check"]:return False
        if n["execution_backend"]=="windows_typed_worker":
            if not exact(a,{"schema","execution_host","task_id","operation","input","output"}) or (
                a["schema"]!="stage52.worker.job/v1" or a["task_id"]!=n["task_id"] or a["execution_host"]!="samedi" or
                a["output"]!=p["artifact"] or n["task"] is not None or n["lease_task"] is not None):return False
        elif n["execution_backend"]=="native_bionic_windows":
            if not exact(a,{"operation","input"}) or n["task"] is None or n["lease_task"]!=n["task"] or (
                n["task"]["executor"]!="samedi_agent" or n["task"]["verification_policy"]["artifact"]!=p["artifact"]):return False
        else:return False
        return a["operation"] in ("csv.sum","csv.sum_positive") and artifact_descriptor(a["input"],"numbers.csv")
    if k=="codex.csv_check":
        return (n["execution_backend"]=="typed_codex" and exact(a,{"operation","input","filter","checks"}) and
                a["operation"]=="independent_recompute_csv" and a["filter"] in ("positive","all") and
                a["checks"]==["recompute_from_scoped_bytes","run_unit_tests","write_exact_json_report"] and
                p["required_checks"]==["tool_terminal","tests_passed","independent_recompute","content_hash"] and
                artifact_descriptor(a["input"],"numbers.csv") and artifact_descriptor(p["artifact"],"report.json") and
                n["task"] is not None and n["task"]["executor"]=="codex" and n["lease_task"] is None and
                p["artifact"]==n["task"]["verification_policy"]["artifact"])
    if k=="comfy.image":
        if not (n["execution_backend"]=="existing_comfyui_workflow" and
                exact(a,{"operation","workflow","model","description","width","height","seed","on_ambiguous_submit"}) and
                a["operation"]=="typed_workflow_image" and a["on_ambiguous_submit"]=="reconcile_no_resubmit" and
                matches(ID,a["workflow"]) and description(a["description"]) and
                all(type(v) is int and 64<=v<=1024 and v%8==0 for v in (a["width"],a["height"])) and
                type(a["seed"]) is int and 0<=a["seed"]<2**28 and n["task"] is None and n["lease_task"] is not None and
                n["lease_task"]["executor"]=="comfyui" and n["lease_task"]["model"]==a["model"] and
                p["artifact"]=={"name":"output.png","width":a["width"],"height":a["height"],"format":"PNG"} and
                p["required_checks"]==["workflow_terminal","format","dimensions","visual_review","independent_hash"]):return False
    if k=="blender.copy_edit":
        if not (n["execution_backend"]=="isolated_blender_runner" and exact(a,{"operation","params","input"}) and
                a["operation"]=="isolated_scene_edit" and artifact_descriptor(a["input"],"source.blend") and
                exact(a["params"],{"object","translation","scale","color","preserve_other_objects"}) and
                matches(ID,a["params"]["object"]) and a["params"]["preserve_other_objects"] is True and
                n["task"] is None and n["lease_task"] is not None and n["lease_task"]["executor"]=="blender" and
                p["artifact"]=={"name":"updated.blend","format":"BLEND"} and p["required_checks"]==[
                    "tool_terminal","source_unchanged","expected_transform","untouched_objects","visual_review","independent_hash"]):return False
        t=a["params"]["translation"]; s=a["params"]["scale"]; c=a["params"]["color"]
        if not (exact(t,{"axis","delta"}) and t["axis"] in ("x","y","z") and
                type(t["delta"]) in (int,float) and 0<abs(t["delta"])<=5 and
                (s is None or (exact(s,{"axis","factor"}) and s["axis"]=="z" and
                 type(s["factor"]) in (int,float) and 0.1<=s["factor"]<=4)) and
                (c is None or matches(re.compile(r"#[A-F0-9]{6}"),c))):return False
    if k in ("comfy.image","blender.copy_edit"):
        return n["lease_task"]["verification_policy"]["artifact"]==artifact(
            "plan-intent-v1.json",dump({"task_id":n["task_id"],"action":a,"acceptance":p}))
    if k=="mac.verify_report":
        return (n["execution_backend"]=="deterministic_mac" and exact(a,{"operation","report_requested"}) and
                a["operation"]=="aggregate_verified_receipts" and type(a["report_requested"]) is bool and
                n["task"] is None and n["lease_task"] is None and p["artifact"]=={"name":"acceptance.json","format":"JSON"} and
                p["required_checks"]==["all_dependencies_verified","independent_scope_hash_check","no_repeated_dispatch"])
    return False


def validate_plan(plan):
    """Check integrity and an acyclic scope-bound plan; only planner consumes trusted catalog."""
    try:
        if not exact(plan,{"schema","status","parent_task_id","final_task_id","scope","nodes","dispatch_allowed","plan_sha256"}):return False
        if plan["schema"]!=SCHEMA or plan["status"]!="PLANNED" or plan["dispatch_allowed"] is not False:return False
        if body_sha({k:v for k,v in plan.items() if k!="plan_sha256"})!=plan["plan_sha256"]:return False
        root=plan["parent_task_id"]; nodes=plan["nodes"]
        if not is_uuid(root) or not isinstance(nodes,list) or not 2<=len(nodes)<=5:return False
        scope_=plan["scope"]
        if not exact(scope_,{"project","spec","mode","idempotency_key"}) or scope_["mode"] not in ("LIVE","MOCK","OFFLINE"):return False
        if not all(matches(ID,scope_[k]) for k in ("project","spec","idempotency_key")):return False
        if root!=stable_id(["plan",scope_["project"],scope_["spec"],scope_["idempotency_key"]]):return False
        seen=set()
        for i,n in enumerate(nodes):
            if not exact(n,{"task_id","kind","execution_backend","action","acceptance","depends_on","task","lease_task","execution_host","inference_host","workspace"}):return False
            t=n["task_id"]; k=n["kind"]; deps=n["depends_on"]
            if k not in KINDS or t!=stable_id([root,k]) or t in seen or type(deps) is not list:return False
            if len(set(deps))!=len(deps) or not set(deps)<=seen:return False
            if k=="mac.verify_report":
                if i!=len(nodes)-1 or set(deps)!=seen:return False
            elif deps:return False
            if not matches(ID,n["workspace"]):return False
            if n["task"] is None and n["lease_task"] is None:
                if n["execution_host"]!=("samedi" if k=="windows.csv_stats" else "mac") or n["inference_host"]!="none":
                    return False
            for card in (n["task"],n["lease_task"]):
                if card is not None and (agent_router.route_task(card)["status"]!="MANUAL_REQUIRED" or
                    card["task_id"]!=t or card["parent_task_id"]!=root or any(card[x]!=scope_[x] for x in ("project","spec"))
                    or card["verification_policy"]["mode"]!=scope_["mode"] or
                    any(card[x]!=n[x] for x in ("execution_host","inference_host","workspace"))):return False
            if not action_valid(n):return False
            seen.add(t)
        return plan["final_task_id"]==nodes[-1]["task_id"] and nodes[-1]["kind"]=="mac.verify_report"
    except (TypeError,KeyError,ValueError,OverflowError):
        return False


def register_plan(plan, registry):
    """Store immutable DAG + exact result cards in the same Stage51 database, no execution."""
    need(validate_plan(plan) and type(registry) is Registry,"INVALID_PLAN_OR_REGISTRY")
    if plan["scope"]["mode"]=="LIVE":
        need(ROOT in registry.base.resolve().parents,"LIVE_PLAN_REQUIRES_ISOLATED_STAGE52")
    data=dump(plan)
    need(len(data)<=LIMIT,"PLAN_STORAGE_BOUND")
    with registry.conn(write=True) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS stage52_plan(
                   plan_id TEXT PRIMARY KEY, digest TEXT NOT NULL, plan TEXT NOT NULL)""")
        old=db.execute("SELECT digest,plan FROM stage52_plan WHERE plan_id=?",(plan["parent_task_id"],)).fetchone()
        if old is not None:
            need(old[0]==plan["plan_sha256"] and old[1]==data.decode("ascii"),"PLAN_IDEMPOTENCY_CONFLICT")
            return {"status":"REGISTERED","reused":True,"parent_task_id":plan["parent_task_id"],"dispatch_allowed":False}
        need(db.execute("SELECT count(*) FROM stage52_plan").fetchone()[0]<64,"PLAN_REGISTRY_CAP")
        db.execute("INSERT INTO stage52_plan VALUES(?,?,?)",(plan["parent_task_id"],plan["plan_sha256"],data.decode("ascii")))
        for n in plan["nodes"]:
            if n["task"] is not None:registry.register_in(db,n["task"])
    return {"status":"REGISTERED","reused":False,"parent_task_id":plan["parent_task_id"],"dispatch_allowed":False}


def ready_nodes(plan, trusted_states):
    """Release prerequisite-independent intents only. Never returns an execution grant."""
    need(validate_plan(plan) and type(trusted_states) is dict,"INVALID_PLAN_OR_STATES")
    accepted=set(); out=[]
    for n in plan["nodes"]:
        tid=n["task_id"]; proof=trusted_states.get(tid)
        if proof is not None:
            if (type(proof) is dict and proof.get("status")=="VERIFIED" and proof.get("task_id")==tid and
                proof.get("plan_sha256")==plan["plan_sha256"] and matches(SHA,proof.get("receipt_sha256")) and
                type(proof.get("checks")) in (list,tuple) and len(proof["checks"])<=24 and
                all(type(c) is str for c in proof["checks"]) and
                set(n["acceptance"]["required_checks"])<=set(proof["checks"]) and
                set(n["depends_on"])<=accepted):
                expected=n["acceptance"]["artifact"].get("sha256")
                if matches(SHA,proof.get("artifact_sha256")) and (expected is None or expected==proof["artifact_sha256"]):
                    accepted.add(tid)
            # Even uncertain/stale state must be reconciled, not requeued.
            continue
        if set(n["depends_on"])<=accepted:out.append(tid)
    return out


def preflight_node(plan,node_id,**trusted_probe_options):
    need(validate_plan(plan),"INVALID_PLAN")
    n=next((x for x in plan["nodes"] if x["task_id"]==node_id),None)
    need(n is not None,"UNKNOWN_NODE")
    if n["lease_task"] is None:
        return {"status":"NOT_REQUIRED","task_id":node_id,"dispatch_allowed":False}
    return agent_router.inspect_shared_gpu(n["lease_task"],**trusted_probe_options)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--request",required=True,type=Path)
    p.add_argument("--context",required=True,type=Path)
    args=p.parse_args(argv)
    try: out=plan_task(secure_read(args.request,8192).decode("utf-8"),decode(secure_read(args.context,LIMIT)))
    except (OSError,ValueError,UnicodeError):out={"schema":SCHEMA,"status":"BLOCKED","reason":"INTAKE_UNREADABLE","nodes":[],"dispatch_allowed":False}
    print(json.dumps(out,ensure_ascii=False,sort_keys=True))
    return 0 if out["status"]=="PLANNED" else 2


if __name__=="__main__":
    raise SystemExit(main())
