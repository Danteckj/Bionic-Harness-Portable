"""Small, structured scope-aware records backed by Stage 3 Memory (not Bionic DBs)."""
from __future__ import annotations
from dataclasses import dataclass,asdict
import hashlib
import json
import re
from shared_memory import Memory, SECRET

# Category: fields, required fields. No raw conversation, tool result or arbitrary JSON blob.
SCHEMA={
    "project": ({"goal","summary","constraints"},{"goal"}),
    "task": ({"status","next_step","summary"},{"status"}),
    "decision": ({"choice","reason"},{"choice","reason"}),
    "tool": ({"tool_id","method","outcome"},{"tool_id","method"}),
    "error": ({"code","cause","fix"},{"code","cause"}),
    "success": ({"method","result"},{"method","result"}),
    "artifact": ({"relative_path","sha256","format"},{"relative_path","sha256"}),
    "checkpoint": ({"state","next_step","last_verified","artifact_id"},{"state","next_step"}),
    "model": ({"model_id","capability","result","mode","successes","trials"},{"model_id","capability","result","mode"}),
    "resource": ({"host","metric","value","unit","observed_at"},{"host","metric","value","unit","observed_at"}),
}
CATEGORIES=tuple(SCHEMA)
KINDS=("fact","approved","hypothesis")
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}\Z")
REF=re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:#-]{0,159}\Z")
BAD=re.compile(r"(?i)(?:authorization|password|api[_-]?key|session[_-]?token|access[_-]?token|secret)\s*[:=]|(?:^|\s)bearer\s+|-----BEGIN [^-]+KEY-----|https?://[^/\s]+@|gh[pousr]_[a-z0-9]{8,}|\bsk-[a-zA-Z0-9_-]{8,}")
def _valid_ref(val):
    return (isinstance(val,str) and REF.fullmatch(val) and not any(x in (".","..") for x in val.split("/"))
            and "://" not in val and not BAD.search(val) and not SECRET.search(val))
def _id(val):
    return isinstance(val,str) and bool(ID.fullmatch(val)) and not BAD.search(val) and not SECRET.search(val)
def _dump(o):
    return json.dumps(o,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False)
def _digest(obj):
    return hashlib.sha256(_dump(obj).encode()).hexdigest()
@dataclass(frozen=True)
class Scope:
    project:str
    spec:str  # immutable specification revision, e.g. v1.6.2
    task:str|None=None  # None only for project-level facts

def _scope(s):
    if (not isinstance(s,Scope) or not _id(s.project) or not _id(s.spec)
        or (s.task is not None and not _id(s.task))):raise ValueError("invalid scope")
    # Stored envelope carries full original identity; digest is a bounded DB index.
    return "s4-"+_digest(asdict(s))[:36]
def _address(cat,name,kind):
    if cat not in CATEGORIES or kind not in KINDS or not _id(name):raise ValueError("invalid address")
    return "%s-%s-%s"%(cat,kind,_digest(name)[:18])
def _values(cat,p):
    allow,need=SCHEMA[cat]
    if type(p) is not dict or not need.issubset(p) or not p.keys()<=allow: raise ValueError("invalid typed payload")
    for v in p.values():
        if isinstance(v,str):
            if (not v.strip() or len(v.encode())>640 or any(ord(c)<32 for c in v)
                or BAD.search(v) or SECRET.search(v)):raise ValueError("invalid or sensitive field")
        elif type(v) not in (int,float) or len(str(v))>30:raise ValueError("invalid scalar")
    for k in set(p)-{"value","successes","trials"}:
        if not isinstance(p[k],str):raise ValueError("expected text field")
    if cat=="artifact":
        path=p["relative_path"]
        if (not _valid_ref(path) or ":" in path or "//" in path or path.endswith("/") or
            not re.fullmatch(r"[a-f0-9]{64}",p["sha256"])):raise ValueError("invalid artifact descriptor")
    if cat=="model":
        if p["mode"] not in ("MOCK","OFFLINE","LIVE"):raise ValueError("unknown mode")
        if p["result"] not in ("PASS","FAIL","BLOCKED","NOT_RUN"):raise ValueError("unknown result")
        if ("successes" in p)!=("trials" in p):raise ValueError("incomplete trial counts")
        if "trials" in p and not (type(p["trials"]) is int and type(p["successes"]) is int
             and 0<=p["successes"]<=p["trials"]):raise ValueError("invalid trial counts")
    if cat=="resource" and type(p["value"]) not in (int,float):raise ValueError("numeric resource metric required")
def _parts(scope,category,name,kind,payload,refs):
    _scope(scope); _address(category,name,kind); _values(category,payload)
    if type(refs) not in (list,tuple) or len(refs)>6 or any(not _valid_ref(r) for r in refs):
        raise ValueError("invalid evidence reference")
    if kind!="hypothesis" and not refs:raise ValueError("evidence reference required")
    if len(set(refs))!=len(refs):raise ValueError("duplicate evidence reference")
    return dict(schema=1,scope=asdict(scope),category=category,name=name,kind=kind,payload=payload,refs=list(refs))

class ProjectMemory:
    """One writer contract for Bionic and Codex; caller authenticates trusted writes."""
    def __init__(self,base): self.store=Memory(base)
    def put(self,scope,category,name,kind,payload,*,expected=0,refs=()):
        """Append CAS revision. Does not verify artifacts or promote hypotheses automatically."""
        env=_parts(scope,category,name,kind,payload,refs)
        project=_scope(scope); key=_address(category,name,kind)
        # Collision/corruption must not silently overwrite an unrelated key.
        if expected: self.get(scope,category,name,kind)
        receipt=self.store.write(project,key,expected,_dump(env))
        return {"revision":receipt["revision"],"sha256":receipt["sha256"],"name":name}
    def _checked(self,scope,record):
        env=json.loads(record["body"])
        if type(env) is not dict or set(env)!={"schema","scope","category","name","kind","payload","refs"} or type(env["schema"]) is not int or env["schema"]!=1:
            raise ValueError("invalid stored envelope")
        if env["scope"]!=asdict(scope):raise ValueError("scope mismatch")
        if _address(env["category"],env["name"],env["kind"])!=record["key"]:raise ValueError("record address mismatch")
        _parts(scope,env["category"],env["name"],env["kind"],env["payload"],env["refs"])
        return dict(env,revision=record["revision"],sha256=record["sha256"])
    def get(self,scope,category,name,kind):
        env=self._checked(scope,self.store.read(_scope(scope),_address(category,name,kind)))
        if env["name"]!=name or env["kind"]!=kind or env["category"]!=category:raise ValueError("address collision")
        return env
    def recall(self,scope,*,categories=CATEGORIES,kinds=("fact","approved"),limit=8):
        """Latest revisions only, exact project/spec/task; hypotheses require explicit opt-in."""
        project=_scope(scope)
        if (type(limit) is not int or not 1<=limit<=16
            or type(categories) not in (list,tuple) or not categories or len(categories)>len(CATEGORIES)
            or type(kinds) not in (list,tuple) or not kinds or len(kinds)>len(KINDS)
            or any(c not in CATEGORIES for c in categories) or any(k not in KINDS for k in kinds)):
            raise ValueError("invalid recall filter")
        # No new table or mirrored values. Prefixes use allowlisted terms; all values are bound.
        prefixes=[c+"-"+k+"-*" for c in dict.fromkeys(categories) for k in dict.fromkeys(kinds)]
        sql=("select key from records where project=? and ("+" or ".join("key glob ?" for _ in prefixes)+
             ") group by key order by max(rowid) desc limit ?")
        with self.store.conn() as c: keys=c.execute(sql,(project,*prefixes,limit)).fetchall()
        return [self._checked(scope,self.store.read(project,k[0])) for k in keys]
