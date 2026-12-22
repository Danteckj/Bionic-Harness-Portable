"""Harness 3.0 optional native-work extension for the existing Stage6 MCP.
No model server, arbitrary shell, Bionic DB access, or automatic permission changes.
All writes use the existing intake registry or ProjectMemory.
"""
from pathlib import Path
import hashlib,json,os,re,shutil,stat,time,uuid
import stage6_intake as intake
from stage4_memory import ProjectMemory,Scope

VERSION="3.0.0-rc1"
MODES={"MOCK":0,"OFFLINE":1,"LIVE":2,"AUTHOR":3}
FAMILIES={
 "simple":([],[]),
 "software":(["react-typescript-vite","local-fastapi-worker"],["AGENTS.md","docs/handoff.md","graphify-out/GRAPH_REPORT.md"]),
 "frontend":(["react-typescript-vite"],["AGENTS.md","DESIGN.md","docs/handoff.md","graphify-out/GRAPH_REPORT.md"]),
 "backend":(["local-fastapi-worker"],["AGENTS.md","docs/handoff.md","graphify-out/GRAPH_REPORT.md"]),
 "blender":([],["AGENTS.md","docs/handoff.md"]),
 "character":([],["AGENTS.md","docs/handoff.md"]),
 "comfyui":(["comfyui-core","model-compatibility","workflow-layout"],["AGENTS.md","docs/handoff.md"]),
 "diagnostics":([],["AGENTS.md","docs/handoff.md"]),
 "research":([],["AGENTS.md","docs/handoff.md"]),
}
SECRET_NAME=re.compile(r"(?i)(?:^|[._-])(?:env|secret|credentials?|tokens?|password|id_rsa|id_ed25519|privateassets)(?:$|[._-])")
HEX=re.compile(r"^[0-9a-f]{64}$")
KEY=re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")
def require(ok,code):
    if not ok: raise ValueError(code)
def obj(o,keys,optional=()):
    require(type(o) is dict and set(keys)<=o.keys()<=set(keys)|set(optional),"INVALID_FIELDS")
def txt(s,maxlen=2500):
    require(type(s) is str and 0<len(s.encode("utf-8"))<=maxlen and bool(s.strip()),"INVALID_TEXT")
    v,red=intake.redact_request(s)
    require(not red,"SENSITIVE_TEXT")
    return v
def ident(s):
    require(type(s) is str and KEY.fullmatch(s),"INVALID_ID")
    return s
def hash_ok(s):return isinstance(s,str) and bool(HEX.fullmatch(s))
def digest(b):return hashlib.sha256(b).hexdigest()
def json_text(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def pairs(xs):
    d={}
    for k,v in xs:
        require(k not in d,"DUPLICATE_KEY");d[k]=v
    return d
def parse(s):
    return json.loads(s,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("INVALID_NUMBER")))
def root_for(p):
    r=Path(p["root"])
    require(r.is_dir() and r.resolve()==r,"PROJECT_ROOT_UNAVAILABLE")
    return r
def safe_rel(s):
    require(type(s) is str and 0<len(s)<=512 and "\\" not in s and ":" not in s,"BAD_PATH")
    parts=s.split("/")
    require(all(x and x not in (".","..") and not x.startswith(".") and not SECRET_NAME.search(x) for x in parts) and len(parts)<=24,"PATH_NOT_OFFERED")
    require(not any(x in ("node_modules","__pycache__","PrivateAssets") for x in parts),"PATH_NOT_OFFERED")
    if os.name=="nt":
        require(not any(x.casefold() in ("node_modules","__pycache__","privateassets") for x in parts),"PATH_NOT_OFFERED")
        from win_security import path_parts
        path_parts("C:\\"+"/".join(parts))
    return parts

def safe_read(root,rel,cap=1024*1024):
    # Mac/POSIX MCP. No traversal, link following, device files or unbounded reads.
    parts=safe_rel(rel)
    if os.name=="nt":
        from win_security import safe_read as native_read
        return native_read(Path(root).joinpath(*parts),cap)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=nxt
        f=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        with os.fdopen(f,"rb") as h:
            a=os.fstat(h.fileno())
            require(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,"UNSAFE_OR_LARGE_FILE")
            data=h.read(cap+1);b=os.fstat(h.fileno());c=os.stat(parts[-1],dir_fd=fd,follow_symlinks=False)
            key=lambda t:(t.st_ino,t.st_dev,t.st_size,t.st_mtime_ns,t.st_ctime_ns)
            require(len(data)==a.st_size and key(a)==key(b)==key(c),"FILE_CHANGED")
            return data
    finally:os.close(fd)

def context_budget(data):
    obj(data,["window","used","source"],["project_warn","project_rotate"])
    w,u,src=data["window"],data["used"],data["source"]
    require(type(w) is int and w>0 and src in ("engine","bionic_estimate","unknown"),"INVALID_CONTEXT")
    require(u is None or type(u) is int and u>=0,"INVALID_CONTEXT")
    require((src=="unknown")== (u is None),"INVALID_CONTEXT_SOURCE")
    warn=min(int(w*.7),160000);rotate=min(int(w*.8),180000)
    if "project_warn" in data:require(type(data["project_warn"]) is int and data["project_warn"]>0,"INVALID_CONTEXT");warn=min(warn,data["project_warn"])
    if "project_rotate" in data:require(type(data["project_rotate"]) is int and data["project_rotate"]>0,"INVALID_CONTEXT");rotate=min(rotate,data["project_rotate"])
    warn=min(warn,rotate)
    return dict(status="OK",source=src,used=u,window=w,checkpoint_at=warn,rotate_at=rotate,
                advice="UNKNOWN" if u is None else "HANDOFF" if u>=rotate else "CHECKPOINT" if u>=warn else "CONTINUE",
                measured=src=="engine",source_independently_verified=False,enforced=False)

def qa_plan(family,paths,risk):
    require(family in FAMILIES and risk in ("low","normal","high"),"INVALID_PROFILE")
    require(type(paths) is list and len(paths)<=30,"INVALID_PATHS")
    for p in paths:safe_rel(p)
    if family=="simple":return ["verify_requested_result"]
    if family in ("software","frontend","backend"):
        out=["reproduce_if_defect","syntax_or_types","targeted_tests","related_tests","final_regression","criteria"]
        if family=="frontend" or any(Path(x).suffix in (".tsx",".jsx",".css") for x in paths):out.insert(-1,"ui_check_if_required")
    elif family in ("blender","character"):out=["single_visible_preview","geometry_and_rig_if_required","criteria"]
    elif family=="comfyui":out=["graph_inputs_and_nodes","one_small_artifact_if_authorized","criteria"]
    else:out=["verify_sources","criteria"]
    if risk=="high":out.insert(-1,"independent_review")
    return out

class Adaptive:
    def __init__(self,state,config):self.state=Path(state);self.config=config
    def scope(self,pid):
        p=intake.project(self.config,pid)
        return p,root_for(p)
    def store(self):
        s=intake.Store(self.state)
        with s.conn(write=True) as c:
            c.execute("""CREATE TABLE IF NOT EXISTS h3_native(
                request_id TEXT PRIMARY KEY REFERENCES intake_requests(request_id),
                immutable TEXT NOT NULL, immutable_sha TEXT NOT NULL, progress TEXT NOT NULL,
                proof TEXT NOT NULL)""")
        return s
    def fetch(self,s,c,pid,task,p):
        require(intake.is_uuid(task),"INVALID_TASK")
        r=s.find(pid,task,c);require(r is not None,"UNKNOWN_REQUEST")
        require(r["config_sha"]==intake.stamped(p),"PROJECT_REVISION_CHANGED")
        m=c.execute("SELECT * FROM h3_native WHERE request_id=?",(task,)).fetchone()
        require(m is not None,"EXISTING_TYPED_TASK_USE_STAGE6")
        immutable=json.loads(m["immutable"]);require(intake.sha(immutable)==m["immutable_sha"],"MISSION_INTEGRITY")
        cp=intake.checkpoint_of(r)
        return r,immutable,cp,json.loads(m["progress"]),json.loads(m["proof"])
    def view(self,r,imm,cp,progress,proof):
        return dict(status="OK",mission_status=r["status"].removeprefix("H3_"),request_id=r["request_id"],project_id=r["project"],
                    revision=cp["revision"],goal=r["text_redacted"],**imm,progress=progress,proof=proof,
                    auto_dispatch=False,execution_scope="NATIVE_ADVISORY_ONLY",
                    accepted=r["status"]=="H3_VERIFIED")
    def open(self,pid,p,d):
        obj(d,["nonce","goal","criteria","family","configuration","constraints","next_action"])
        nonce="h3-"+ident(d["nonce"]);goal=txt(d["goal"])
        criteria=d["criteria"];require(type(criteria) is list and 1<=len(criteria)<=8,"INVALID_CRITERIA")
        seen=set();clean=[]
        for item in criteria:
            obj(item,["id","description","mode"]);k=ident(item["id"]);require(k not in seen and item["mode"] in MODES,"INVALID_CRITERION");seen.add(k)
            clean.append(dict(id=k,description=txt(item["description"],400),mode=item["mode"]))
        require(d["family"] in FAMILIES,"INVALID_PROFILE")
        imm=dict(criteria=clean,family=d["family"],configuration=txt(d["configuration"],600),constraints=txt(d["constraints"],700))
        progress=dict(next_action=txt(d["next_action"],600),last_verified="",blocker=None,refs=[])
        stamp=intake.stamped(p);sig=intake.sha({"goal":goal,"immutable":imm})
        s=self.store()
        with s.conn(write=True) as c:
            old=c.execute("SELECT * FROM intake_requests WHERE project=? AND nonce=?",(pid,nonce)).fetchone()
            if old:
                require(old["request_sha"]==sig,"NONCE_CONFLICT")
                return self.view(*self.fetch(s,c,pid,old["request_id"],p))
            require(c.execute("SELECT count(*) FROM intake_requests").fetchone()[0]<intake.STATE_CAP,"INTAKE_CAP_REACHED")
            task=str(uuid.uuid4());cp=dict(revision=1,phase="RUNNING",next_action="CHECK_SAME_EXECUTION_STATUS")
            c.execute("""INSERT INTO intake_requests(request_id,project,nonce,config_sha,request_sha,text_redacted,status,reason,plan,checkpoint,checkpoint_sha,resume_of,created,updated)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (task,pid,nonce,stamp,sig,goal,"H3_RUNNING",None,None,intake.dump(cp),intake.sha(cp),None,time.time(),time.time()))
            c.execute("INSERT INTO h3_native VALUES(?,?,?,?,?)",(task,json_text(imm),intake.sha(imm),json_text(progress),"{}"))
            return self.view(*self.fetch(s,c,pid,task,p))
    def status(self,pid,p,d):
        obj(d,["request_id"]);s=self.store()
        with s.conn() as c:return self.view(*self.fetch(s,c,pid,d["request_id"],p))
    def list_missions(self,pid,p,d):
        obj(d,[],["limit"])
        limit=d.get("limit",10)
        require(type(limit)is int and 1<=limit<=16,"INVALID_LIMIT")
        s=self.store()
        with s.conn() as c:
            rows=c.execute("""SELECT i.request_id,i.status,i.config_sha,i.text_redacted,m.progress
                              FROM h3_native m JOIN intake_requests i ON i.request_id=m.request_id
                              WHERE i.project=? ORDER BY i.updated DESC LIMIT ?""",(pid,limit)).fetchall()
            return dict(status="OK",missions=[dict(request_id=r[0],state=r[1].removeprefix("H3_"),config_current=r[2]==intake.stamped(p),
               goal=r[3][:200],next_action=json.loads(r[4])["next_action"][:200]) for r in rows])
    def checkpoint(self,pid,p,d):
        obj(d,["request_id","revision","next_action","last_verified","refs"],["blocker","invalidate"])
        s=self.store();task=d["request_id"]
        with s.conn(write=True) as c:
            r,imm,cp,old,proof=self.fetch(s,c,pid,task,p)
            require(type(d["revision"]) is int and d["revision"]==cp["revision"],"REVISION_CONFLICT")
            require(r["status"]!="H3_VERIFIED","ALREADY_ACCEPTED")
            refs=d["refs"];require(type(refs)is list and len(refs)<=6,"INVALID_REFS")
            for ref in refs:safe_rel(ref)
            progress=dict(next_action=txt(d["next_action"],600),last_verified=txt(d["last_verified"],600),
                          blocker=txt(d["blocker"],400) if d.get("blocker") else None,refs=refs)
            invalid=d.get("invalidate",[])
            require(type(invalid)is list and all(type(x)is str and any(y["id"]==x for y in imm["criteria"]) for x in invalid),"INVALID_CRITERION")
            for key in invalid:proof.pop(key,None)
            status="WAITING" if progress["blocker"] else "CHECKPOINTED"
            new=dict(revision=cp["revision"]+1,phase=status,next_action="RESOLVE_BLOCKER" if progress["blocker"] else "CHECK_SAME_EXECUTION_STATUS")
            c.execute("UPDATE intake_requests SET status=?,checkpoint=?,checkpoint_sha=?,updated=? WHERE request_id=?",
                      ("H3_"+status,intake.dump(new),intake.sha(new),time.time(),task))
            c.execute("UPDATE h3_native SET progress=?,proof=? WHERE request_id=?",(json_text(progress),json_text(proof),task))
            return self.view(*self.fetch(s,c,pid,task,p))
    def attach_reviewed(self,pid,p,root,d):
        """Trusted operator/independent verifier CLI only. Never exposed as an MCP tool.
        Evidence hashes prove file identity. Reviewer attests the semantic check."""
        obj(d,["request_id","revision","criterion","mode","reviewer","artifact","sha256","finding"])
        require(d["mode"] in MODES and hash_ok(d["sha256"]),"INVALID_PROOF")
        artifact=d["artifact"];expected=d["sha256"]
        require(digest(safe_read(root,artifact,64*1024*1024))==expected,"ARTIFACT_CHANGED")
        reviewer=txt(d["reviewer"],120);finding=txt(d["finding"],500)
        s=self.store();task=d["request_id"]
        with s.conn(write=True) as c:
            r,imm,cp,progress,proof=self.fetch(s,c,pid,task,p)
            require(type(d["revision"])is int and d["revision"]==cp["revision"],"REVISION_CONFLICT")
            require(r["status"]!="H3_VERIFIED","ALREADY_ACCEPTED")
            criterion=next((x for x in imm["criteria"] if x["id"]==d["criterion"]),None)
            require(criterion is not None and d["mode"]==criterion["mode"],"INSUFFICIENT_PROOF_MODE")
            proof[d["criterion"]]=dict(mode=d["mode"],reviewer=reviewer,artifact=artifact,sha256=expected,finding=finding,at=time.time())
            # Recheck prior proofs at acceptance; a new artifact can invalidate an old test.
            complete=all(x["id"] in proof for x in imm["criteria"])
            valid=complete and not progress["blocker"]
            if valid:
                for v in proof.values():
                    try:valid=valid and digest(safe_read(root,v["artifact"],64*1024*1024))==v["sha256"]
                    except (OSError,ValueError):valid=False
            status="VERIFIED" if valid else ("WAITING" if progress["blocker"] else "CHECKPOINTED")
            cp=dict(revision=cp["revision"]+1,phase=status,next_action="RETURN_VERIFIED_RESULT" if valid else ("RESOLVE_BLOCKER" if progress["blocker"] else "VERIFY_EXPECTED_ARTIFACT"))
            c.execute("UPDATE intake_requests SET status=?,checkpoint=?,checkpoint_sha=?,updated=? WHERE request_id=?",
                      ("H3_"+status,intake.dump(cp),intake.sha(cp),time.time(),task))
            c.execute("UPDATE h3_native SET proof=? WHERE request_id=?",(json_text(proof),task))
            return self.view(*self.fetch(s,c,pid,task,p))
    def read_batch(self,root,d):
        obj(d,["files"])
        files=d["files"];require(type(files)is list and 1<=len(files)<=8,"INVALID_BATCH")
        result=[];budget=6500;seen=set()
        for f in files:
            obj(f,["path"],["known_sha256","start_line","line_count"])
            path=f["path"];safe_rel(path)
            start=f.get("start_line",1);count=f.get("line_count",60)
            require(type(start)is int and start>=1 and type(count)is int and 1<=count<=200,"INVALID_RANGE")
            require((path,start,count) not in seen,"DUPLICATE_RANGE");seen.add((path,start,count))
            known=f.get("known_sha256");require(known is None or hash_ok(known),"INVALID_HASH")
            try:
                raw=safe_read(root,path);sha=digest(raw);body=raw.decode("utf-8")
                require(not any(x.search(body) for x in intake.SECRET_PATTERNS),"SENSITIVE_FILE")
                lines=body.splitlines(keepends=True)
                text="".join(lines[start-1:start-1+count]);size=len(json.dumps(text,ensure_ascii=False).encode())
                if known==sha:
                    out=dict(state="UNCHANGED_CALLER_HAS_RANGE",sha256=sha)
                elif size>budget:
                    out=dict(state="USE_SMALLER_RANGE",sha256=sha,total_lines=len(lines))
                else:
                    budget-=size;out=dict(state="READ",sha256=sha,text=text,total_lines=len(lines))
                result.append(dict(path=path,start_line=start,line_count=count,**out))
            except (OSError,ValueError,UnicodeError):
                result.append(dict(path=path,state="UNAVAILABLE_OR_UNSAFE"))
        return dict(status="OK",files=result,note="known_sha256 only when caller still has this exact range in context")
    def assist(self,root,d):
        obj(d,["family"],["files","tools","changed","risk"])
        fam=d["family"];require(fam in FAMILIES,"INVALID_PROFILE")
        paths=d.get("files",[]);tools=d.get("tools",[])
        require(type(paths)is list and len(paths)<=16 and type(tools)is list and len(tools)<=12,"INVALID_PREFLIGHT")
        for t in tools:ident(t)
        outcomes=[]
        for path in paths:
            safe_rel(path)
            v=root/path
            outcomes.append(dict(path=path,present=v.exists() and v.resolve()==v and v.is_file()))
        skills,docs=FAMILIES[fam]
        existing=[]
        for skill in skills:
            p=root/".agents"/"skills"/skill/"SKILL.md"
            if p.is_file() and p.resolve()==p:existing.append(str(p.relative_to(root)))
        return dict(status="OK",file_checks=outcomes,tools={x:bool(shutil.which(x)) for x in tools},
                    docs=[x for x in docs if (root/x).is_file() and (root/x).resolve()==root/x],
                    skills=existing,qa_advice=qa_plan(fam,d.get("changed",[]),d.get("risk","normal")),
                    route_advice="use_existing_agent_router_and_approved_native_tools",
                    dispatch=False)
    def memory(self):
        # Use the sampled Stage6 ProjectMemory implementation, same directory as coordinator.
        return ProjectMemory(self.store().base)
    def recall(self,pid,p,d):
        obj(d,[],["limit"])
        return dict(status="OK",notes=self.memory().recall(Scope(pid,p["spec"]),categories=("error","success","decision"),limit=d.get("limit",6)))
    def learn_reviewed(self,pid,p,root,d):
        obj(d,["id","symptom","cause","fix","evidence","sha256","expected_revision"])
        name=ident(d["id"]);ref=d["evidence"]
        require(hash_ok(d["sha256"]) and digest(safe_read(root,ref,64*1024*1024))==d["sha256"],"EVIDENCE_CHANGED")
        # Trusted operator attests verified cause and fix. Exact project and spec scope.
        return self.memory().put(Scope(pid,p["spec"]),"error",name,"fact",
            {"code":txt(d["symptom"],520),"cause":txt(d["cause"],520),"fix":txt(d["fix"],520)},
            refs=(ref,"sha256:"+d["sha256"],"reviewed:"+time.strftime("%Y-%m-%d",time.gmtime())),expected=d["expected_revision"])
    def call(self,name,pid,d):
        try:
            p,root=self.scope(pid)
            if name=="mission_open":return self.open(pid,p,d)
            if name=="mission_status":return self.status(pid,p,d)
            if name=="mission_list":return self.list_missions(pid,p,d)
            if name=="mission_checkpoint":return self.checkpoint(pid,p,d)
            if name=="project_assist":
                out=self.assist(root,d)
                if d.get("family")!="simple":
                    try:out["experience"]=self.recall(pid,p,{"limit":3})["notes"]
                    except (ValueError,OSError):out["experience_unavailable"]=True
                return out
            if name=="context_budget":return context_budget(d)
            if name=="read_project_batch":return self.read_batch(root,d)
            if name=="experience_recall":return self.recall(pid,p,d)
            raise ValueError("UNKNOWN_ADAPTIVE_TOOL")
        except (ValueError,OSError,TypeError,KeyError) as e:
            reason=str(e)
            return dict(status="BLOCKED",reason=reason if re.fullmatch(r"[A-Z_]{1,70}",reason) else "INVALID_OR_UNAVAILABLE")
