"""Portable, dry-run-first installer for the existing Bionic MCP gateway.
No model/API/server startup. Native apply requires Windows, explicit idle gate,
same signed-in OS account, private NTFS install/state and existing Bionic paths.
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, sys, uuid, subprocess, base64, types, ipaddress
from urllib.parse import urlsplit
from pathlib import Path
from dataclasses import dataclass

SKILLS=("bionic-workflow-discipline","bionic-harness-current","bionic-goal-context")
LEGACY_SKILL_SOURCE="current/skills/harness-current/SKILL.md"
SKILL_FILES={f"skills/{s}/SKILL.md" for s in SKILLS}|{
    "skills/bionic-workflow-discipline/references/context-budget.md",
    "skills/bionic-workflow-discipline/references/evidence-and-work-card.md"}
BEGIN=b"<!-- BEGIN BIONIC-HARNESS OWNED -->"
END=b"<!-- END BIONIC-HARNESS OWNED -->"
HEX=re.compile(r"^[0-9a-f]{64}$")
OWNED_SOURCE=re.compile(r"^(current|shared)/[A-Za-z0-9_]+\.py$")
REQUIRED={"current/"+x+".py" for x in ("adaptive_cli","adaptive_runtime","agent_router","completion_guard","engine_observer",
    "guards","harness","install_user_skill","lean_resume","plan_task","project_context","reconcile","rollout","shared_memory",
    "stage4_analyzer","stage4_memory","stage4_recovery","stage4_resources","stage51_registry","stage6_checks","stage6_gateway",
    "stage6_intake","stage6_visual","supervisor_guards","supervisor_live","supervisor_native_handoff","supervisor_operator",
    "supervisor_recovery","telemetry","token_profiler","verify_stage6_client","win_security","windows_worker")}
REQUIRED.add("shared/session_analytics.py")
MCP_NAME="Bionic Harness Current"

def deny(reason): raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def pairs(values):
    out={}
    for k,v in values:
        if k in out:deny("DUPLICATE_JSON_KEY")
        out[k]=v
    return out
def parse(raw):return json.loads(raw.decode("utf-8-sig"),object_pairs_hook=pairs,parse_constant=lambda _:deny("INVALID_NUMBER"))
def encode(obj):return (json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False)+"\n").encode("utf-8")
def canonical(obj):return json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")

def portable_read(path:Path,cap=4*1024*1024):
    # Pure fake-home planner on non-Windows; native apply always uses Win32.
    if not path.exists():return None
    if path.is_symlink() or not path.is_file() or path.resolve()!=path.absolute() or path.stat().st_size>cap:deny("UNSAFE_FILE")
    return path.read_bytes()

def owned_hash(entry):return sha(canonical(entry))
def merge_mcp(raw, desired, receipt):
    old=parse(raw)
    if type(old)is not dict or set(old)!={"servers"} or type(old["servers"])is not list:deny("UNKNOWN_MCP_SCHEMA")
    servers=old["servers"]
    if any(type(x)is not dict or type(x.get("name"))is not str for x in servers):deny("UNKNOWN_MCP_ENTRY")
    own=[i for i,x in enumerate(servers) if x["name"].casefold()==desired["name"].casefold()]
    if len(own)>1:deny("DUPLICATE_OWNED_MCP")
    if len(own)==0:
        script=desired["connection"]["args"][0]
        for x in servers:
            connection=x.get("connection")
            args=connection.get("args") if type(connection)is dict else None
            if (desired["name"]!=MCP_NAME and x["name"].casefold()==MCP_NAME.casefold()) or (
                type(args)is list and args and type(args[0])is str and args[0].casefold()==script.casefold()):
                deny("POSSIBLE_EXISTING_HARNESS")
        item={**desired,"id":str(uuid.uuid4())}
        result={**old,"servers":[*servers,item]}
        return encode(result),owned_hash(item),True
    idx=own[0];prev=servers[idx]
    if type(prev.get("id"))is not str or type(prev.get("enabled"))is not bool:deny("UNKNOWN_OWNED_MCP")
    item={**desired,"id":prev["id"],"enabled":prev["enabled"]}
    if prev==item:return raw,owned_hash(prev),False
    if receipt.get("mcp_sha256")!=owned_hash(prev):deny("UNOWNED_MCP_CONFLICT")
    result={**old,"servers":[x if i!=idx else item for i,x in enumerate(servers)]}
    if any(a!=b for i,(a,b) in enumerate(zip(servers,result["servers"])) if i!=idx):deny("UNRELATED_MCP_CHANGED")
    return encode(result),owned_hash(item),True

def merge_workspace(raw,template,prior):
    raw=raw or b""
    if BEGIN in template or END in template:deny("INVALID_WORKSPACE_TEMPLATE")
    block=BEGIN+b"\n"+template.rstrip()+b"\n"+END
    count=(raw.count(BEGIN),raw.count(END))
    if count==(0,0):
        if raw.strip()==template.strip() and raw.strip():return block+b"\n",sha(block)
        if template.strip() and template.strip() in raw:deny("UNMARKED_WORKSPACE_ALREADY_CONTAINS_TEMPLATE")
        # Preserve original bytes exactly; append one owned block.
        added=(b"\n\n" if raw else b"")+block+b"\n"
        return raw+added,sha(block)
    if count!=(1,1):deny("AMBIGUOUS_WORKSPACE_BLOCK")
    start=raw.index(BEGIN);end=raw.index(END)+len(END)
    if end<=start:deny("INVALID_WORKSPACE_BLOCK")
    old=raw[start:end]
    if old==block:return raw,sha(block)
    if prior.get("workspace_block_sha256")!=sha(old):deny("UNOWNED_WORKSPACE_BLOCK")
    return raw[:start]+block+raw[end:],sha(block)

def validate_runtime(raw):
    cfg=parse(raw)
    if type(cfg)is not dict or set(cfg)!={"projects"} or type(cfg["projects"])is not dict or not 1<=len(cfg["projects"])<=16:
        deny("INVALID_RUNTIME_SCHEMA")
    for pid,p in cfg["projects"].items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}",pid) or type(p)is not dict:deny("INVALID_PROJECT")
        if not {"root","spec","workspaces","allowed_workflows"}<=set(p)<= {"root","spec","workspaces","allowed_workflows","mode","inputs","profiles","allow_codex_public_fixture"}:
            deny("INVALID_PROJECT")
        if type(p["root"])is not str or not re.match(r"^[A-Za-z]:[\\/]",p["root"]):deny("PROJECT_ROOT_MUST_BE_WINDOWS_ABSOLUTE")
        if type(p["allowed_workflows"])is not list or type(p["workspaces"])is not dict:deny("INVALID_PROJECT")
    return cfg

@dataclass(frozen=True)
class Change:
    key:str
    path:Path
    before:bytes|None
    after:bytes
    def changed(self):return self.before!=self.after

def plan(repo,manifest,root,home,python,runtime,checks,reader=portable_read,mcp_name=MCP_NAME,skip_workspace=False,host_profile=None):
    for p in (repo,root,home,python,manifest,runtime):
        if not p.is_absolute():deny("ABSOLUTE_PATH_REQUIRED")
    if root==home or root in home.parents or root==repo or root in repo.parents or repo in root.parents or (home/".lmstudio") in root.parents or root==home/".lmstudio":
        deny("INSTALL_ROOT_OVERLAP")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9 _.-]{0,63}",mcp_name):deny("INVALID_MCP_NAME")
    mf=parse(reader(manifest) or b"")
    if type(mf)is not dict or not REQUIRED <= set(mf):deny("INCOMPLETE_SOURCE_MANIFEST")
    selected={k for k in mf if OWNED_SOURCE.fullmatch(k) and not Path(k).name.startswith("test_")}
    selected|=SKILL_FILES
    if LEGACY_SKILL_SOURCE in mf:selected.add(LEGACY_SKILL_SOURCE)
    selected|={"workspace/AGENTS.md"} if not skip_workspace else set()
    for rel in selected:
        h=mf.get(rel)
        if type(h)is not str or not HEX.fullmatch(h.lower()):deny("BAD_SOURCE_MANIFEST")
    receipt_path=root/"install-receipt.json"
    previous=reader(receipt_path)
    receipt=parse(previous) if previous is not None else {}
    if previous is not None and (type(receipt)is not dict or receipt.get("schema")!="bionic.portable-install/v1"):
        deny("INVALID_OWNERSHIP_RECEIPT")
    if receipt.get("mcp_name",mcp_name)!=mcp_name:deny("OWNED_MCP_NAME_CHANGED")
    old_files=receipt.get("files",{})
    if type(old_files)is not dict:deny("INVALID_OWNERSHIP_RECEIPT")
    result=[];owned={}
    def add(key,path,data,*,config=False):
        before=reader(path)
        if before is not None and before!=data and (config or old_files.get(key)!=sha(before)):
            deny("EXISTING_FILE_NOT_OWNED" if not config else "LOCAL_CONFIG_CONFLICT")
        result.append(Change(key,path,before,data));owned[key]=sha(data)
    for rel in sorted(selected):
        data=reader(repo/Path(rel))
        if data is None or sha(data)!=mf[rel].lower():deny("SOURCE_HASH_MISMATCH")
        if rel.startswith(("current/","shared/")):add(rel,root/Path(rel),data)
        elif rel.startswith("skills/"):add(rel,home/".lmstudio"/Path(rel),data)
        else:
            wp=home/".lmstudio/apps/bionic/workspace/AGENTS.md";before=reader(wp)
            merged,block_hash=merge_workspace(before,data,receipt)
            result.append(Change("workspace",wp,before,merged))
    raw=reader(runtime)
    if raw is None:deny("RUNTIME_CONFIG_REQUIRED")
    validate_runtime(raw)
    add("config/runtime.json",root/"current/config/runtime.json",raw,config=True)
    checkraw=reader(checks) if checks else b'{"projects":{}}\n'
    if checkraw is None:deny("CHECKS_CONFIG_REQUIRED")
    val=parse(checkraw)
    if type(val)is not dict or set(val)!={"projects"} or type(val["projects"])is not dict:deny("INVALID_CHECKS_SCHEMA")
    add("config/checks.json",root/"current/config/checks.json",checkraw,config=True)
    if host_profile is not None:
        if not host_profile.is_absolute():deny("ABSOLUTE_PATH_REQUIRED")
        hostraw=reader(host_profile)
        if hostraw is None:deny("HOST_PROFILE_REQUIRED")
        hp=parse(hostraw)
        fields={"schema","ssh_alias","host","gpu_name","gpu_uuid","lm_link_peer"}
        if type(hp)is not dict or not fields<=set(hp)<=fields|{"comfy_queue_url"} or hp["schema"]!="bionic.host-profile/v1":
            deny("INVALID_HOST_PROFILE")
        if any(type(hp[k])is not str for k in fields) or not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}",hp[k]) for k in ("ssh_alias","host")):
            deny("INVALID_HOST_PROFILE")
        if not re.fullmatch(r"GPU-[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}",hp["gpu_uuid"]):
            deny("INVALID_HOST_PROFILE")
        if not all(0<len(hp[k])<=128 and hp[k].isascii() and hp[k].isprintable() for k in ("gpu_name","lm_link_peer")):
            deny("INVALID_HOST_PROFILE")
        url=hp.get("comfy_queue_url")
        if url is not None:
            if type(url)is not str or len(url)>128:deny("INVALID_COMFY_QUEUE_URL")
            u=urlsplit(url)
            if u.scheme!="http" or u.path!="/queue" or u.port!=8188 or u.username or u.password or u.query or u.fragment or not u.hostname:deny("INVALID_COMFY_QUEUE_URL")
            ip=ipaddress.ip_address(u.hostname)
            if ip.version!=4 or not (ip.is_loopback or any(ip in ipaddress.ip_network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))) or url!=f"http://{ip}:8188/queue":
                deny("INVALID_COMFY_QUEUE_URL")
        add("config/host-profile.json",root/"current/config/host-profile.json",hostraw,config=True)
    mcp=home/".lmstudio/apps/bionic/.internal/ng-mcp.json";before=reader(mcp)
    if before is None:deny("EXISTING_NATIVE_MCP_CONFIG_REQUIRED")
    desired={"name":mcp_name,"description":"Scoped Project Supervisor 3.2.1, local stdio","enabled":True,
             "connection":{"type":"stdio","command":str(python),"args":[str(root/"current/stage6_gateway.py"),"--adaptive","--config",str(root/"current/config/runtime.json"),"--state",str(root/"state")],"env":{"PYTHONUTF8":"1","PYTHONDONTWRITEBYTECODE":"1"}}}
    merged,mcp_hash,_=merge_mcp(before,desired,receipt)
    result.append(Change("mcp",mcp,before,merged))
    newreceipt={"schema":"bionic.portable-install/v1","files":owned,"mcp_name":mcp_name,"mcp_sha256":mcp_hash}
    if not skip_workspace:newreceipt["workspace_block_sha256"]=block_hash
    elif "workspace_block_sha256" in receipt:newreceipt["workspace_block_sha256"]=receipt["workspace_block_sha256"]
    result.append(Change("receipt",receipt_path,previous,encode(newreceipt)))
    if len({str(x.path).casefold() for x in result})!=len(result):deny("DESTINATION_COLLISION")
    return result

class Native:
    def __init__(self,repo,home,manifest):
        if os.name!="nt":deny("WINDOWS_NATIVE_REQUIRED")
        # Only load native helper bytes pinned by the operator's release manifest.
        mf=parse(portable_read(manifest) or b"")
        src=repo/"current/win_security.py";raw=portable_read(src)
        if raw is None or sha(raw)!=str(mf.get("current/win_security.py","")).lower():deny("NATIVE_HELPER_HASH_MISMATCH")
        ws=types.ModuleType("win_security");ws.__file__=str(src)
        exec(compile(raw,str(src),"exec"),ws.__dict__)
        self.ws=ws
        if Path(os.environ["USERPROFILE"]).resolve()!=home.resolve():deny("CURRENT_OS_ACCOUNT_REQUIRED")
        self.ps=Path(ws.system_dir())/"System32/WindowsPowerShell/v1.0/powershell.exe"
        with ws.open_chain(self.ps,read=True):pass
    def reader(self,path):
        if not os.path.lexists(path):return None
        return self.ws.safe_read(path,4*1024*1024)
    def psrun(self,script,data):
        env={k:os.environ[k] for k in ("SystemRoot","WINDIR","USERPROFILE","LOCALAPPDATA","TEMP","TMP") if k in os.environ}
        env["BH_INSTALL_PAYLOAD"]=base64.b64encode(encode(data)).decode("ascii")
        prefix="$ErrorActionPreference='Stop';$x=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:BH_INSTALL_PAYLOAD))|ConvertFrom-Json;"
        cmd=[str(self.ps),"-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",base64.b64encode((prefix+script).encode("utf-16le")).decode("ascii")]
        with self.ws.open_chain(self.ps,read=True):
            r=subprocess.run(cmd,env=env,capture_output=True,timeout=20,check=False)
        if r.returncode:deny("NATIVE_ACL_PROVISION_FAILED")
    def owner(self,path):
        self.psrun("$s=[Security.Principal.WindowsIdentity]::GetCurrent().User;$a=Get-Acl -LiteralPath $x.path;$a.SetOwner($s);Set-Acl -LiteralPath $x.path -AclObject $a;",{"path":str(path)})
    def mkdir_root(self,root):
        if os.path.lexists(root):
            self.ws.assert_private(root,directory=True);return
        with self.ws.open_chain(root.parent,directory=True,private=True):
            self.psrun("""if(Test-Path -LiteralPath $x.path){throw 'EXISTS'};$s=[Security.Principal.WindowsIdentity]::GetCurrent().User;$a=[Security.AccessControl.DirectorySecurity]::new();$a.SetOwner($s);$a.SetAccessRuleProtection($true,$false);
foreach($id in @($s,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){$r=[Security.AccessControl.FileSystemAccessRule]::new($id,'FullControl','ContainerInherit,ObjectInherit','None','Allow');$a.AddAccessRule($r)}
[IO.DirectoryInfo]::new($x.path).Create($a)""",{"path":str(root)})
        self.ws.assert_private(root,directory=True)
    def private_dir(self,path):
        if os.path.lexists(path):self.ws.assert_private(path,directory=True);return
        self.ws.assert_private(path.parent,directory=True)
        with self.ws.open_chain(path.parent,directory=True,private=True):
            path.mkdir(exist_ok=False);self.owner(path)
        self.ws.assert_private(path,directory=True)
    def ensure(self,path,anchor):
        if path==anchor:self.ws.assert_private(path,directory=True);return
        if anchor not in path.parents:deny("OUTSIDE_INSTALL_SCOPE")
        self.ensure(path.parent,anchor);self.private_dir(path)
    def atomic(self,path,data,expected):
        with self.ws.open_chain(path.parent,directory=True,private=True):
            # fail if existing object/ACL changed; do not overwrite links/unowned user file
            if os.path.lexists(path):self.ws.assert_private(path)
            if self.reader(path)!=expected:deny("DESTINATION_CHANGED")
            tmp=path.with_name(path.name+".staged-"+uuid.uuid4().hex)
            self.ws.create_private_file(tmp)
            try:
                self.owner(tmp)
                with tmp.open("wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
                if self.ws.safe_read(tmp,len(data),private=True)!=data:deny("WRITE_VERIFY_FAILED")
                if self.reader(path)!=expected:deny("DESTINATION_CHANGED")
                os.replace(tmp,path)
                if self.ws.safe_read(path,len(data),private=True)!=data:deny("INSTALL_VERIFY_FAILED")
            finally:
                if os.path.lexists(tmp):self.ws.assert_private(tmp);tmp.unlink()

def apply(native,changes,root,home):
    # pre-provision before any content, never change existing ACL or user projects.
    native.mkdir_root(root)
    for name in ("current","shared","state","rollback"):native.private_dir(root/name)
    native.private_dir(root/"current/config")
    for x in changes:
        if root in x.path.parents: native.ensure(x.path.parent,root)
        else:
            app=home/".lmstudio"
            # Requires existing Bionic installation. No app data recreation.
            native.ws.assert_private(app,directory=True)
            native.ensure(x.path.parent,app)
        if x.before is not None:native.ws.assert_private(x.path)
    todo=[x for x in changes if x.changed()]
    if not todo:return {"status":"NO_CHANGE","changed":0}
    backup=root/"rollback"/("install-"+uuid.uuid4().hex);native.private_dir(backup)
    records=[]
    for i,x in enumerate(todo):
        old=None
        if x.before is not None:
            old=f"{i:04d}.before"
            native.atomic(backup/old,x.before,None)
        records.append({"key":x.key,"path":str(x.path),"before_sha256":sha(x.before) if x.before is not None else None,"backup":old,"after_sha256":sha(x.after)})
    native.atomic(backup/"receipt.json",encode({"schema":"bionic.rollback/v1","changes":records}),None)
    applied=[]
    try:
        # registry/receipt last; no app restart or new network listener.
        for x in todo:applied.append(x);native.atomic(x.path,x.after,x.before)
    except BaseException:
        for x in reversed(applied):
            try:
                if native.reader(x.path)!=x.after:continue
                if x.before is None:
                    native.ws.assert_private(x.path);x.path.unlink()
                else:native.atomic(x.path,x.before,x.after)
            except (OSError,ValueError):pass
        raise
    return {"status":"CONFIGURED_NOT_LIVE","changed":len(todo),"rollback_receipt":str(backup/"receipt.json")}

def rollback_destination(key,root,home):
    if (OWNED_SOURCE.fullmatch(key) and not Path(key).name.startswith("test_")) or key==LEGACY_SKILL_SOURCE:return root/Path(key)
    if key in SKILL_FILES:return home/".lmstudio"/Path(key)
    if key in {"config/runtime.json","config/checks.json","config/host-profile.json"}:return root/"current"/Path(key)
    fixed={"workspace":home/".lmstudio/apps/bionic/workspace/AGENTS.md","mcp":home/".lmstudio/apps/bionic/.internal/ng-mcp.json","receipt":root/"install-receipt.json"}
    if key not in fixed:deny("ROLLBACK_UNKNOWN_DESTINATION")
    return fixed[key]

def rollback(native,receipt_path,root,home):
    if receipt_path.name!="receipt.json" or receipt_path.parent.parent!=root/"rollback" or not re.fullmatch(r"install-[0-9a-f]{32}",receipt_path.parent.name):
        deny("ROLLBACK_RECEIPT_SCOPE")
    native.ws.assert_private(receipt_path.parent,directory=True)
    data=parse(native.ws.safe_read(receipt_path,1024*1024,private=True))
    if type(data)is not dict or set(data)!={"schema","changes"} or data["schema"]!="bionic.rollback/v1" or type(data["changes"])is not list:
        deny("INVALID_ROLLBACK_RECEIPT")
    rows=[];seen=set()
    for r in data["changes"]:
        if type(r)is not dict or set(r)!={"key","path","before_sha256","backup","after_sha256"} or r["key"] in seen:deny("INVALID_ROLLBACK_RECEIPT")
        seen.add(r["key"]);dst=rollback_destination(r["key"],root,home)
        if str(dst).casefold()!=str(r["path"]).casefold():deny("ROLLBACK_DESTINATION_MISMATCH")
        native.ws.assert_private(dst)
        after=native.reader(dst)
        if after is None or sha(after)!=r["after_sha256"]:deny("ROLLBACK_TARGET_CHANGED")
        prior=None
        if r["backup"] is not None:
            if not re.fullmatch(r"[0-9]{4}\.before",r["backup"]):deny("ROLLBACK_BACKUP_SCOPE")
            prior=native.ws.safe_read(receipt_path.parent/r["backup"],4*1024*1024,private=True)
            if sha(prior)!=r["before_sha256"]:deny("ROLLBACK_BACKUP_HASH_MISMATCH")
        elif r["before_sha256"] is not None:deny("ROLLBACK_BACKUP_MISSING")
        rows.append((dst,prior,after))
    done=[]
    try:
        for dst,prior,after in reversed(rows):
            done.append((dst,prior,after))
            if prior is None:
                with native.ws.open_chain(dst.parent,directory=True,private=True):
                    native.ws.assert_private(dst)
                    if native.reader(dst)!=after:deny("ROLLBACK_TARGET_CHANGED")
                    dst.unlink()
            else:native.atomic(dst,prior,after)
    except BaseException:
        for dst,prior,after in reversed(done):
            try:
                if native.reader(dst)==prior:native.atomic(dst,after,prior)
            except (OSError,ValueError):pass
        raise
    return {"status":"ROLLED_BACK_NOT_LIVE","restored":len(rows)}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo-root",type=Path,required=True);p.add_argument("--manifest",type=Path,required=True)
    p.add_argument("--install-root",type=Path,required=True);p.add_argument("--profile-home",type=Path,required=True)
    p.add_argument("--python",type=Path,required=True);p.add_argument("--project-config",type=Path);p.add_argument("--checks-config",type=Path);p.add_argument("--host-profile",type=Path)
    p.add_argument("--mcp-name",default=MCP_NAME);p.add_argument("--skip-workspace",action="store_true")
    p.add_argument("--apply",action="store_true");p.add_argument("--confirm-idle",action="store_true");p.add_argument("--rollback-receipt",type=Path)
    a=p.parse_args(argv)
    try:
        if a.apply and not a.confirm_idle:deny("CONFIRM_EXISTING_SESSIONS_IDLE_REQUIRED")
        if a.apply and a.python.resolve()!=Path(sys.executable).resolve():deny("RUN_WITH_APPROVED_PYTHON")
        n=Native(a.repo_root,a.profile_home,a.manifest) if os.name=="nt" else None
        if a.apply and n is None:deny("WINDOWS_NATIVE_REQUIRED")
        if a.rollback_receipt:
            if not a.apply:deny("ROLLBACK_REQUIRES_EXPLICIT_APPLY")
            print(json.dumps(rollback(n,a.rollback_receipt,a.install_root,a.profile_home)));return 0
        if a.project_config is None:deny("RUNTIME_CONFIG_REQUIRED")
        if n:
            # Actual runtime project scopes are read-only validated before configuration.
            cfg=validate_runtime(n.reader(a.project_config))
            for x in cfg["projects"].values():
                project=Path(x["root"])
                if project==a.install_root or project in a.install_root.parents or a.install_root in project.parents:
                    deny("PROJECT_INSTALL_ROOT_OVERLAP")
                with n.ws.open_chain(project,directory=True):pass
        changes=plan(a.repo_root,a.manifest,a.install_root,a.profile_home,a.python,a.project_config,a.checks_config,
                     reader=n.reader if n else portable_read,mcp_name=a.mcp_name,skip_workspace=a.skip_workspace,host_profile=a.host_profile)
        if not a.apply:
            print(json.dumps({"status":"DRY_RUN_ONLY","changes":[{"key":x.key,"changed":x.changed(),"old_sha256":sha(x.before) if x.before is not None else None,"new_sha256":sha(x.after)} for x in changes]},indent=2))
        else:print(json.dumps(apply(n,changes,a.install_root,a.profile_home)))
        return 0
    except (ValueError,OSError,TypeError,KeyError,json.JSONDecodeError) as exc:
        # No raw config, credential, tool argument or traceback disclosure.
        reason=str(exc);print(json.dumps({"status":"BLOCKED","reason":reason if re.fullmatch(r"[A-Z_]{1,70}",reason) else "INSTALL_VALIDATION_FAILED"}));return 2
if __name__=="__main__":sys.exit(main())
