"""Owner-scoped static dashboard bootstrap. Never starts a server or dispatches work."""
import argparse
import os
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_ROOT = ROOT.parent/'dashboard'
PROGRESS_REL = Path('evidence/supervisor/progress.json')
HTML_REL = Path('evidence/dashboard/stage4-local.html')
MAX_HTML = 262144
MARKER = 'Project Supervisor 3.2'
PLACEHOLDER = b'<!doctype html>\n<html lang="ru"><head><meta charset="utf-8"><title>Project Supervisor 3.2</title></head><body><h1>Project Supervisor 3.2</h1><p>OFFLINE: live telemetry has not been measured. No active task or successful recovery is asserted.</p></body></html>\n'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(path):
    p=Path(path).expanduser().absolute()
    require(p.resolve()==p,'DASHBOARD_PATH_NOT_CANONICAL')
    return p


def owner_dir(p,private=False):
    p=canonical(p);s=p.stat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o022,'DASHBOARD_UNSAFE_DIRECTORY')
    if private:require(not s.st_mode&0o077,'DASHBOARD_PRIVATE_DIRECTORY_REQUIRED')
    return p


def read_file(p,cap=MAX_HTML,private=False):
    p=canonical(p)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and not s.st_mode&0o022 and s.st_size<=cap,'DASHBOARD_UNSAFE_FILE')
        if private:require(not s.st_mode&0o077,'DASHBOARD_PRIVATE_FILE_REQUIRED')
        data=f.read(cap+1);require(len(data)<=cap,'DASHBOARD_FILE_TOO_LARGE');return data


def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def atomic(p,data,previous=None):
    owner_dir(p.parent,private=True)
    fd,tmp=tempfile.mkstemp(prefix='.dashboard-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        if previous is None:
            os.link(tmp,p,follow_symlinks=False)
        else:
            require(read_file(p,private=True)==previous,'DASHBOARD_CHANGED_RETRY')
            os.replace(tmp,p)
        syncdir(p.parent)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)


def checked_root(root):
    root=owner_dir(root)
    require(root not in (Path.home().resolve(),Path('/')) and root not in Path.home().resolve().parents,'DASHBOARD_EXPLICIT_OWNER_ROOT_REQUIRED')
    read_file(root/'stage4_dashboard.py',cap=1024*1024)
    read_file(root/'supervisor_progress.py',cap=1024*1024)
    return root


def evidence_dirs(root,create=False):
    root=checked_root(root)
    for sub in ('evidence','evidence/supervisor','evidence/dashboard'):
        p=root/sub
        if create and not p.exists():p.mkdir(mode=0o700,exist_ok=False)
        owner_dir(p,private=True)
    return root


def html_identity(data):
    return b'<!doctype html>' in data[:100].lower() and MARKER.encode() in data


def initialize(root):
    """Explicit only. Create the private static placeholder, never overwrite a file."""
    root=evidence_dirs(root,create=True);out=root/HTML_REL
    if out.exists():
        require(html_identity(read_file(out,private=True)),'DASHBOARD_IDENTITY')
        return {'status':'ALREADY_INITIALIZED','path':str(out),'live_pass':False}
    atomic(out,PLACEHOLDER)
    return {'status':'CONFIGURED','path':str(out),'live_pass':False}


def publish(root=DEFAULT_ROOT):
    root=evidence_dirs(root);out=root/HTML_REL
    previous=read_file(out,private=True);require(html_identity(previous),'DASHBOARD_IDENTITY')
    # No --strata-live or other network mode. Existing renderer only, with restricted environment.
    env={'PATH':'/usr/bin:/bin','HOME':str(Path.home()),'LANG':'en_US.UTF-8','PYTHONDONTWRITEBYTECODE':'1'}
    r=subprocess.run([sys.executable,'-B',str(root/'stage4_dashboard.py'),'--evidence-only','--refresh','30'],cwd=str(root),env=env,capture_output=True,timeout=8,check=True)
    require(len(r.stdout)<=MAX_HTML and html_identity(r.stdout),'INVALID_DASHBOARD_RENDER')
    atomic(out,r.stdout,previous)
    return out


def generate_plist(root,state,config,task,project_id,destination,monitor=False):
    """Generate an unloaded per-project launchd candidate for already enrolled task."""
    root=evidence_dirs(root);state=owner_dir(state,private=True);config=canonical(config);task=canonical(task)
    require(task==state/'supervisor-active.json','OWNED_ACTIVE_TASK_REQUIRED')
    require(re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}',project_id) is not None,'INVALID_PROJECT_ID')
    read_file(config,cap=32768,private=True);read_file(task,cap=65536,private=True)
    require(html_identity(read_file(root/HTML_REL,private=True)),'DASHBOARD_NOT_INITIALIZED')
    destination=canonical(destination);owner_dir(destination.parent,private=True)
    require(destination.parent==state and destination.suffix=='.plist','PLIST_OUTPUT_MUST_BE_PRIVATE_STATE_NOT_LAUNCHAGENTS')
    label='local.bionic.harness.portable.'+project_id
    cmd=[sys.executable,'-B',str(ROOT/'supervisor_live.py'),'--config',str(config),'--state',str(state),'--project',project_id,'--task',str(task),'--once','--skip-resource-probe','--dashboard-root',str(root),'--output',str(root/PROGRESS_REL),'--publish-dashboard']
    if monitor:cmd.append('--recovery-monitor')
    payload={'Label':label,'ProgramArguments':cmd,'StartInterval':30,'RunAtLoad':False,'WorkingDirectory':str(ROOT),'ProcessType':'Background','StandardOutPath':str(state/'supervisor-monitor.stdout.log'),'StandardErrorPath':str(state/'supervisor-monitor.stderr.log'),'EnvironmentVariables':{'PYTHONDONTWRITEBYTECODE':'1'}}
    atomic(destination,plistlib.dumps(payload));return {'status':'PLIST_GENERATED_NOT_LOADED','path':str(destination),'recovery_monitor_read_only':monitor,'dispatch':False}


def cli():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    a=sub.add_parser('init');a.add_argument('--dashboard-root',type=Path,required=True)
    a=sub.add_parser('publish');a.add_argument('--dashboard-root',type=Path,required=True)
    a=sub.add_parser('plist');a.add_argument('--dashboard-root',type=Path,required=True);a.add_argument('--state',type=Path,required=True);a.add_argument('--config',type=Path,required=True);a.add_argument('--task',type=Path,required=True);a.add_argument('--project',required=True);a.add_argument('--destination',type=Path,required=True);a.add_argument('--recovery-monitor',action='store_true')
    x=p.parse_args()
    if x.action=='init':v=initialize(x.dashboard_root)
    elif x.action=='publish':v={'status':'PUBLISHED_STATIC','path':str(publish(x.dashboard_root)),'live_pass':False}
    else:v=generate_plist(x.dashboard_root,x.state,x.config,x.task,x.project,x.destination,x.recovery_monitor)
    import json;print(json.dumps(v,ensure_ascii=False))

if __name__=='__main__':cli()
