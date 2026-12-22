#!/usr/bin/env python3
"""Install one user-owned Bionic Harness MCP, not a model/server. Default dry run."""
import argparse
import contextlib
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

NAME = 'Bionic Harness Current'
INSTALL_NAME = 'BionicHarnessPortable'
SKILLS = ('bionic-workflow-discipline', 'bionic-harness-current', 'bionic-goal-context')
ID = re.compile(r'[a-z0-9][a-z0-9_-]{0,47}\Z')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_pairs(rows):
    value = {}
    for key, item in rows:
        need(key not in value, 'DUPLICATE_JSON_KEY')
        value[key] = item
    return value


def encode(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf-8')


def canonical(path):
    p = Path(path).expanduser().absolute()
    need(p.resolve() == p, 'SYMLINK_OR_NONCANONICAL_PATH')
    return p


def owner_dir(p, private=False):
    p = canonical(p)
    s = p.stat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o022, 'UNSAFE_DIRECTORY')
    if private:
        need(not s.st_mode & 0o077, 'PRIVATE_DIRECTORY_REQUIRED')
    return p


def raw(p, cap=2 * 1024 * 1024, private=False):
    p = canonical(p)
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1 and not s.st_mode & 0o022 and s.st_size <= cap, 'UNSAFE_FILE')
        if private:
            need(not s.st_mode & 0o077, 'PRIVATE_FILE_REQUIRED')
        b = f.read(cap + 1)
        need(len(b) <= cap, 'FILE_TOO_LARGE')
        return b


def get_json(p, private=False):
    b = raw(p, private=private)
    return b, json.loads(b.decode('utf-8'), object_pairs_hook=unique_pairs)


def syncdir(p):
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(p, data, expected=None):
    """Last-moment CAS. Requires owner-controlled, quiescent parent/application."""
    owner_dir(p.parent)
    fd, temp = tempfile.mkstemp(prefix='.harness-', dir=p.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        if expected is None:
            # Hard link ensures no unexpected existing name is overwritten.
            os.link(temp, p, follow_symlinks=False)
        else:
            need(raw(p) == expected, 'FILE_CHANGED_REOPEN_AND_RETRY')
            os.replace(temp, p)
        syncdir(p.parent)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def registry(path):
    base, value = get_json(path)
    need(type(value) is dict and type(value.get('servers')) is list and all(type(s) is dict for s in value['servers']), 'INVALID_BIONIC_MCP_REGISTRY')
    ids = [s.get('id') for s in value['servers'] if s.get('id') is not None]
    need(all(isinstance(x, str) for x in ids) and len(ids) == len(set(ids)), 'DUPLICATE_MCP_ID')
    return base, value


def any_current(value):
    return [s for s in value['servers'] if (isinstance(s.get('name'),str) and s['name'].casefold()==NAME.casefold()) or any(isinstance(a,str) and Path(a).name.casefold()=='stage6_gateway.py' for a in (s.get('connection', {}).get('args', []) if isinstance(s.get('connection'),dict) and isinstance(s['connection'].get('args'),list) else []))]


def idle_attestation(args):
    need(args.confirm_idle, 'CONFIRM_ALL_BIONIC_SESSIONS_IDLE_AND_APP_QUIT')
    # Active application may cache/rewrite MCP configuration; no process is killed here.
    result = subprocess.run(['/usr/bin/pgrep','-x','Bionic'], capture_output=True, timeout=5)
    need(result.returncode == 1, 'BIONIC_RUNNING_OR_PROCESS_CHECK_FAILED')


def verify_repo(repo):
    owner_dir(repo)
    need((repo/'current').is_dir() and (repo/'shared').is_dir(), 'CHECKOUT_LAYOUT_REQUIRED')
    for file in ('current/stage6_gateway.py', 'current/stage6_intake.py', 'current/adaptive_runtime.py', 'shared/session_analytics.py'):
        raw(repo/file)
    checks = repo/'current/config/checks.json'
    if checks.exists():
        _, cfg = get_json(checks)
        need(cfg == {'projects': {}}, 'CHECKOUT_CHECKS_MUST_BE_EMPTY_AT_BOOTSTRAP')


def make_plan(home, args):
    home = owner_dir(home)
    repo = canonical(args.repo)
    verify_repo(repo)
    project = owner_dir(canonical(args.project_root))
    need(project not in (home, repo, Path('/')) and project not in home.parents, 'PROJECT_ROOT_MUST_BE_EXPLICIT')
    # Project scope should not cover installation or broad home filesystem.
    install_parent = home/'Library'/'Application Support'
    owner_dir(install_parent)
    install = install_parent/INSTALL_NAME
    need(project not in install.parents and project != install and install not in project.parents, 'PROJECT_OVERLAPS_INSTALL')
    need(not (project in repo.parents or repo in project.parents), 'PROJECT_OVERLAPS_CODE')
    need(ID.fullmatch(args.project_id) and ID.fullmatch(args.spec_id), 'INVALID_PROJECT_OR_SPEC_ID')
    python = canonical(args.python)
    need(python.is_file() and os.access(python, os.X_OK), 'PYTHON_NOT_EXECUTABLE')
    mcp = home/'.lmstudio/apps/bionic/.internal/ng-mcp.json'
    owner_dir(mcp.parent)
    before, catalog = registry(mcp)
    need(not any_current(catalog), 'HARNESS_ALREADY_REGISTERED_USE_EXISTING_OR_ROLLBACK')
    need(not install.exists(), 'INSTALL_ALREADY_EXISTS_REVIEW_OR_ROLLBACK')
    cfg = {'projects': {args.project_id: {'root': str(project), 'spec': args.spec_id, 'mode': 'OFFLINE', 'workspaces': {'mac': args.project_id+'-mac' if len(args.project_id) <= 44 else args.project_id}, 'allowed_workflows': []}}}
    entry = {'name': NAME, 'description': 'Portable scoped Harness 3.2.1', 'enabled': True, 'connection': {'type': 'stdio','command':str(python),'args':[str(repo/'current/stage6_gateway.py'),'--adaptive','--config',str(install/'runtime.json'),'--state',str(install/'state')],'env':{}},'id':str(uuid.uuid4())}
    files = []
    if args.install_skills:
        target = owner_dir(home/'.lmstudio/skills')
        for name in SKILLS:
            src = owner_dir(repo/'skills'/name)
            need(not (target/name).exists(), 'SKILL_NAME_ALREADY_EXISTS_NO_OVERWRITE')
            entries = sorted(src.rglob('*.md'))
            need(src/'SKILL.md' in entries and len(entries) <= 24, 'SKILL_LAYOUT_REQUIRED')
            for f in entries:
                relative = f.relative_to(src)
                need(not any(part.startswith('.') for part in relative.parts), 'UNSAFE_SKILL_PATH')
                b = raw(f, 128*1024)
                files.append((target/name/relative, b))
    return dict(install=install, repo=repo, mcp=mcp, before=before, catalog=catalog, config=cfg, entry=entry, skills=files)


def report(plan):
    return {'status':'DRY_RUN', 'existing_mcp_count':len(plan['catalog']['servers']),'planned_mcp_count':len(plan['catalog']['servers'])+1,'install':str(plan['install']),'project_ids':list(plan['config']['projects']), 'mode':'OFFLINE', 'skills_to_add':len(plan['skills']), 'dispatch':False, 'starts_server':False}


def create_dirs(p, stop):
    if p == stop:
        owner_dir(p); return
    if not p.exists():
        create_dirs(p.parent, stop)
        p.mkdir(mode=0o700)
    owner_dir(p, private=True)


def apply(plan):
    """Create new files only; own MCP entry added last; receipt precedes mutation."""
    install=plan['install']
    install.mkdir(mode=0o700, exist_ok=False)
    owner_dir(install, private=True)
    (install/'state').mkdir(mode=0o700)
    owned = []
    for p,b in plan['skills']:
        owned.append({'path':str(p),'sha256':digest(b)})
    receipt={'schema':'portable-mac-v1','entry':plan['entry'],'skills':owned,'runtime_sha256':digest(encode(plan['config'])),'original_registry_sha256':digest(plan['before'])}
    atomic(install/'receipt.json', encode(receipt))
    atomic(install/'runtime.json', encode(plan['config']))
    for p,b in plan['skills']:
        stop=next(a for a in p.parents if a.name=='skills')
        create_dirs(p.parent,stop)
        atomic(p,b)
    need(raw(plan['mcp']) == plan['before'], 'MCP_REGISTRY_CHANGED_NO_REGISTRATION')
    after=dict(plan['catalog']); after['servers']=[*plan['catalog']['servers'],plan['entry']]
    atomic(plan['mcp'],encode(after),plan['before'])
    now=registry(plan['mcp'])[1]
    need(now==after,'MCP_VERIFY_FAILED')
    return {'status':'CONFIGURED','receipt':str(install/'receipt.json'),'mcp_count':len(now['servers']),'dispatch':False,'live_pass':False}


def rollback(home):
    home=owner_dir(home); install=owner_dir(home/'Library/Application Support'/INSTALL_NAME, private=True)
    _, receipt=get_json(install/'receipt.json',private=True)
    need(receipt.get('schema')=='portable-mac-v1','INVALID_RECEIPT')
    entry=receipt['entry']; need(entry.get('name')==NAME,'INVALID_RECEIPT_ENTRY')
    mcp=home/'.lmstudio/apps/bionic/.internal/ng-mcp.json'; before,catalog=registry(mcp)
    matches=[s for s in catalog['servers'] if s.get('id')==entry.get('id')]
    need(not matches or matches==[entry],'MCP_ENTRY_CHANGED_NO_REMOVAL')
    owned=[]; skillroot=home/'.lmstudio/skills'
    for item in receipt.get('skills',[]):
        p=canonical(item['path']); rel=p.relative_to(skillroot)
        need(len(rel.parts)>=2 and rel.parts[0] in SKILLS and p.suffix=='.md','INVALID_RECEIPT_SKILL')
        if p.exists():
            need(digest(raw(p,128*1024))==item['sha256'],'SKILL_CHANGED_NO_REMOVAL')
            owned.append(p)
    # Remove only exact own entry, preserve all unrelated data including additions since setup.
    if matches:
        after=dict(catalog);after['servers']=[s for s in catalog['servers'] if s.get('id')!=entry['id']]
        atomic(mcp,encode(after),before)
        need(registry(mcp)[1]==after,'ROLLBACK_VERIFY_FAILED')
    for p in owned:
        p.unlink()
        parent=p.parent
        while parent != skillroot:
            try:parent.rmdir()
            except OSError:break
            parent=parent.parent
    # Preserve private state/receipt and runtime for inspection/recovery, never discard work.
    return {'status':'UNREGISTERED','retained_private_state':str(install/'state'),'removed_mcp_entry':bool(matches),'removed_owned_skill_files':len(owned)}


def cli(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo');p.add_argument('--project-root');p.add_argument('--project-id');p.add_argument('--spec-id');p.add_argument('--python',default='/usr/bin/python3');p.add_argument('--install-skills',action='store_true');p.add_argument('--apply',action='store_true');p.add_argument('--rollback',action='store_true');p.add_argument('--confirm-idle',action='store_true');a=p.parse_args(argv)
    need(not (a.apply and a.rollback),'CHOOSE_ONE_ACTION')
    home=Path.home().resolve()
    if a.rollback:
        idle_attestation(a); result=rollback(home)
    else:
        need(all((a.repo,a.project_root,a.project_id,a.spec_id)),'REPO_PROJECT_ROOT_PROJECT_ID_SPEC_ID_REQUIRED')
        plan=make_plan(home,a)
        if a.apply:
            idle_attestation(a);result=apply(plan)
        else:result=report(plan)
    print(json.dumps(result,ensure_ascii=False,indent=2))

if __name__=='__main__':
    try:cli()
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as err:
        # Avoid dumping registry (which can hold credentials belonging to unrelated MCPs).
        print(json.dumps({'status':'BLOCKED','reason':str(err) if isinstance(err,ValueError) and re.fullmatch(r'[A-Z0-9_]+',str(err)) else type(err).__name__}),file=sys.stderr)
        sys.exit(2)
