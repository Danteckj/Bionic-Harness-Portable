"""Approved, SHA-pinned checks in explicitly registered isolated projects."""
from pathlib import Path
import hashlib,json,os,re,stat,subprocess,time,sqlite3,sys
from contextlib import ExitStack
NAME=re.compile(r'[a-z0-9][a-z0-9_-]{0,47}\Z')
HEX=re.compile(r'[a-f0-9]{64}\Z')
def sha(b):return hashlib.sha256(b).hexdigest()
def fail(reason):return {'status':'BLOCKED','reason':reason,'executed':False}
def eligible(project_id,check_id,config,sidecar):
    if not (NAME.fullmatch(project_id) and (check_id is None or NAME.fullmatch(check_id))):
        raise ValueError('scope')
    if project_id not in config.get('projects',{}):raise ValueError('project')
    if os.name=='nt':
        from win_security import safe_read
        p=json.loads(safe_read(sidecar,32768,private=True).decode('utf-8'))
    else:
        if sidecar.is_symlink() or not sidecar.is_file() or sidecar.stat().st_size>32768:raise ValueError('config')
        if hasattr(os,'getuid') and (sidecar.stat().st_uid!=os.getuid() or sidecar.stat().st_mode&0o022):raise ValueError('mode')
        p=json.loads(sidecar.read_text())
    rows=p.get('projects',{}).get(project_id,{})
    if type(rows) is not dict or len(rows)>20:raise ValueError('bad checks listing')
    return rows
def list_checks(project_id,config,sidecar):
    try:
        r=eligible(project_id,None,config,sidecar)
        return {'status':'OK','project_id':project_id,'checks':[{'check_id':k,'title':v['title']} for k,v in sorted(r.items())]}
    except (ValueError,TypeError,OSError,KeyError):return fail('NO_APPROVED_PROJECT_SCOPE')
def check_signature(project_id,check_id,a):
    key=[project_id,check_id,a['sha256'],a['argv']]
    if 'script_sha256' in a:key.extend([a['script'],a['script_sha256'],a['binary']])
    return sha(json.dumps(key,separators=(',',':'),sort_keys=True).encode())
def run_check(project_id,check_id,nonce,state,config,sidecar):
    stack=ExitStack()
    try:
        if not NAME.fullmatch(nonce):return fail('INVALID_NONCE')
        rows=eligible(project_id,check_id,config,sidecar)
        a=rows.get(check_id)
        common={'binary','sha256','argv','title','marker','timeout_seconds'}
        native=os.name=='nt'
        if native and (type(a) is not dict or set(a)!=common|{'script','script_sha256'}):
            return fail('WINDOWS_APPROVED_CHECK_EXECUTION_UNVERIFIED')
        if type(a) is not dict or set(a)!=(common|{'script','script_sha256'} if native else common):return fail('CHECK_NOT_APPROVED')
        root=Path(config['projects'][project_id]['root'])
        if not root.is_absolute() or root!=root.resolve(strict=True) or not root.is_dir():return fail('UNSAFE_PROJECT_SCOPE')
        args=a['argv']
        if (type(args) is not list or len(args)>6 or any(type(x)is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,48}',x) for x in args) or
            not HEX.fullmatch(a['sha256']) or not 1<=a['timeout_seconds']<=40 or not 1<=len(a['marker'])<=300):
            return fail('UNAPPROVED_OR_CHANGED_BUILD')
        if native:
            # Explicit, SHA-pinned Python fixture only. No shell, no user supplied command
            # or args. Private NTFS isolated project, never a removable-volume production tree.
            from win_security import open_chain,safe_read,create_private_file,sqlite_guard,system_dir
            from adaptive_runtime import safe_rel
            stack.enter_context(open_chain(root,directory=True,private=True))
            file=Path(a['binary']);script=root.joinpath(*safe_rel(a['script']))
            if (not file.is_absolute() or file.name.lower()!='python.exe' or file.resolve()!=Path(sys.executable).resolve()
                or script.suffix.lower()!='.py'):
                return fail('UNSAFE_READY_TOOL')
            if not HEX.fullmatch(a['script_sha256']):return fail('UNAPPROVED_OR_CHANGED_BUILD')
            stack.enter_context(open_chain(file,read=True))
            stack.enter_context(open_chain(script,read=True))
            unchanged=lambda:sha(safe_read(file,200*1024*1024))==a['sha256'] and sha(safe_read(script,1024*1024))==a['script_sha256']
            if not unchanged():return fail('UNAPPROVED_OR_CHANGED_BUILD')
            cmd=[str(file),'-I','-S','-B',str(script),*args]
            env={'SystemRoot':system_dir(),'WINDIR':system_dir()}
            stack.enter_context(open_chain(state,directory=True,private=True))
            dbpath=state/'approved-checks.sqlite'
            if not dbpath.exists():
                try:create_private_file(dbpath)
                except FileExistsError:pass
            stack.enter_context(sqlite_guard(dbpath))
        else:
            raw=Path(a['binary'])
            if raw.is_absolute() or any(x in ('.','..') for x in raw.parts):return fail('UNSAFE_TOOL_PATH')
            file=root/raw
            if file!=file.resolve(strict=True) or root not in file.parents or not file.is_file() or not os.access(file,os.X_OK):
                return fail('UNSAFE_READY_TOOL')
            if file.stat().st_size>200*1024*1024 or sha(file.read_bytes())!=a['sha256']:
                return fail('UNAPPROVED_OR_CHANGED_BUILD')
            unchanged=lambda:sha(file.read_bytes())==a['sha256']
            cmd=[str(file),*args];env={'PATH':'/usr/bin:/bin','LANG':'en_US.UTF-8'}
            state.mkdir(mode=0o700,parents=True,exist_ok=True)
            if state.is_symlink() or (state.stat().st_mode&0o022):return fail('UNSAFE_REGISTRY_DIRECTORY')
            dbpath=state/'approved-checks.sqlite'
            if dbpath.is_symlink():return fail('UNSAFE_REGISTRY')
        sig=check_signature(project_id,check_id,a)
        db=sqlite3.connect(dbpath,timeout=4)
        try:
            db.execute('create table if not exists attempts (project text, nonce text, sig text, status text, receipt text, primary key(project,nonce))')
            db.execute('begin immediate')
            old=db.execute('select sig,status,receipt from attempts where project=? and nonce=?',(project_id,nonce)).fetchone()
            if old:
                db.commit()
                if old[0]!=sig:return fail('NONCE_CONFLICT')
                if old[1]=='IN_FLIGHT':return fail('UNKNOWN_ATTEMPT_RECONCILE_NO_REPEAT')
                r=json.loads(old[2]); r.update(reused=True,executed=False);return r
            # Legacy registries can contain both states. Reconcile outstanding work first.
            prior=db.execute("""select status,receipt from attempts
                                where project=? and sig=? and status in ('IN_FLIGHT','PASS')
                                order by (status='IN_FLIGHT') desc limit 1""",(project_id,sig)).fetchone()
            if prior:
                if prior[0]=='IN_FLIGHT':return fail('UNKNOWN_ATTEMPT_RECONCILE_NO_REPEAT')
                r=json.loads(prior[1])
                if (type(r) is not dict or r.get('status')!='PASS' or r.get('project_id')!=project_id
                    or r.get('check_id')!=check_id or r.get('tool_exit_code')!=0
                    or r.get('binary_unchanged') is not True or r.get('terminal_marker_present') is not True):
                    return fail('UNKNOWN_ATTEMPT_RECONCILE_NO_REPEAT')
                db.execute('insert into attempts values(?,?,?,?,?)',(project_id,nonce,sig,'PASS',prior[1]))
                db.commit()
                r.update(reused=True,executed=False);return r
            db.execute('insert into attempts values(?,?,?,\'IN_FLIGHT\',\'{}\')',(project_id,nonce,sig));db.commit()
            start=time.monotonic()
            try:
                # The executable is preapproved and content-pinned. No shell, user args, mutable build step, or credentials.
                r=subprocess.run(cmd,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False,
                                 env=env,timeout=a['timeout_seconds'])
                end=unchanged()
                data=r.stdout+r.stderr
                matched=a['marker'].encode('utf-8') in data
                verdict='PASS' if r.returncode==0 and end and matched and len(data)<=128*1024 else 'FAIL'
                out={'status':verdict,'executed':True,'reused':False,'project_id':project_id,'check_id':check_id,
                     'tool_exit_code':r.returncode,'terminal_marker_present':matched,'binary_unchanged':end,
                     'seconds':round(time.monotonic()-start,3),'output_sha256':sha(data),'acceptance_scope':'this approved isolated regression only'}
            except (OSError,ValueError,subprocess.TimeoutExpired):
                out={'status':'FAIL','reason':'TOOL_FAILED_OR_TIMEOUT','executed':True,'reused':False,'project_id':project_id,'check_id':check_id}
            with db:db.execute('update attempts set status=?,receipt=? where project=? and nonce=?',(out['status'],json.dumps(out,separators=(',',':')),project_id,nonce))
            return out
        finally:db.close()
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error):return fail('NO_APPROVED_PROJECT_SCOPE')
    finally:stack.close()

def last_verified_check(project_id,state,config,sidecar):
    """Return a scoped saved check; never creates a database or reruns a tool."""
    stack=ExitStack()
    try:
        scopes=eligible(project_id,None,config,sidecar)
        f=state/'approved-checks.sqlite'
        if state.is_symlink() or f.is_symlink() or not f.is_file():return None
        if os.name=='nt':
            from win_security import sqlite_guard
            stack.enter_context(sqlite_guard(f))
        db=sqlite3.connect(f.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)
        try:
            db.execute('pragma query_only=ON')
            rows=db.execute("select sig,receipt from attempts where project=? and status='PASS' order by rowid desc limit 24",(project_id,)).fetchall()
        finally:db.close()
        for sig,blob in rows:
            o=json.loads(blob); cid=o.get('check_id')
            a=scopes.get(cid)
            if not isinstance(a,dict):continue
            expected=check_signature(project_id,cid,a)
            if (sig!=expected or o.get('project_id')!=project_id or o.get('tool_exit_code')!=0 or
                o.get('binary_unchanged') is not True or o.get('terminal_marker_present') is not True or
                not HEX.fullmatch(o.get('output_sha256',''))):continue
            return {'status':'VERIFIED_CHECKPOINT_AVAILABLE','project_id':project_id,'check_id':cid,
                    'receipt_output_sha256':o['output_sha256'],'executed':False,
                    'next_action':'Продолжить с незакрытого требования; пройденную проверку не запускать повторно без изменения условий.'}
        return None
    except (ValueError,TypeError,OSError,KeyError,AttributeError,sqlite3.Error):return None
    finally:stack.close()
