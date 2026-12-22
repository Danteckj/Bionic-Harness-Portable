"""Harness 3.2 operator-only Context Builder (no dispatch or arbitrary shell).

ContextBuilder(state, config).build(project_id, data) prepares a versioned packet
in the existing Stage6 intake database. Only the trusted Dot/operator calls build
and record_memory; get is read-only. Files are explicit, project-relative allowlist
entries. A snippet is included only with a start_line and line_count and optional=False.
A listed optional file is metadata only; Graphify may suggest only listed paths.
The caller executes neither `checks` nor instructions extracted from files here.

Operator contract (all task paths relative to an explicitly registered project):
  build(project_id, {task_id, goal, requirements, files, symbols, criteria,
    checks, artifacts, last_verified, constraints, next_action, expected_revision?})
  requirements/criteria: list of strings or {id,description,source?}
  files: [{path,start_line?,line_count?,symbols?,optional?}]; a range needs both
    integer fields; without range only path/hash/size/symbol metadata is returned.
  symbols: list of exact Graphify symbol or node IDs; max 8 combined queries.
  checks: non-executable descriptions/commands; artifacts: expected relative paths.
  goal and project config are immutable per task; changed preparation needs CAS.
  get(project_id, task_id, revision=None): retrieve an integrity-checked packet.
  record_memory(project_id, {section,name,kind,payload,refs,expected_revision}):
    trusted operator only; approved/fact/hypothesis use existing ProjectMemory.
  memory_snapshot(project_id, limit=4): latest accepted notes, divided by section.
Result mandatory is executor handoff (<=10 KB UTF-8 transport bound, never a
claimed engine token count); optional is on-demand metadata; graphify_log is
operator evidence, not prompt content. An unavailable or stale graph is explicit:
only fresh allowlisted graph nodes/edges enter navigation; exact sources remain
primary. No new server, full graph transfer, auto-refresh or model dispatch.
"""
from __future__ import annotations

import hashlib
import json
import os
import ntpath
import posixpath
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path

import stage6_intake as intake
from adaptive_runtime import digest, json_text, require, safe_read, safe_rel, txt
from stage4_memory import ProjectMemory, Scope, _scope as memory_scope

SCHEMA = 'harness.project-context/3.2'
BUILDER_REVISION = 1
MAX_FILE = 2 * 1024 * 1024
MAX_INDEX = 32 * 1024 * 1024
MAX_MANDATORY_BYTES = 10000  # transport bound, not a measured tokenizer count
MAX_PACKET_BYTES = 32768
MAX_REVISIONS = 512
SYMBOL = re.compile(r'[\w][\w .:/()-]{0,95}\Z', re.UNICODE)
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
NODE = re.compile(r'^NODE (.+?) \[src=([^\s\]]+) loc=L([0-9]+)(?:\s[^\]]*)?\]$')
EDGE = re.compile(r'^EDGE (.+?) --([\w ]+?) \[(EXTRACTED|INFERRED|AMBIGUOUS)(?: [^\]]+)?\]--> (.+?)(?: at=([^\s]+):L([0-9]+))?$')
# Typed sections reuse the existing ProjectMemory and optimistic revision history.
MEMORY_SECTIONS = {
    'architecture': 'project', 'requirements': 'project', 'decisions': 'decision',
    'completed': 'task', 'current': 'task', 'defects': 'error',
    'verification': 'success', 'checkpoint': 'checkpoint',
}


def _fields(d, needed, optional=()):
    require(type(d) is dict and set(needed) <= d.keys() <= set(needed) | set(optional), 'INVALID_CONTEXT_FIELDS')


def _id(s):
    require(type(s) is str and ID.fullmatch(s), 'INVALID_CONTEXT_ID')
    return s


def _text(s, cap=1500):
    return txt(s, cap)


def _list(v, cap=16, minimum=0):
    require(type(v) is list and minimum <= len(v) <= cap, 'INVALID_CONTEXT_LIST')
    return v


def _texts(v, cap=16, minimum=0, size=1200):
    return [_text(t, size) for t in _list(v, cap, minimum)]


def _path(s):
    safe_rel(s)
    # Private/runtime folders are not input materials, even inside a project.
    deny={'data','storage','runs','credentials','secrets','cache','caches','privateassets','node_modules','__pycache__'}
    require(not any(p.casefold() in deny for p in s.split('/')), 'SENSITIVE_CONTEXT_PATH')
    _text(s,512)
    return s


def _symbol(s):
    require(type(s) is str and SYMBOL.fullmatch(s) is not None, 'INVALID_GRAPH_QUERY')
    return _text(s,96)


def _doc_refs(v):
    out=[]
    for item in _list(v,24,1):
        if type(item) is str:
            out.append({'description':_text(item,1200)})
            continue
        _fields(item,('id','description'),('source',))
        x={'id':_id(item['id']),'description':_text(item['description'],1200)}
        if 'source' in item:x['source']=_text(item['source'],400)
        out.append(x)
    return out


def _read_scoped_text(root, descriptor):
    _fields(descriptor,('path',),('start_line','line_count','symbols','optional'))
    rel=_path(descriptor['path'])
    opt=descriptor.get('optional',False)
    require(type(opt) is bool,'INVALID_CONTEXT_OPTIONAL')
    syms=[_symbol(s) for s in _list(descriptor.get('symbols',[]),12)]
    has_range='start_line' in descriptor or 'line_count' in descriptor
    require(not has_range or ('start_line' in descriptor and 'line_count' in descriptor),'INCOMPLETE_CONTEXT_RANGE')
    if has_range:
        start,count=descriptor['start_line'],descriptor['line_count']
        require(type(start) is int and start>=1 and type(count) is int and 1<=count<=160,'INVALID_CONTEXT_RANGE')
    data=safe_read(root,rel,MAX_FILE)
    entry={'path':rel,'sha256':digest(data),'size_bytes':len(data),'symbols':syms}
    if has_range:
        entry.update(start_line=start,line_count=count)
        if not opt:
            try:
                lines=data.decode('utf-8').splitlines(keepends=True)
            except UnicodeError:raise ValueError('CONTEXT_NOT_UTF8') from None
            require(start<=len(lines),'CONTEXT_RANGE_OUTSIDE_FILE')
            fragment=''.join(lines[start-1:start-1+count])
            # Never include credential-like exact file content. Preserve exact accepted snippet.
            _text(fragment,8192)
            entry['text']=fragment
    return opt,entry,data


def _md5(data):
    # Graphify 0.9.x manifest AST checksum is MD5 (freshness only, not security).
    try:return hashlib.md5(data,usedforsecurity=False).hexdigest()
    except TypeError:return hashlib.md5(data).hexdigest()


def _index(root, scoped):
    try:
        manifest_bytes=safe_read(root,'graphify-out/manifest.json',MAX_INDEX)
        graph=safe_read(root,'graphify-out/graph.json',MAX_INDEX)
        manifest=json.loads(manifest_bytes.decode('utf-8'))
        require(type(manifest) is dict,'INVALID_GRAPH_MANIFEST')
        freshness={}
        for path,data in scoped.items():
            row=manifest.get(path)
            expected=row.get('ast_hash') if isinstance(row,dict) else None
            # Only AST code hashes; a semantic-only doc is deliberately unverified.
            freshness[path]=('FRESH' if expected==_md5(data) else
                             'STALE' if isinstance(expected,str) and expected else 'UNINDEXED')
        return {'state':'AVAILABLE','sha256':digest(graph),'manifest_sha256':digest(manifest_bytes),
                'scoped_freshness':freshness,'freshness_scope':'listed inputs only; no entire-repository assertion'}
    except (OSError,ValueError,TypeError,UnicodeError):
        return {'state':'UNAVAILABLE','scoped_freshness':{path:'UNKNOWN' for path in scoped},
                'freshness_scope':'listed inputs only; no entire-repository assertion'}


def _filtered_graph_result(raw,allowed,fresh):
    """Keep only exact allowlist nodes, and edges whose endpoints are allowed.
    Unscoped labels/paths and raw process output are never persisted or returned.
    """
    nodes=[];edges=[];labels=set();fresh_labels=set();omitted=0
    for line in raw.splitlines():
        match=NODE.fullmatch(line)
        if not match:
            if line.startswith('NODE '):omitted+=1
            continue
        label,path,loc=match.groups()
        if path not in allowed or len(nodes)>=20:
            omitted+=1;continue
        try:_text(label,200)
        except (ValueError,TypeError):omitted+=1;continue
        # AST evidence not reliable if file has been edited since graph build.
        is_fresh=fresh.get(path)=='FRESH'
        nodes.append({'label':label,'path':path,'line':int(loc),'fresh':is_fresh})
        labels.add(label)
        if is_fresh:fresh_labels.add(label)
    for line in raw.splitlines():
        match=EDGE.fullmatch(line)
        if not match:continue
        source,relation,confidence,target,path,loc=match.groups()
        if source not in labels or target not in labels or (path is not None and path not in allowed) or len(edges)>=30:
            omitted+=1;continue
        try:_text(relation,100)
        except (ValueError,TypeError):omitted+=1;continue
        entry={'source':source,'relation':relation,'target':target,'confidence':confidence,
               'fresh':source in fresh_labels and target in fresh_labels and (path is None or fresh.get(path)=='FRESH')}
        if path is not None:entry.update(path=path,line=int(loc))
        edges.append(entry)
    return {'nodes':nodes,'edges':edges,'omitted_count':omitted,'truncated':'TRUNCATED:' in raw}


class GraphQueryError(ValueError):
    """A known search outcome, not raw process text."""


def _default_graphify_executable(home=None,windows=None):
    # uv tool default (Windows installs a native copied console launcher).
    # Nonstandard UV_TOOL_BIN_DIR is explicit trusted operator configuration,
    # never discovered through an untrusted task PATH.
    home=Path.home() if home is None else home
    windows=(os.name=='nt') if windows is None else windows
    return home/'.local'/'bin'/('graphify.exe' if windows else 'graphify')


def _graphify_environment(executable,*,windows,system_dir=None,environ=None):
    environ=os.environ if environ is None else environ
    if windows:
        # Fixed allowlist only. Native launcher needs user data/temp and Windows
        # system directory; no ComSpec/shell, inherited PATH, Python or LLM tokens.
        env={k:environ[k] for k in ('USERPROFILE','LOCALAPPDATA','APPDATA','TEMP','TMP') if k in environ}
        require(type(system_dir)is str and ntpath.isabs(system_dir) and not system_dir.startswith(('\\','//')),
                'GRAPHIFY_WINDOWS_SYSTEM_DIRECTORY_UNAVAILABLE')
        env.update(SystemRoot=system_dir,WINDIR=system_dir,PYTHONUTF8='1',PYTHONIOENCODING='utf-8')
        env['PATH']=ntpath.pathsep.join((str(executable.parent),ntpath.join(system_dir,'System32'),system_dir))
    else:
        env={k:environ[k] for k in ('HOME','USER','LOGNAME','LANG','LC_ALL','TMPDIR') if k in environ}
        env['PATH']=posixpath.pathsep.join((str(executable.parent),'/usr/bin','/bin','/usr/sbin','/sbin'))
    return env


def _graphify_process(executable,root,query,env):
    # Fixed subcommand/flags, no shell, no arbitrary command or task executable.
    p=subprocess.run([str(executable),'query',query,'--depth','1','--budget','500'],
                     cwd=str(root),env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                     timeout=15,check=False,shell=False)
    require(len(p.stdout)<=65536 and len(p.stderr)<=65536,'GRAPH_RESULT_TOO_LARGE')
    if p.returncode==3:raise GraphQueryError('QUERY_AMBIGUOUS')
    if p.returncode==4:raise GraphQueryError('QUERY_NO_MATCH')
    require(p.returncode==0,'GRAPH_QUERY_FAILED')
    return p.stdout.decode('utf-8','strict')


def _run_windows_local(executable,root,query):
    # Win32 no-reparse, hardlink and path-alias checks hold the approved
    # native launcher and scoped cwd across execution. No .bat/.cmd fallback.
    require(executable.is_absolute() and executable.name.casefold()=='graphify.exe','GRAPHIFY_NATIVE_LAUNCHER_REQUIRED')
    from win_security import open_chain,system_dir
    env=_graphify_environment(executable,windows=True,system_dir=system_dir())
    with open_chain(executable,read=True),open_chain(root,directory=True):
        return _graphify_process(executable,root,query,env)


def _run_local(executable,root,query):
    if os.name=='nt':return _run_windows_local(executable,root,query)
    return _graphify_process(executable,root,query,_graphify_environment(executable,windows=False))


class ContextBuilder:
    def __init__(self,state,config,graphify_executable=None,query_runner=None):
        self.state=Path(state).absolute();self.config=config
        # Graphify executable/runner are operator configuration, never task fields.
        self.executable=Path(graphify_executable).expanduser() if graphify_executable else _default_graphify_executable()
        self.runner=query_runner or _run_local

    def _scope(self,pid):
        p=intake.project(self.config,pid);root=Path(p['root'])
        require(root.is_dir() and root.resolve()==root,'PROJECT_ROOT_UNAVAILABLE')
        return p,root

    def _store(self):
        s=intake.Store(self.state)
        with s.conn(write=True) as c:
            c.execute('''CREATE TABLE IF NOT EXISTS h32_context_packets(
                      project TEXT NOT NULL,task TEXT NOT NULL,revision INTEGER NOT NULL,
                      config_sha TEXT NOT NULL,goal_sha TEXT NOT NULL,body TEXT NOT NULL,body_sha TEXT NOT NULL,
                      created REAL NOT NULL,PRIMARY KEY(project,task,revision))''')
        return s

    def _record_attempt(self,s,pid,task,request_sha,status,graph):
        """Keep bounded failed-query evidence; no unfiltered process output."""
        body=json_text(graph)
        require(len(body.encode())<=MAX_PACKET_BYTES,'GRAPH_LOG_TOO_LARGE')
        with s.conn(write=True) as c:
            c.execute('''CREATE TABLE IF NOT EXISTS h32_context_attempts(
                project TEXT NOT NULL,task TEXT NOT NULL,request_sha TEXT NOT NULL,status TEXT NOT NULL,
                body TEXT NOT NULL,body_sha TEXT NOT NULL,created REAL NOT NULL,
                PRIMARY KEY(project,task,request_sha,status))''')
            count=c.execute('SELECT count(*) FROM h32_context_attempts').fetchone()[0]
            require(count<MAX_REVISIONS,'CONTEXT_ATTEMPT_CAP')
            c.execute('INSERT OR IGNORE INTO h32_context_attempts VALUES(?,?,?,?,?,?,?)',
                      (pid,task,request_sha,status,body,digest(body.encode()),time.time()))

    def _graph(self,root,queries,scoped):
        index=_index(root,scoped);observations=[]
        for query in queries:
            start=time.monotonic();result={'query':query,'depth':1,'budget':500,'at':time.time()}
            if index['state']!='AVAILABLE':result.update(state='INDEX_UNAVAILABLE')
            else:
                try:
                    require(self.executable.is_absolute() and self.executable.is_file() and os.access(self.executable,os.X_OK),'GRAPHIFY_UNAVAILABLE')
                    raw=self.runner(self.executable,root,query)
                    require(type(raw) is str and len(raw.encode('utf-8'))<=65536,'GRAPH_RESULT_TOO_LARGE')
                    result.update(state='QUERY_OK',**_filtered_graph_result(raw,set(scoped),index['scoped_freshness']))
                except subprocess.TimeoutExpired:result.update(state='QUERY_TIMEOUT')
                except GraphQueryError as exc:
                    result.update(state=str(exc) if str(exc) in ('QUERY_AMBIGUOUS','QUERY_NO_MATCH') else 'QUERY_FAILED')
                except (OSError,ValueError,TypeError,UnicodeError):result.update(state='QUERY_FAILED')
            result['elapsed_ms']=round((time.monotonic()-start)*1000,3)
            observations.append(result)
        # Index may have been rebuilt during a query. Invalidate those hints.
        final=_index(root,scoped)
        if index!=final:
            index['state']='INDEX_CHANGED_DURING_QUERY'
            for result in observations:
                for node in result.get('nodes',[]):node['fresh']=False
                for edge in result.get('edges',[]):edge['fresh']=False
        return {'index':index,'queries':observations,'note':'Graphify is navigation, not acceptance. Validate paths/line numbers in actual sources.'}

    def build(self,pid,d):
        """Trusted operator build. All input paths explicit; all writes versioned.
        Returns full packet, including optional metadata; mandatory is executor handoff.
        expected_revision default 0; a changed packet requires the latest revision.
        """
        p,root=self._scope(pid)
        _fields(d,('task_id','goal','requirements','files','symbols','criteria','checks','artifacts',
                   'last_verified','constraints','next_action'),('expected_revision',))
        task=_id(d['task_id']);goal=_text(d['goal'],2000)
        expected=d.get('expected_revision',0)
        require(type(expected) is int and expected>=0,'INVALID_CONTEXT_REVISION')
        mandatory={'schema':SCHEMA,'task_id':task,'project_id':pid,'spec':p['spec'],'working_directory':str(root),
                   'goal':goal,'requirements':_doc_refs(d['requirements']),'criteria':_doc_refs(d['criteria']),
                   'checks':_texts(d['checks'],12,1,700),'expected_artifacts':[_path(x) for x in _list(d['artifacts'],20,1)],
                   'last_verified':_text(d['last_verified'],2000),'constraints':_texts(d['constraints'],12,1,700),
                   'next_action':_text(d['next_action'],1000),'files':[]}
        optional=[];scoped={};queries=[_symbol(q) for q in _list(d['symbols'],8)]
        for item in _list(d['files'],24,1):
            opt,entry,data=_read_scoped_text(root,item)
            path=entry['path'];require(path not in scoped,'DUPLICATE_CONTEXT_FILE')
            scoped[path]=data
            (optional if opt else mandatory['files']).append(entry)
            for symbol in entry['symbols']:
                if symbol not in queries:queries.append(symbol)
        # Small targeted query list, no full repo report. Caller can add related optional files.
        queries=list(dict.fromkeys(queries));require(len(queries)<=8,'TOO_MANY_GRAPH_QUERIES')
        require(queries or not any(Path(path).suffix.lower() in ('.py','.ts','.tsx','.js','.jsx','.c','.cpp','.h','.cs','.java','.rs','.go','.swift') for path in scoped),'GRAPHIFY_SYMBOL_REQUIRED')
        # Skip identical prior build before repeating Graphify calls. Scope and goal
        # are immutable; fingerprint includes exact contents and index hash.
        goalsha=digest(goal.encode());cfg=intake.stamped(p);s=self._store()
        index=_index(root,scoped)
        request_sha=digest(json_text({'builder_revision':BUILDER_REVISION,'mandatory':mandatory,'optional':optional,'queries':queries,'index':index}).encode())
        with s.conn() as c:
            latest=c.execute('SELECT * FROM h32_context_packets WHERE project=? AND task=? ORDER BY revision DESC LIMIT 1',(pid,task)).fetchone()
            if latest:
                require(latest['config_sha']==cfg,'PROJECT_REVISION_CHANGED')
                require(latest['goal_sha']==goalsha,'CONTEXT_GOAL_IMMUTABLE')
                prior=self._checked(latest)
                if prior.get('request_sha256')==request_sha:return dict(prior,reused=True)
                require(latest['revision']==expected,'CONTEXT_REVISION_CONFLICT')
            else:require(expected==0,'CONTEXT_REVISION_CONFLICT')
        graph=self._graph(root,queries,scoped)
        if graph['index']!=index:
            self._record_attempt(s,pid,task,request_sha,'GRAPH_INDEX_CHANGED_RETRY',graph)
            raise ValueError('GRAPH_INDEX_CHANGED_RETRY')
        # Keep only verified in-scope, fresh graph hints in the mandatory packet.
        hints=[];dependencies=[];seen=set()
        for result in graph['queries']:
            for node in result.get('nodes',[]):
                key=(node['path'],node['label'],node['line'])
                if node['fresh'] and key not in seen and len(hints)<12:
                    seen.add(key);hints.append(node)
            for edge in result.get('edges',[]):
                if edge['fresh'] and edge not in dependencies and len(dependencies)<12:dependencies.append(edge)
        states=set(graph['index']['scoped_freshness'].values())
        readiness='FRESH_LISTED_INPUTS' if states=={'FRESH'} else 'PARTIAL_OR_STALE' if graph['index']['state']=='AVAILABLE' else 'UNAVAILABLE'
        mandatory['graphify']={'index_state':graph['index']['state'],'readiness':readiness,
                              'freshness':graph['index']['scoped_freshness'],'navigation':hints,
                              'dependencies':dependencies,
                              'fallback':'If stale/unindexed, use only exact named files and symbols, not broad search.'}
        for path,data in scoped.items():
            try: unchanged=digest(safe_read(root,path,MAX_FILE))==digest(data)
            except (OSError,ValueError):unchanged=False
            if not unchanged:
                self._record_attempt(s,pid,task,request_sha,'CONTEXT_SOURCE_CHANGED',graph)
                raise ValueError('CONTEXT_SOURCE_CHANGED')
        mandatory_bytes=len(json_text(mandatory).encode('utf-8'))
        if mandatory_bytes>MAX_MANDATORY_BYTES:
            self._record_attempt(s,pid,task,request_sha,'MANDATORY_CONTEXT_TOO_LARGE',graph)
            raise ValueError('MANDATORY_CONTEXT_TOO_LARGE')
        stored={'builder_revision':BUILDER_REVISION,'mandatory':mandatory,'optional':{'files':optional},'graphify_log':graph,
                'mandatory_bytes':mandatory_bytes,'request_sha256':request_sha,'engine_input_tokens':None,'token_source':'NOT_MEASURED',
                'dispatch':False}
        body=json_text(stored);require(len(body.encode('utf-8'))<=MAX_PACKET_BYTES,'CONTEXT_PACKET_TOO_LARGE')
        with s.conn(write=True) as c:
            latest=c.execute('SELECT * FROM h32_context_packets WHERE project=? AND task=? ORDER BY revision DESC LIMIT 1',(pid,task)).fetchone()
            if latest:
                require(latest['config_sha']==cfg,'PROJECT_REVISION_CHANGED')
                require(latest['goal_sha']==goalsha,'CONTEXT_GOAL_IMMUTABLE')
                prior=self._checked(latest)
                if prior.get('request_sha256')==request_sha:
                    # No duplicate packet or graph log; reuse latest immutable version.
                    return dict(prior,reused=True)
                require(latest['revision']==expected,'CONTEXT_REVISION_CONFLICT')
            else:require(expected==0,'CONTEXT_REVISION_CONFLICT')
            require(c.execute('SELECT count(*) FROM h32_context_packets').fetchone()[0]<MAX_REVISIONS,'CONTEXT_PACKET_CAP')
            rev=(latest['revision'] if latest else 0)+1
            c.execute('INSERT INTO h32_context_packets VALUES(?,?,?,?,?,?,?,?)',
                      (pid,task,rev,cfg,goalsha,body,digest(body.encode()),time.time()))
            row=c.execute('SELECT * FROM h32_context_packets WHERE project=? AND task=? AND revision=?',(pid,task,rev)).fetchone()
            return dict(self._checked(row),reused=False)

    def _checked(self,row):
        body=row['body'];require(digest(body.encode())==row['body_sha'],'CONTEXT_PACKET_INTEGRITY')
        parsed=json.loads(body);m=parsed['mandatory']
        require(m['task_id']==row['task'] and m['project_id']==row['project'] and digest(m['goal'].encode())==row['goal_sha'],'CONTEXT_PACKET_INTEGRITY')
        return dict(parsed,status='OK',revision=row['revision'],packet_sha256=row['body_sha'],created_at=row['created'])

    def get(self,pid,task_id,revision=None):
        p,_=self._scope(pid);task=_id(task_id)
        require(revision is None or type(revision) is int and revision>0,'INVALID_CONTEXT_REVISION')
        s=intake.Store(self.state,create=False)
        with s.conn() as c:
            row=c.execute('''SELECT * FROM h32_context_packets WHERE project=? AND task=?
                           AND (? IS NULL OR revision=?) ORDER BY revision DESC LIMIT 1''',(pid,task,revision,revision)).fetchone()
            require(row is not None,'UNKNOWN_CONTEXT_PACKET');require(row['config_sha']==intake.stamped(p),'PROJECT_REVISION_CHANGED')
            return self._checked(row)

    def record_memory(self,pid,d):
        """Trusted Dot writer. Same existing ProjectMemory revisions archive history."""
        p,_=self._scope(pid)
        _fields(d,('section','name','kind','payload','refs','expected_revision'))
        section=d['section'];require(section in MEMORY_SECTIONS,'INVALID_MEMORY_SECTION')
        name=_id(d['name']);require(len(name)<=48,'INVALID_MEMORY_NAME')
        kind=d['kind'];require(kind in ('approved','fact','hypothesis'),'INVALID_MEMORY_KIND')
        # An approved decision is privileged; hypotheses never supersede it in snapshot.
        memory=ProjectMemory(self._store().base)
        return memory.put(Scope(pid,p['spec']),MEMORY_SECTIONS[section],section+'-'+name,kind,d['payload'],
                          expected=d['expected_revision'],refs=d['refs'])

    def memory_snapshot(self,pid,limit=4):
        p,_=self._scope(pid)
        require(type(limit) is int and 1<=limit<=8,'INVALID_MEMORY_LIMIT')
        memory=ProjectMemory(self._store().base);scope=Scope(pid,p['spec']);out={}
        # Read only one current revision per exact project/spec key, bounded by
        # existing Memory's 250-record cap. Avoid starvation when two sections
        # share a category (architecture/requirements, completed/current).
        scoped=memory_scope(scope)
        with memory.store.conn() as c:
            keys=c.execute('SELECT key FROM records WHERE project=? GROUP BY key ORDER BY max(rowid) DESC LIMIT 250',(scoped,)).fetchall()
        rows=[memory._checked(scope,memory.store.read(scoped,key[0])) for key in keys]
        for section,category in MEMORY_SECTIONS.items():
            latest={}
            for row in rows:
                if row['kind'] not in ('fact','approved') or row['category']!=category or not row['name'].startswith(section+'-'):continue
                if row['name'] not in latest or row['kind']=='approved' and latest[row['name']]['kind']!='approved':
                    latest[row['name']]=row
            out[section]=list(latest.values())[:limit]
        return {'status':'OK','project_id':pid,'spec':p['spec'],'sections':out,
                'archive':'prior revisions retained in existing ProjectMemory; latest accepted records only'}
