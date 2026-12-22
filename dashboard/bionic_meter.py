"""Read-only context telemetry from the opted-in new Bionic test project only."""
import argparse,json,sqlite3
from pathlib import Path
from guards import ContextGuard
from harness import atom,valid_id

def measure(project,session,root=None,window=None,budget=None):
    if budget is not None and (type(window) is not int or type(budget) is not int or not 1024<=budget<=window):
        raise ValueError('test budget must be within the verified context window')
    if not valid_id(project) or not valid_id(session):raise ValueError('invalid test ID')
    base=Path(root) if root else Path.home()/'.lmstudio/apps/bionic/projects'
    p=base/project
    record=json.loads((p/'project.json').read_text())
    if record.get('name') not in {'Bionic Harness 2.0 Stage 3 — Test','Bionic Stage 3.1 Folder Probe'}:raise ValueError('scope: isolated Bionic test project only')
    db=p/'.internal/ng-sessions.sqlite'
    if db.is_symlink():raise ValueError('unexpected database')
    con=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=2)
    try:
        con.execute('pragma query_only=ON')
        row=con.execute('select committed_head_entry_id from sessions where session_id=? and is_transient=0',(session,)).fetchone()
        if not row:raise ValueError('unknown test session')
        ptr=row[0]; seen=set(); used=None
        while ptr and ptr not in seen and len(seen)<10000:
            seen.add(ptr)
            r=con.execute("select previous_id,entry_json->>'$.context.total' from chat_entries where id=?",(ptr,)).fetchone()
            if r is None:break
            ptr,value=r
            if type(value) is int and value>=0:used=value;break
        return {'source':'bionic.saved_context','session':session,'project':project,'used':used,'window':window,
                'budget':budget,'decision':ContextGuard(budget if budget is not None else window).check(used) if window is not None else 'UNVERIFIED_WINDOW'}
    finally:con.close()

def main():
    p=argparse.ArgumentParser()
    p.add_argument('project');p.add_argument('session');p.add_argument('--window',type=int)
    p.add_argument('--checkpoint',required=True,type=Path)
    p.add_argument('--test-budget',type=int)
    p.add_argument('--task-key',choices=['portable-stage31-pilot-unconfigured'])
    a=p.parse_args()
    if a.task_key is not None:
        # Owner-specific historical task alias is not authorized by the portable package.
        raise ValueError("HISTORICAL_PIN_REDACTED")
    o=measure(a.project,a.session,window=a.window,budget=a.test_budget)
    if o['decision'] in ('CHECKPOINT','ROTATE'):
        atom(a.checkpoint,{**o,'next':'Reconcile this session and its output before starting a new session with the saved task reference.'})
    print(json.dumps(o))
if __name__=='__main__':main()
