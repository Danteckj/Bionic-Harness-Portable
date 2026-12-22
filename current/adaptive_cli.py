"""Local operator interface for reviewed evidence and compact dashboard summary.
Do not expose review/learn as general MCP tools."""
import argparse,json,sys
from pathlib import Path
from adaptive_runtime import Adaptive,parse
from stage6_gateway import load_cfg
from stage6_intake import Store
def dashboard_summary(state):
    import sqlite3
    path=Path(state).absolute()/"stage6-intake.sqlite"
    if not path.is_file() or path.resolve()!=path:return None
    try:
        # Store validates permissions/ownership before reading.
        store=Store(Path(state),create=False)
        with store.conn() as c:
            rows=c.execute("""SELECT i.project,i.status,count(*) FROM h3_native m JOIN intake_requests i ON i.request_id=m.request_id GROUP BY i.project,i.status ORDER BY i.project,i.status LIMIT 100""").fetchall()
            return [{"project":r[0],"status":r[1].removeprefix("H3_"),"count":r[2]} for r in rows]
    except (sqlite3.Error,OSError,ValueError):return None
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True,type=Path);p.add_argument("--state",required=True,type=Path)
    p.add_argument("action",choices=["review","learn","summary","review_packet","context_prepare","context_get","context_resume","context_receipt","token_profile","memory_record","memory_snapshot","goal_status","goal_checkpoint","goal_accept","spec_pin"])
    p.add_argument("--project");p.add_argument("--data",type=Path);p.add_argument("--analytics",type=Path);p.add_argument("--output",help="Versioned project-relative TASK file (context_prepare only)")
    a=p.parse_args(argv);runtime=Adaptive(a.state,load_cfg(a.config))
    if a.action=="summary":
        value={"scope":"native_cards_only","rows":dashboard_summary(a.state)}
        if a.analytics:value["analytics"]=parse(a.analytics.read_text(encoding="utf-8"))
    elif a.action in {"context_prepare","context_get","context_resume","context_receipt","token_profile","memory_record","memory_snapshot","goal_status","goal_checkpoint","goal_accept","spec_pin"}:
        if not a.project or not a.data:p.error("project and data required")
        from supervisor_operator import SupervisorOperator
        from project_context import ContextBuilder
        require_data=a.data
        if require_data.is_symlink() or require_data.stat().st_size>524288:raise ValueError("unsafe operator input")
        d=parse(require_data.read_text(encoding="utf-8"));op=SupervisorOperator(a.state,load_cfg(a.config));builder=ContextBuilder(a.state,load_cfg(a.config))
        if a.action=="context_prepare":
            value=op.prepare(a.project,d)
            if a.output:value["task_file"]=op.publish(a.project,value["packet"],a.output)
        elif a.action=="context_get":value=builder.get(a.project,d["task_id"],d.get("revision"))
        elif a.action=="context_resume":value=op.resume_packet(a.project,d)
        elif a.action=="context_receipt":value=op.record_resume_receipt(a.project,d)
        elif a.action=="token_profile":
            from token_profiler import profile_session
            from supervisor_native_handoff import get_task
            from adaptive_runtime import require
            task=get_task(a.state/'supervisor-active.json');pin=op.get(a.project,task['task_id'])
            require(task['project_id']==a.project and task['goal_sha256']==pin['goal_sha256'] and task['checkpoint_sha256']==pin['checkpoint_sha256'] and task['checkpoint_revision']==pin['revision'],'NATIVE_TASK_PIN_MISMATCH')
            require(type(d)is dict and set(d)<={'task_entries'} ,'INVALID_TOKEN_PROFILE_INPUT')
            value=profile_session(task['project_uuid'],task['session_id'],task_entries=d.get('task_entries'))
            from supervisor_live import session_observation
            o=session_observation(task['project_uuid'],task['session_id']);start=o['started_at'] if not o['partial_chain'] else None
            def since(k):return round(o[k]-start,3) if start is not None and o.get(k) is not None and o[k]>=start else None
            value['startup_observation']={'start_estimate_tokens':o['first_context_estimate'],'first_tool_request_seconds':since('first_tool_requested_at'),'first_tool_confirmed_seconds':since('first_tool_at'),'first_code_action_seconds':since('first_code_at'),'graphify_calls':o['graphify_calls'],'tool_calls':o['tool_calls'],'candidate_repeat_calls':o['repeated_calls'],'engine_start_tokens':None,'engine_preparation_tokens':None,'source':'native_saved_session_observed; relevance independently reviewed by Dot','targets':{'startup_engine_tokens':15000,'preparation_engine_tokens':5000,'first_tool_seconds':60,'first_code_seconds':120},'interrupt_work':False}
        elif a.action=="memory_record":value=builder.record_memory(a.project,d)
        elif a.action=="memory_snapshot":value=builder.memory_snapshot(a.project,d.get("limit",4))
        elif a.action=="goal_status":value=op.get(a.project,d["task_id"])
        elif a.action=="goal_checkpoint":value=op.checkpoint(a.project,d)
        elif a.action=="goal_accept":value=op.accept(a.project,d)
        else:value={"spec_sha256":op.spec_pin(a.project,d["refs"])}
    else:
        if not a.project or not a.data:p.error("project and data required")
        d=parse(a.data.read_text(encoding="utf-8"));project,root=runtime.scope(a.project)
        if a.action=="review":value=runtime.attach_reviewed(a.project,project,root,d)
        elif a.action=="learn":value=runtime.learn_reviewed(a.project,project,root,d)
        else:
            task=d.get("request_id")
            value=runtime.status(a.project,project,{"request_id":task})
            from adaptive_runtime import safe_read,digest
            paths=d.get("artifacts",value["progress"]["refs"])
            if not isinstance(paths,list) or len(paths)>12:raise ValueError("invalid review packet paths")
            value["review_artifacts"]=[]
            for rel in paths:
                try:value["review_artifacts"].append({"path":rel,"sha256":digest(safe_read(root,rel,64*1024*1024))})
                except (ValueError,OSError):value["review_artifacts"].append({"path":rel,"state":"UNAVAILABLE"})
            value["review_instructions"]="Review against criteria and actual artifacts independently. Report defects and uncertainty. Only a trusted operator may attach reviewed evidence."
    print(json.dumps(value,ensure_ascii=False,indent=2))
if __name__=="__main__":main()
