"""Adapter for official thread/tokenUsage/updated notifications."""
from guards import ContextGuard
from harness import atom, valid_id

def observe(event, owned_thread, checkpoint, project, next_action, limit=None):
    if event.get('method')!='thread/tokenUsage/updated': return None
    data=event.get('params',{})
    if data.get('threadId')!=owned_thread or not valid_id(owned_thread): return None
    turn=data.get('turnId')
    stats=data.get('tokenUsage',{})
    window=stats.get('modelContextWindow')
    latest=stats.get('last',{})
    used=latest.get('totalTokens')
    if not valid_id(turn) or type(window) is not int or window<1024 or type(used) is not int or used<0:
        return {'decision':'UNVERIFIED_WINDOW'}
    if limit is not None and (type(limit) is not int or not 1024<=limit<=window):
        raise ValueError('invalid project budget')
    guard=ContextGuard(min(window,limit) if limit else window)
    decision=guard.check(used)
    sample={'decision':decision,'model_window':window,'enforced_window':guard.window,'used_last_step':used,
            'thread_id':owned_thread,'turn_id':turn,'source':'codex_app_server.thread/tokenUsage/updated'}
    if decision in {'CHECKPOINT','ROTATE'}:
        atom(checkpoint,{**sample,'project':project,'next':next_action})
    return sample
