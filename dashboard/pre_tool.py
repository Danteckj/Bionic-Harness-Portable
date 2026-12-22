#!/usr/bin/env python3
"""Example official Codex PreToolUse hook for a tightly closed echo-only smoke.
Not installed globally. Hook trust is a separate human step; do not bypass it.
"""
import json,sys
ALLOWED={"printf '%s\\n' 'hook-smoke-ok'"}
def evaluate(data):
    inp=data.get('tool_input')
    if not isinstance(inp,dict) or data.get('tool_name')!='Bash' or inp.get('command') not in ALLOWED:
        return {'hookSpecificOutput':{'hookEventName':'PreToolUse','permissionDecision':'deny','permissionDecisionReason':'Command outside closed pilot allowlist.'}}
    return {}
if __name__=='__main__':
    try: evt=json.loads(sys.stdin.buffer.readline(32768))
    except (ValueError,TypeError):evt={}
    print(json.dumps(evaluate(evt if isinstance(evt,dict) else {})))
