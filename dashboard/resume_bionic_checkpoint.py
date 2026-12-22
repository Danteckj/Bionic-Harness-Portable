"""Read-only continuation of the one opt-in Stage 3.1 pilot; never submits a job."""
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parent
KEY='portable-stage31-pilot-unconfigured'
PILOT='11111111-1111-4111-8111-111111111109'

def receipt(checkpoint, verified):
    t=checkpoint.get('task', {})
    r=verified.get('result', {})
    if not (
        checkpoint.get('project')==PILOT and
        checkpoint.get('decision') in ('CHECKPOINT','ROTATE') and
        verified.get('status')=='PASS' and t.get('key')==verified.get('key')==KEY and
        t.get('id')==verified.get('id') and t.get('thread_id')==r.get('codex_thread_id') and
        t.get('sha256') and t['sha256']==verified.get('reverified',{}).get('sha256')
    ):
        raise ValueError('checkpoint/verified receipt mismatch')
    return {'status':'PASS','continuation':'REUSED_VERIFIED_TASK','submitted':False,
            'task_id':t['id'],'thread_id':t['thread_id'],'sha256':t['sha256']}

def main():
    # Portable distribution carries no historical project/task authorization.
    # A test fixture can exercise receipt(), but cannot authorize a live replay.
    raise ValueError("HISTORICAL_PIN_REDACTED")

if __name__=='__main__':
    try: main()
    except Exception as e:
        print(json.dumps({'status':'BLOCKED','reason':'HISTORICAL_PIN_REDACTED'}))
        sys.exit(2)
