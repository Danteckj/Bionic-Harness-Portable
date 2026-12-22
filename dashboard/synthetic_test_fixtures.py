"""OFFLINE-only, fabricated inputs for unit tests. Never operational evidence."""
import hashlib
import json

TEST_THREAD="12345678-4321-4234-8234-123456789ab2"
TEST_TASK="12345678-1234-4234-8234-1234567890ab"

def write_stage31_synthetic(folder):
    folder.mkdir(parents=True,exist_ok=True)
    artifact=b"synthetic archive fixture; never a live receipt\n"
    digest=hashlib.sha256(artifact).hexdigest()
    proof={"bytes":len(artifact),"sha256":digest}
    events=[
      {"type":"thread.started","thread_id":TEST_THREAD,"elapsed_ms":0},
      {"type":"turn.started","elapsed_ms":1},
      {"type":"item.started","item_type":"command_execution","elapsed_ms":2},
      {"type":"item.completed","item_type":"command_execution","exit_code":0,"elapsed_ms":3},
      {"type":"item.completed","item_type":"error","error_reason":"CLI_ERROR","elapsed_ms":4},
      {"type":"turn.completed","elapsed_ms":101,"usage_not_context_window":{"input_tokens":70,"output_tokens":30}},
    ]
    rows=[dict(seq=i,**v) for i,v in enumerate(events,1)]
    (folder/"live-events.jsonl").write_text("".join(json.dumps(v)+"\n" for v in rows))
    (folder/"live-artifact.txt").write_bytes(artifact)
    (folder/"live-verify.json").write_text(json.dumps({"id":TEST_TASK,"key":"portable-stage31-pilot-unconfigured",
       "status":"PASS","reverified":proof,"result":{"task_id":TEST_TASK,"codex_thread_id":TEST_THREAD,
        "executor_exit_code":0,"turn_completed":True,"events":len(rows),"verification":proof,"spec_expected_sha256":digest}}))
    return digest

def synthetic_pilot_terminal(task,artifact,spec):
    return {"task_id":task,"owner_id":task,"workspace_owner_id":task,"artifact":str(artifact),
        "reason":None,"codex_thread_id":TEST_THREAD,"turn_completed":True,"executor_exit_code":0,
        "spec_expected_sha256":spec["sha256"],"verification":{"bytes":artifact.stat().st_size,"sha256":spec["sha256"]},
        "events":3}

def synthetic_pilot_events():
    return "".join(json.dumps(v)+"\n" for v in [
        {"type":"thread.started","thread_id":TEST_THREAD},{"type":"turn.started"},{"type":"turn.completed"}])
