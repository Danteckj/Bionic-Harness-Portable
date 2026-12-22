"""Independent actual offline oracle execution. No model or live state."""
import tempfile, hashlib,json, pathlib, subprocess, sys,time, os
candidate=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(candidate/'current'))
from completion_guard import ds
from stage6_intake import sha
from supervisor_operator import SupervisorOperator
from supervisor_guards import GATE_CONTRACT_SCHEMA,GATE_RECEIPT_SCHEMA,REVIEW_SCHEMA
with tempfile.TemporaryDirectory(prefix='curator-gate-actual-') as td:
    base=pathlib.Path(td).resolve();root=base/'project';root.mkdir();state=base/'state'
    spec=root/'spec.md';spec.write_text('# R1\nFixture artifact must contain the agreed payload.\n')
    oracle=root/'fixture_check.py';oracle.write_text('from pathlib import Path\nimport sys\nif Path("artifact.txt").read_bytes() != b"verified fixture\\n": sys.exit(4)\nprint("CURATOR_FIXTURE_VERIFIED_01")\n')
    config={'projects':{'demo':{'root':str(root),'spec':'v1','workspaces':{'mac':'demo-local'},'allowed_workflows':[]}}};cfg=base/'runtime.json';cfg.write_text(json.dumps(config))
    def run_cli(action,data,extra=()):
        pth=base/'input.json';pth.write_text(json.dumps(data));p=subprocess.run([sys.executable,'-B',str(candidate/'current/adaptive_cli.py'),'--config',str(cfg),'--state',str(state),action,'--project','demo','--data',str(pth),*extra],capture_output=True);
        if p.returncode: raise RuntimeError(p.stderr.decode("utf-8","replace"))
        return json.loads(p.stdout)
    def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    argv=['python3','fixture_check.py'];mark='CURATOR_FIXTURE_VERIFIED_01';command=ds(argv)
    ctx={'task_id':'unlazy-fixture-01','goal':'Verify the actual fixture output','requirements':[{'id':'R1','description':'Artifact contains agreed payload','source':'spec.md#R1'}],'files':[{'path':'spec.md','start_line':1,'line_count':2}],'symbols':[],'criteria':[{'id':'C1','description':'Verify agreed payload'}],'checks':['gate:g1'],'artifacts':['artifact.txt'],'last_verified':'Artifact not created','constraints':['No production changes'],'next_action':'Create and verify fixture artifact'}
    goal={'task_id':ctx['task_id'],'project_id':'demo','goal':ctx['goal'],'spec_sha256':sha([('spec.md',digest(spec))]),'constraints':ctx['constraints'],'criteria':[{'id':'C1','description':'Verify agreed payload','mode':'OFFLINE'}],'artifacts':[{'id':'A1','path':'artifact.txt'}],'tests':[{'id':'T1','mode':'OFFLINE','command_sha256':command}], 'gate_contract':{'schema':GATE_CONTRACT_SCHEMA,'gates':[{'id':'g1','kind':'runnable','outcome':'Actual independent fixture check passes','requirements':['R1'],'criteria':['C1'],'artifacts':['A1'],'tests':['T1'],'constraints':[1],'oracle':{'cwd':'.','argv':argv,'command_sha256':command,'expected_marker':mark,'inputs':[{'id':'O1','path':'fixture_check.py','sha256':digest(oracle)}]}}]}}
    prepared=run_cli('context_prepare',{'context':ctx,'contract':goal,'spec_refs':['spec.md']},('--output','TASK-unlazy-fixture-01-r1.json'))
    task=json.loads((root/'TASK-unlazy-fixture-01-r1.json').read_text());assert mark in task['checks'][0] and 'gate:g1' in task['checks'][0]
    pin=run_cli('goal_status',{'task_id':ctx['task_id']});g=pin['gate_contract']['gates'][0]
    art=root/'artifact.txt';art.write_bytes(b'wrong fixture\n')
    # Actual negative control: the correct marker cannot appear when the artifact fails.
    neg=subprocess.run(argv,cwd=root,capture_output=True,timeout=10);assert neg.returncode==4 and mark.encode() not in neg.stdout
    art.write_bytes(b'verified fixture\n');start=time.time();pos=subprocess.run(argv,cwd=root,capture_output=True,timeout=10);end=time.time();assert pos.returncode==0 and mark.encode() in pos.stdout.splitlines()
    output=root/'output.txt';output.write_bytes(pos.stdout+b'\n'+pos.stderr if pos.stdout and pos.stderr else pos.stdout+pos.stderr)
    reviewed=root/'criterion.md';reviewed.write_text('Independent reader compared exact actual artifact bytes to spec; negative control rejected.')
    receipt={'schema':GATE_RECEIPT_SCHEMA,'task_id':ctx['task_id'],'project_id':'demo','goal_sha256':prepared['goal_sha256'],'test_id':'T1','execution_id':'independent-actual-local-run','mode':'OFFLINE','command_sha256':command,'exit_code':pos.returncode,'source':'native_terminal','gate_id':g['id'],'gate_sha256':ds(g),'review_cycle':'cycle-actual-1','checkpoint_revision':pin['revision'],'checkpoint_sha256':pin['gate_checkpoint_sha256'],'parent_verified':True,'expected_marker':mark,'expect_matched':True,'output_path':'output.txt','output_sha256':digest(output),'output_bytes':output.stat().st_size,'started_at':start,'finished_at':end,'artifact_sha256s':{'A1':digest(art)},'cwd':'.','argv':argv}
    rcpt=root/'receipt.json';rcpt.write_text(json.dumps(receipt));review={'schema':REVIEW_SCHEMA,'reviewer':'dot','task_id':ctx['task_id'],'project_id':'demo','goal_sha256':prepared['goal_sha256'],'reviewed_at':time.time(),'artifacts':[{'id':'A1','path':'artifact.txt','sha256':digest(art)}],'criteria':[{'id':'C1','mode':'OFFLINE','outcome':'verified','path':'criterion.md','sha256':digest(reviewed),'finding':'Actual independent comparison and negative control'}],'tests':[{'id':'T1','mode':'OFFLINE','receipt_path':'receipt.json','receipt_sha256':digest(rcpt)}],'blocking_defects':[],'gate_review':{'cycle':'cycle-actual-1','checkpoint_revision':pin['revision'],'checkpoint_sha256':pin['gate_checkpoint_sha256'],'abandoned':[]}}
    accept=run_cli('goal_accept',{'task_id':ctx['task_id'],'review':review});assert accept['accepted'] and accept['status']=='ACCEPTED';assert run_cli('goal_status',{'task_id':ctx['task_id']})['acceptance']['accepted']
    # R3 must prevent dispatch on stale oracle input and mark accepted evidence stale.
    oracle.write_text(oracle.read_text()+'# changed input\n');stale=run_cli('goal_status',{'task_id':ctx['task_id']});assert not stale['acceptance']['accepted'];op=SupervisorOperator(state,config)
    try:op.read_reviewed_task('demo',ctx['task_id']);raise AssertionError('stale input dispatch allowed')
    except ValueError as exc:assert 'GATE' in str(exc)
    print(json.dumps({'status':'OFFLINE_PASS','actual_negative_exit':neg.returncode,'actual_positive_exit':pos.returncode,'accepted_gates':accept['verified_gates'],'stale_input_rejected':True,'source':'real local subprocess + existing operator CLI, isolated fixture'},ensure_ascii=False))
