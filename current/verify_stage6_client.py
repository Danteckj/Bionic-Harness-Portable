#!/usr/bin/env python3
"""Exercise the same stdio server from a local verified client, not Bionic native."""
from pathlib import Path
import argparse,hashlib,json,uuid,subprocess,sys
ROOT=Path(__file__).resolve().parent
def read(p):return json.loads(Path(p).read_text())
def main():
    c=argparse.ArgumentParser()
    c.add_argument('--approved-example-proof',action='store_true')
    a=c.parse_args()
    evidence=ROOT/'evidence'/'stage6-stdio-project-proof.json'
    if evidence.exists():raise SystemExit('proof exists; do not rerun without changed authorized scope')
    base=[{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-03-26'}},
          {'jsonrpc':'2.0','method':'notifications/initialized'},
          {'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}}]
    def call(n,num,**args):return {'jsonrpc':'2.0','id':num,'method':'tools/call','params':{'name':n,'arguments':args}}
    nonce='stage6-'+uuid.uuid4().hex[:16]
    base += [call('project_checks',3,project_id='example-qa'),
             call('submit_request',4,project_id='example-qa',nonce=nonce,text='Продолжи с последней контрольной точки и проверь исходный сценарий, не меняя существующий файл.')]
    if a.approved_example_proof:
        base += [call('run_project_check',5,project_id='example-qa',check_id='example-check',nonce=nonce),
                 call('run_project_check',6,project_id='example-qa',check_id='example-check',nonce=nonce)]
    p=subprocess.run([sys.executable,'-B',str(ROOT/'stage6_gateway.py')],input=''.join(json.dumps(q,ensure_ascii=False)+'\n' for q in base),
                     capture_output=True,text=True,cwd=ROOT,timeout=45,check=True)
    records={r['id']:r for r in map(json.loads,p.stdout.splitlines())}
    def q(id_):return json.loads(records[id_]['result']['content'][0]['text'])
    j={'scope':'real local stdio client, not Bionic model automation','tool_count':len(records[2]['result']['tools']),
       'project_catalog':q(3),'intake':q(4),'native_bionic_execution':False}
    if a.approved_example_proof:
        x,y=q(5),q(6)
        assert x['status']=='PASS' and x['executed'] and x['terminal_marker_present'] and x['binary_unchanged']
        assert y['status']=='PASS' and not y['executed'] and y['reused']
        j.update(actual_project_check=x,duplicate_request=y)
    with evidence.open('x') as out:json.dump(j,out,ensure_ascii=False,indent=2);out.write('\n')
    print(json.dumps(j,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
