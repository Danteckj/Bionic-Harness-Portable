"""Trusted local operator glue for existing Harness 3.2 modules. Not an MCP write API.
Goal pins and checkpoints are stored in the Stage6 intake registry using transactions.
Context Builder never dispatches, checks are evidence requirements, not arbitrary shell.
"""
from pathlib import Path
import json, time
from stage6_intake import Store, stamped, sha
from adaptive_runtime import json_text, require, safe_rel, safe_read, digest
from project_context import ContextBuilder
from supervisor_guards import seal_goal, verify_goal, checkpoint_goal, verify_checkpoint, acceptance_guard, current_gate_acceptance, gate_check_refs, gate_task_checks, gate_spec_current, gate_oracle_current
from supervisor_live import write_atomic

class SupervisorOperator:
    def __init__(self,state,config):self.state=Path(state);self.config=config
    def store(self):
        s=Store(self.state)
        with s.conn(write=True) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS h32_goal_pins(project TEXT NOT NULL,task TEXT NOT NULL,goal_sha TEXT NOT NULL,sealed TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 0,checkpoint TEXT,checkpoint_sha TEXT,acceptance TEXT,updated REAL NOT NULL,PRIMARY KEY(project,task))''')
            db.execute("CREATE TABLE IF NOT EXISTS h321_reviewed_packets(project TEXT NOT NULL,task TEXT NOT NULL,revision INTEGER NOT NULL,packet_sha TEXT NOT NULL,goal_sha TEXT NOT NULL,PRIMARY KEY(project,task,revision))")
            db.execute("CREATE TABLE IF NOT EXISTS h321_native_receipts(project TEXT NOT NULL,task TEXT NOT NULL,session TEXT NOT NULL,revision INTEGER NOT NULL,packet_sha TEXT NOT NULL,message_sha TEXT NOT NULL,goal_sha TEXT NOT NULL,PRIMARY KEY(project,task,session,revision))")
        return s
    def scope(self,pid):
        from adaptive_runtime import Adaptive
        return Adaptive(self.state,self.config).scope(pid)
    def _row(self,db,pid,task):
        r=db.execute('SELECT * FROM h32_goal_pins WHERE project=? AND task=?',(pid,task)).fetchone();require(r is not None,'GOAL_PIN_UNAVAILABLE');return r
    def _spec_refs(self,root,refs):
        require(type(refs)is list and 1<=len(refs)<=12 and len(set(refs))==len(refs),'INVALID_SPEC_REFS')
        return [{'path':rel,'sha256':digest(safe_read(root,rel,2*1024*1024))} for rel in refs]
    def spec_pin(self,pid,refs):
        _,root=self.scope(pid)
        return sha([(x['path'],x['sha256']) for x in self._spec_refs(root,refs)])
    def prepare(self,pid,data):
        require(type(data)is dict and set(data)=={'context','contract','spec_refs'},'INVALID_PREPARE')
        p,root=self.scope(pid);ctx=data['context'];raw=data['contract']
        refs=self._spec_refs(root,data['spec_refs'])
        if type(raw)is dict and 'gate_contract' in raw:
            gc=raw['gate_contract'];require(type(gc)is dict,'INVALID_GATE_CONTRACT')
            require(gc.get('spec_refs',refs)==refs,'GATE_SPEC_PIN_MISMATCH')
            raw={**raw,'gate_contract':{**gc,'spec_refs':refs}}
        goal=seal_goal(raw);imm=goal['immutable'];task=imm['task_id']
        require(imm['project_id']==pid and ctx['task_id']==task and ctx['goal']==imm['goal'],'CONTEXT_GOAL_MISMATCH')
        require(imm['spec_sha256']==sha([(x['path'],x['sha256']) for x in refs]),'SPEC_HASH_MISMATCH')
        require(list(imm['constraints'])==ctx['constraints'],'CONSTRAINT_SCOPE_MISMATCH')
        if 'config_sha256' in imm:require(imm['config_sha256']==stamped(p),'CONFIG_HASH_MISMATCH')
        require({x['id']:x['description'] for x in imm['criteria']}=={x['id']:x['description'] for x in ctx['criteria'] if type(x)is dict and 'id'in x and 'description'in x},'CRITERIA_SCOPE_MISMATCH')
        require({x['path'] for x in imm['artifacts']}==set(ctx['artifacts']),'ARTIFACT_SCOPE_MISMATCH')
        if 'gate_contract' in imm:
            require({rid for gate in imm['gate_contract']['gates'] for rid in gate['requirements']}==
                    {x['id'] for x in ctx['requirements']},'GATE_REQUIREMENT_COVERAGE_MISMATCH')
            require(ctx['checks']==gate_check_refs(imm),'GATE_TASK_CHECKS_MISMATCH')
            ctx={**ctx,'checks':gate_task_checks(imm)}
            require(gate_oracle_current(root,imm),'GATE_ORACLE_INPUT_CHANGED')
        s=self.store()
        with s.conn(write=True) as db:
            old=db.execute('SELECT goal_sha,sealed FROM h32_goal_pins WHERE project=? AND task=?',(pid,task)).fetchone()
            if old:
                require(old['goal_sha']==goal['goal_sha256'] and json.loads(old['sealed'])==goal,'GOAL_IMMUTABLE')
        packet=ContextBuilder(self.state,self.config).build(pid,ctx)
        if 'gate_contract' in imm:
            require(gate_spec_current(root,imm),'GATE_SPEC_CHANGED')
            require(gate_oracle_current(root,imm),'GATE_ORACLE_INPUT_CHANGED')
            require(packet['mandatory']['checks']==gate_task_checks(imm),'GATE_TASK_CHECKS_MISMATCH')
        with s.conn(write=True) as db:
            old=db.execute('SELECT goal_sha,sealed FROM h32_goal_pins WHERE project=? AND task=?',(pid,task)).fetchone()
            if old:require(old['goal_sha']==goal['goal_sha256'] and json.loads(old['sealed'])==goal,'GOAL_IMMUTABLE')
            else:db.execute('INSERT INTO h32_goal_pins(project,task,goal_sha,sealed,updated) VALUES(?,?,?,?,?)',(pid,task,goal['goal_sha256'],json_text(goal),time.time()))
            db.execute('INSERT OR IGNORE INTO h321_reviewed_packets VALUES(?,?,?,?,?)',(pid,task,packet['revision'],packet['packet_sha256'],goal['goal_sha256']))
            reviewed=db.execute('SELECT packet_sha,goal_sha FROM h321_reviewed_packets WHERE project=? AND task=? AND revision=?',(pid,task,packet['revision'])).fetchone()
            require(reviewed['packet_sha']==packet['packet_sha256'] and reviewed['goal_sha']==goal['goal_sha256'],'REVIEWED_PACKET_CONFLICT')
        return {'status':'CONFIGURED','packet':packet,'goal_sha256':goal['goal_sha256'],'dispatch':False}
    def get(self,pid,task):
        _,root=self.scope(pid);s=self.store()
        with s.conn() as db:
            r=self._row(db,pid,task);g=json.loads(r['sealed']);imm=verify_goal(g,r['goal_sha'])
            result={'status':'OK','goal_sha256':r['goal_sha'],'revision':r['revision'],'checkpoint_sha256':r['checkpoint_sha'],'checkpoint':json.loads(r['checkpoint']) if r['checkpoint'] else None,'acceptance':json.loads(r['acceptance']) if r['acceptance'] else None}
            if 'gate_contract' in imm:
                result['gate_contract']=imm['gate_contract']
                anchor=r['checkpoint_sha'] or r['goal_sha']
                if r['revision']:
                    saved=verify_checkpoint(g,r['goal_sha'],json.loads(r['checkpoint']),r['revision'],r['checkpoint_sha'])
                    at=saved['gate_created_at']
                else:
                    old=result['acceptance'] or {}
                    at=old.get('gate_checkpoint_at') if old.get('gate_checkpoint_revision')==0 else r['updated']
                require(type(at) in (int,float) and at>0,'GATE_CHECKPOINT_TIME_REQUIRED')
                result.update(gate_checkpoint_at=at,gate_checkpoint_sha256=anchor)
                result['acceptance']=current_gate_acceptance(root,result['acceptance'],r['revision'],anchor)
                if not gate_spec_current(root,imm):result.update(status='BLOCKED',blocker='GATE_SPEC_CHANGED')
                elif not gate_oracle_current(root,imm):result.update(status='BLOCKED',blocker='GATE_ORACLE_INPUT_CHANGED')
            return result
    def checkpoint(self,pid,d):
        self.scope(pid);require(type(d)is dict and set(d)=={'task_id','revision','checkpoint'},'INVALID_CHECKPOINT_INPUT');s=self.store()
        with s.conn(write=True) as db:
            r=self._row(db,pid,d['task_id']);require(d['revision']==r['revision'],'REVISION_CONFLICT');g=json.loads(r['sealed']);saved=checkpoint_goal(g,r['goal_sha'],r['revision'],d['checkpoint'],time.time() if 'gate_contract' in g['immutable'] else None)
            # checkpoint_goal returns immutable pin, revision and canonical digest.
            rev=saved['checkpoint']['revision'];sha=saved['checkpoint_sha256'];verify_checkpoint(g,r['goal_sha'],saved,rev,sha)
            db.execute('UPDATE h32_goal_pins SET revision=?,checkpoint=?,checkpoint_sha=?,updated=? WHERE project=? AND task=?',(rev,json_text(saved),sha,time.time(),pid,d['task_id']))
        return saved
    def accept(self,pid,d):
        p,root=self.scope(pid);require(type(d)is dict and set(d)=={'task_id','review'},'INVALID_REVIEW_INPUT');s=self.store()
        with s.conn(write=True) as db:
            r=self._row(db,pid,d['task_id']);g=json.loads(r['sealed']);prior=json.loads(r['acceptance']) if r['acceptance'] else {}
            if 'gate_contract' in g['immutable']:
                cp=json.loads(r['checkpoint']) if r['checkpoint'] else {}
                if r['revision']:
                    saved=verify_checkpoint(g,r['goal_sha'],cp,r['revision'],r['checkpoint_sha'])
                    at=saved['gate_created_at'];anchor=r['checkpoint_sha']
                else:
                    at=prior.get('gate_checkpoint_at') if prior.get('gate_checkpoint_revision')==0 else r['updated']
                    anchor=r['goal_sha']
                require(type(d['review'].get('reviewed_at')) in (int,float) and d['review']['reviewed_at']<=time.time(),'GATE_REVIEW_TIME_UNVERIFIED')
                v=acceptance_guard(root,g,r['goal_sha'],d['review'],r['revision'],at,anchor)
                if prior.get('review_sha256')!=v['review_sha256']:
                    require(prior.get('gate_review_cycle')!=v['gate_review_cycle'],'GATE_REVIEW_CYCLE_REUSED')
                    if prior.get('gate_reviewed_at') is not None:
                        require(v['gate_reviewed_at']>prior['gate_reviewed_at'],'GATE_REVIEW_NOT_MONOTONIC')
                if cp.get('checkpoint',{}).get('blocker'):
                    v.update(status='BLOCKED',accepted=False,verification_status='BLOCKED',gaps=[*v['gaps'],'checkpoint_blocked'])
            else:v=acceptance_guard(root,g,r['goal_sha'],d['review'],r['revision'])
            db.execute('UPDATE h32_goal_pins SET acceptance=?,updated=? WHERE project=? AND task=?',(json_text(v),time.time(),pid,d['task_id']))
        return v
    def _reviewed_packet(self,db,pid,task,packet,pin):
        row=db.execute('SELECT packet_sha,goal_sha FROM h321_reviewed_packets WHERE project=? AND task=? AND revision=?',(pid,task,packet['revision'])).fetchone()
        require(row is not None and row['packet_sha']==packet['packet_sha256'] and row['goal_sha']==pin['goal_sha256'],'PACKET_NOT_OPERATOR_REVIEWED')
    def read_reviewed_task(self,pid,task):
        """The native MCP read path shares the reviewed packet gate; read-only registry."""
        builder=ContextBuilder(self.state,self.config);p,root=builder._scope(pid);s=Store(self.state,create=False)
        with s.conn() as db:
            row=db.execute('SELECT * FROM h32_context_packets WHERE project=? AND task=? ORDER BY revision DESC LIMIT 1',(pid,task)).fetchone()
            require(row is not None and row['config_sha']==stamped(p),'PREPARED_TASK_UNAVAILABLE')
            packet=builder._checked(row);g=self._row(db,pid,task);imm=verify_goal(json.loads(g['sealed']),g['goal_sha'])
            if 'gate_contract' in imm:
                require(gate_spec_current(root,imm),'GATE_SPEC_CHANGED')
                require(gate_oracle_current(root,imm),'GATE_ORACLE_INPUT_CHANGED')
                require(packet['mandatory']['checks']==gate_task_checks(imm),'GATE_TASK_CHECKS_MISMATCH')
            self._reviewed_packet(db,pid,task,packet,{'goal_sha256':g['goal_sha']})
            return packet
    def _active_pin(self,pid,task,pin):
        from supervisor_native_handoff import get_task
        t=get_task(self.state/'supervisor-active.json')
        require(t['project_id']==pid and t['task_id']==task and t['goal_sha256']==pin['goal_sha256'] and t['checkpoint_sha256']==pin['checkpoint_sha256'] and t['checkpoint_revision']==pin['revision'],'NATIVE_TASK_PIN_MISMATCH')
        return t
    def resume_packet(self,pid,data):
        """Trusted local-only lean handoff. No dispatch. Full if base receipt unknown."""
        require(type(data)is dict and set(data)<= {'task_id','base_revision'} and 'task_id'in data,'INVALID_RESUME_INPUT')
        from lean_resume import build_handoff,native_base_receipt
        builder=ContextBuilder(self.state,self.config);task=data['task_id'];current=builder.get(pid,task);pin=self.get(pid,task);require(pin['status']=='OK',pin.get('blocker','GATE_SPEC_CHANGED'))
        base=None;received=False;s=self.store()
        with s.conn() as db:
            self._reviewed_packet(db,pid,task,current,pin)
            if 'base_revision'in data:
                base=builder.get(pid,task,data['base_revision']);self._reviewed_packet(db,pid,task,base,pin)
                try:
                    t=self._active_pin(pid,task,pin)
                    r=db.execute('SELECT * FROM h321_native_receipts WHERE project=? AND task=? AND session=? AND revision=?',(pid,task,t['session_id'],base['revision'])).fetchone()
                    if r and r['packet_sha']==base['packet_sha256'] and r['goal_sha']==pin['goal_sha256']:
                        received=native_base_receipt(t['project_uuid'],t['session_id'],base,r['message_sha'])
                except (OSError,ValueError,TypeError,KeyError):pass
        require(builder.get(pid,task)['packet_sha256']==current['packet_sha256'] and self.get(pid,task)==pin,'HANDOFF_STATE_CHANGED')
        return build_handoff(current,pin,base,received)
    def record_resume_receipt(self,pid,data):
        """Record only observed exact committed FULL message of current reviewed card."""
        require(type(data)is dict and set(data)=={'task_id'},'INVALID_RECEIPT_INPUT')
        from lean_resume import build_handoff,native_base_receipt
        task=data['task_id'];builder=ContextBuilder(self.state,self.config);packet=builder.get(pid,task);pin=self.get(pid,task);require(pin['status']=='OK',pin.get('blocker','GATE_SPEC_CHANGED'));t=self._active_pin(pid,task,pin);message=build_handoff(packet,pin)['message'];ms=digest(message.encode('utf-8'));s=self.store()
        with s.conn(write=True) as db:
            self._reviewed_packet(db,pid,task,packet,pin)
            require(native_base_receipt(t['project_uuid'],t['session_id'],packet,ms),'EXACT_NATIVE_RECEIPT_UNAVAILABLE')
            db.execute('INSERT OR IGNORE INTO h321_native_receipts VALUES(?,?,?,?,?,?,?)',(pid,task,t['session_id'],packet['revision'],packet['packet_sha256'],ms,pin['goal_sha256']))
            r=db.execute('SELECT message_sha FROM h321_native_receipts WHERE project=? AND task=? AND session=? AND revision=?',(pid,task,t['session_id'],packet['revision'])).fetchone()
            require(r['message_sha']==ms,'NATIVE_RECEIPT_CONFLICT')
        return {'status':'VERIFIED','packet_sha256':packet['packet_sha256'],'message_sha256':ms,'session_id':t['session_id'],'revision':packet['revision'],'dispatch':False}
    def publish(self,pid,packet,rel):
        _,root=self.scope(pid);parts=safe_rel(rel);out=root.joinpath(*parts)
        require(out.parent.resolve()==out.parent and out.parent.is_dir(),'UNSAFE_PACKET_PATH')
        require(out.name.startswith('TASK-') and out.suffix=='.json','PACKET_NAME_REQUIRED')
        value=packet['mandatory'];require(value['project_id']==pid,'PACKET_SCOPE_MISMATCH')
        checked=self.read_reviewed_task(pid,value['task_id']);require(checked['packet_sha256']==packet['packet_sha256'] and checked['revision']==packet['revision'] and checked['mandatory']==value,'PACKET_NOT_OPERATOR_REVIEWED')
        require(out.name==f"TASK-{value['task_id']}-r{packet['revision']}.json",'PACKET_VERSION_REQUIRED')
        if out.exists():require(json.loads(out.read_text(encoding='utf-8'))==value,'PACKET_ALREADY_EXISTS')
        else:write_atomic(out,value)
        return str(out)
