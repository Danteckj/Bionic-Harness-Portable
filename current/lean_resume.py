"""Lean Runtime handoff. No dispatch, DB writes, model requests or permission changes.
Full card on a new session; delta only after a same-session exact full-card receipt.
A reference/marker alone is not proof of receipt. Unknown evidence => full bounded card.
"""
import json,sqlite3
from pathlib import Path
from adaptive_runtime import json_text,require,digest
from completion_guard import ds,hx

VERSION='3.2.1'
MAX_HANDOFF_BYTES=16000
PINNED=('schema','project_id','task_id','spec','working_directory','goal','constraints','criteria','requirements','expected_artifacts')

def _optional(packet):
 return [{k:e[k] for k in ('path','sha256','size_bytes','symbols') if k in e} for e in packet.get('optional',{}).get('files',[])]

def _executor_mandatory(packet):
 """Keep exact task scope; compact navigation (full graph log stays in registry)."""
 m=dict(packet['mandatory']);g=m.get('graphify')
 if not isinstance(g,dict):return m
 groups=packet.get('graphify_log',{}).get('queries',[]);nav=[];edges=[]
 # Fair across targeted queries, so the first frontend query cannot crowd out backend.
 for q in groups:
  for n in [x for x in q.get('nodes',[]) if x.get('fresh') is True][:2]:
   v=[n.get('path'),n.get('label'),n.get('line')]
   if v not in nav:nav.append(v)
  for e in [x for x in q.get('edges',[]) if x.get('fresh') is True][:2]:
   v=[e.get('source'),e.get('relation'),e.get('target'),e.get('path'),e.get('line')]
   if v not in edges:edges.append(v)
 if not groups:
  nav=[[x.get('path'),x.get('label'),x.get('line')] for x in g.get('navigation',[]) if x.get('fresh') is True][:8]
  edges=[[x.get('source'),x.get('relation'),x.get('target'),x.get('path'),x.get('line')] for x in g.get('dependencies',[]) if x.get('fresh') is True][:8]
 m['graphify']={'readiness':g.get('readiness'),'nodes_path_symbol_line':nav[:16],'edges_from_relation_to_path_line':edges[:16],'fallback':g.get('fallback'),'full_evidence':'supervisor_task or Dot if specifically needed'}
 return m

def _checkpoint(pin,m):
 require(hx(pin.get('goal_sha256')),'GOAL_PIN_REQUIRED');saved=pin.get('checkpoint')
 if saved is None:
  require(pin.get('revision')==0,'CHECKPOINT_REQUIRED');return None
 cp=saved['checkpoint'];h=pin.get('checkpoint_sha256')
 require(hx(h) and saved['checkpoint_sha256']==h and ds(cp)==h and cp['revision']==pin['revision'] and cp['goal_sha256']==pin['goal_sha256'] and cp['project_id']==m['project_id'] and cp['task_id']==m['task_id'],'CHECKPOINT_INTEGRITY')
 return cp

def _full_payload(packet,pin):
 m=_executor_mandatory(packet);cp=_checkpoint(pin,m)
 return {'schema':'harness.lean-handoff/3.2.1','mode':'FULL','packet_sha256':packet['packet_sha256'],'revision':packet['revision'],'goal_sha256':pin['goal_sha256'],'mandatory':m,'checkpoint':cp,'optional_files':_optional(packet)}

def build_handoff(current,pin,base=None,base_received=False):
 m=_executor_mandatory(current);require(hx(current['packet_sha256']),'PACKET_HASH_REQUIRED');full=_full_payload(current,pin)
 full_message='H321-TASK:'+current['packet_sha256']+'\n'+json_text(full)
 payload=full;message=full_message
 if base is not None and base_received:
  require(hx(base['packet_sha256']) and 0<base['revision']<=current['revision'],'INVALID_BASE_REVISION')
  b=_executor_mandatory(base);require(all(b.get(k)==m.get(k) for k in PINNED),'RESUME_SCOPE_CHANGED')
  changes={k:v for k,v in m.items() if b.get(k)!=v};removed=sorted(set(b)-set(m));require(not set(removed).intersection(PINNED),'RESUME_SCOPE_CHANGED')
  payload={'schema':'harness.lean-handoff/3.2.1','mode':'DELTA','base_packet_sha256':base['packet_sha256'],'base_revision':base['revision'],'packet_sha256':current['packet_sha256'],'revision':current['revision'],'goal_sha256':pin['goal_sha256'],'task_id':m['task_id'],'project_id':m['project_id'],'changes':changes,'removed_fields':removed,'checkpoint':full['checkpoint']}
  if _optional(base)!=full['optional_files']:payload['optional_files']=full['optional_files']
  message='H321-DELTA:'+current['packet_sha256']+'\n'+json_text(payload)
  if len(message.encode())>=len(full_message.encode()):payload=full;message=full_message
 require(len(message.encode())<=MAX_HANDOFF_BYTES,'LEAN_HANDOFF_TOO_LARGE')
 return {'mode':payload['mode'],'message':message,'bytes':len(message.encode()),'full_bytes':len(full_message.encode()),'engine_input_tokens':None,'token_source':'NOT_MEASURED','dispatch':False}

def native_base_receipt(project_uuid,session_id,base,expected_message_sha256,root=None):
 """Prove same-session committed user message contained exact full immutable card.
 Observer-only; no raw messages leave this function, no database writes.
 """
 from supervisor_live import SESSION_ROOT,valid_uuid
 from supervisor_native_handoff import unique_marker
 from pathlib import Path
 require(hx(expected_message_sha256),'RECEIPT_HASH_REQUIRED');marker='H321-TASK:'+base['packet_sha256'];root=Path(root or SESSION_ROOT)
 try:
  ref=unique_marker(project_uuid,session_id,marker,root);p=root/valid_uuid(project_uuid)/'.internal/ng-sessions.sqlite'
  with sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=1) as db:
   db.execute('PRAGMA query_only=ON');row=db.execute('SELECT entry_json FROM chat_entries WHERE id=? AND length(entry_json)<=?',(ref,65536)).fetchone()
  if not row:return False
  m=json.loads(row[0]).get('message',{});parts=m.get('parts',[])
  for part in parts:
   if part.get('type')!='text':continue
   text=part.get('text','');header,sep,body=text.partition('\n')
   if header!=marker or not sep or digest(text.encode('utf-8'))!=expected_message_sha256:continue
   val=json.loads(body)
   if val.get('schema')=='harness.lean-handoff/3.2.1' and val.get('mode')=='FULL' and val.get('packet_sha256')==base['packet_sha256'] and val.get('revision')==base['revision'] and val.get('mandatory')==_executor_mandatory(base) and val.get('optional_files')==_optional(base):return True
 except (ValueError,OSError,sqlite3.Error,TypeError,KeyError,AttributeError):pass
 return False
