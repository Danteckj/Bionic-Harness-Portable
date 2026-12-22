"""Offline summaries of exported Bionic session JSONL. No raw messages in output."""
import argparse,collections,datetime as dt,hashlib,json,re,zipfile
from pathlib import Path
def hash_obj(x):
    return hashlib.sha256(json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()
READ={"read_file_lines","read_file_chars","list_dir","list_directory"}
def classify(result,tool=None):
    if isinstance(result,dict):
        if result.get("isError") is True or result.get("ok") is False or result.get("error"):return "error"
        if result.get("isError") is False or result.get("ok") is True:return "success"
        return classify(result.get("text",result.get("content",None)),tool)
    if isinstance(result,list):
        v=[classify(x,tool) for x in result]
        return "error" if "error" in v else "success" if v and all(x=="success" for x in v) else "unknown"
    if isinstance(result,str):
        r=result.lstrip()
        if tool=="shell_command":
            m=re.match(r"^Exit code: (-?\d+)\r?\nWall time:",r)
            if m:return "success" if int(m[1])==0 else "error"
        if re.match(r"(?i)(?:error(?: calling [^:]+)?:|time limit exceeded|permission denied|no bionic tool named|tool execution failed)",r):return "error"
        # Only parse explicitly machine-labelled outcomes; output text may contain error samples.
        if re.match(r"(?i)^\s*(?:exit code|exit status)\s*[:=]?\s*[1-9]\d*\b",r):return "error"
    return "unknown"
def stamp(row):
    t=row.get("time_msk",row.get("time"))
    try:return dt.datetime.fromisoformat(t).timestamp()
    except (ValueError,TypeError):return None
def summarize(rows,session):
    counts=collections.Counter();tools=collections.Counter();pending={};contexts=[];times=[];tool_ms=[];same=collections.Counter();read_hash={};last_fail={};candidate=collections.Counter()
    for r in rows:
        t=stamp(r)
        if t is not None:times.append(t)
        if r.get("type")=="error":
            counts["session_errors"]+=1
            continue
        if r.get("role") in ("user","assistant"):counts[r["role"]+"_messages"]+=1
        n=r.get("context_total")
        if type(n)is int and n>=0:contexts.append(n)
        parts=r.get("parts",[])
        if not parts and r.get("type") in ("toolCallRequest","toolCallResult"):
            parts=[dict(r,uniqueToolCallId=r.get("call_id"),name=r.get("tool"),parameters=r.get("request"))]
        for p in parts:
            k=p.get("type");cid=p.get("uniqueToolCallId")
            if k=="toolCallRequest":
                counts["calls"]+=1
                name=p.get("name","unknown")
                if not isinstance(name,str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}",name):name="unknown"
                tools[name]+=1;key=hash_obj([name,p.get("parameters")])
                if not cid or cid in pending:counts["unpaired_requests"]+=1;continue
                pending[cid]=(name,key,t)
                same[key]+=1
                if last_fail.get(key):counts["request_after_matching_error"]+=1
            elif k=="toolCallResult":
                counts["results"]+=1
                if cid not in pending:counts["unpaired_results"]+=1;continue
                name,key,start=pending.pop(cid)
                result=p.get("result")
                if start is not None and t is not None and t>=start:tool_ms.append(round((t-start)*1000))
                code=classify(result,name);counts["result_"+code]+=1
                last_fail[key]=code=="error"
                if code=="error":candidate[name]+=1
                if name in READ:
                    counts["read_calls"]+=1
                    h=hash_obj(result)
                    if code!="error" and read_hash.get(key)==h:counts["identical_read_results"]+=1
                    read_hash[key]=h
    counts["unpaired_requests"]+=len(pending)
    return dict(session=session,**{k:counts[k] for k in ("calls","results","session_errors","user_messages","assistant_messages","read_calls","identical_read_results","request_after_matching_error","result_error","result_success","result_unknown","unpaired_requests","unpaired_results")},
                repeated_identical_arguments=sum(n-1 for n in same.values()),tool_counts=dict(tools),
                elapsed_s=round(max(times)-min(times),3) if len(times)>1 else None,
                paired_duration_samples=len(tool_ms),paired_duration_ms_sum=sum(tool_ms),
                context_estimate_first=contexts[0] if contexts else None,context_estimate_last=contexts[-1] if contexts else None,
                context_estimate_peak=max(contexts) if contexts else None,
                learning_candidates=[dict(tool=k,error_count=v,state="UNREVIEWED") for k,v in sorted(candidate.items())])
def analyze_archive(path):
    with zipfile.ZipFile(path) as z:
        out=[]
        for n in sorted(z.namelist()):
            if n.endswith("/Bionic-session.jsonl"):
                info=z.getinfo(n)
                if info.file_size>64*1024*1024:raise ValueError("export_initial_limit")
                rows=[json.loads(line) for line in z.read(n).splitlines() if line.strip()]
                out.append(summarize(rows,n.split("/")[0]))
        if not out:raise ValueError("No Bionic JSONL files")
        return {"source":"exported_visible_session_events","context_source":"Bionic estimate","timing_note":"paired tool duration includes host/reporting latency; overlapping durations are not wall time","sessions":out}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("archive",type=Path);a=p.parse_args()
    print(json.dumps(analyze_archive(a.archive),ensure_ascii=False,indent=2))
