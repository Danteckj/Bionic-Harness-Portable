"""Read-only context counters from OWN persistent Codex CLI runs. Version-bound compatibility adapter."""
import datetime, json, os, re, stat
from pathlib import Path
from guards import ContextGuard

UUID=re.compile(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}')
class Meter:
    def __init__(self, tid, base=None):
        if not isinstance(tid,str) or not UUID.fullmatch(tid):raise ValueError('bad thread')
        self.tid=tid;self.base=Path(base) if base is not None else (Path.home()/'.codex/sessions')
        self.file=None;self.offset=0;self.sample=None
    def locate(self):
        for d in (datetime.date.today(),datetime.date.today()-datetime.timedelta(days=1)):
            day=self.base/d.strftime('%Y/%m/%d')
            exact=list(day.glob('rollout-*-'+self.tid+'.jsonl'))
            if len(exact)==1 and not exact[0].is_symlink():return exact[0]
        return None
    def poll(self):
        self.file=self.file or self.locate()
        if not self.file:return self.sample
        with os.fdopen(os.open(self.file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):return self.sample
            f.seek(self.offset)
            for _ in range(512):
                line=f.readline(2**20)
                if not line:break
                if not line.endswith(b'\n'):
                    if len(line)==2**20:
                        # Skip an enormous non-telemetry record using bounded buffers.
                        while len(line)==2**20 and not line.endswith(b'\n'):line=f.readline(2**20)
                        if line.endswith(b'\n'):self.offset=f.tell()
                        continue
                    break
                self.offset=f.tell()
                if b'"token_count"' not in line:continue
                try:o=json.loads(line)
                except (ValueError,UnicodeError):continue
                p=o.get('payload',{})
                if o.get('type')!='event_msg' or p.get('type')!='token_count':continue
                info=p.get('info') or {}
                w=info.get('model_context_window')
                used=(info.get('last_token_usage') or {}).get('total_tokens')
                if type(w) is int and w>=1024 and type(used) is int and used>=0:
                    self.sample={'window':w,'used_last_step':used,'source':'codex_cli_rollout.token_count','version_family':'0.177'}
        return self.sample
    def check(self,limit=None):
        v=self.poll()
        if not v:return None
        w=v['window']
        guard=ContextGuard(min(w,limit) if limit else w)
        return {**v,'enforced_window':guard.window,'decision':guard.check(v['used_last_step'])}
