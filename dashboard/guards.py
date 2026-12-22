"""Small enforcement layer around existing Bionic rules; no Bionic DB access."""
from dataclasses import dataclass, field
import time, re

@dataclass
class ProgressGuard:
    max_actions: int = 3
    max_seconds: float = 120
    actions: int = 0
    milestones: set = field(default_factory=set)
    last: float = field(default_factory=time.monotonic)
    def observe(self, milestone=None, action=False, now=None):
        now=time.monotonic() if now is None else now
        if milestone and milestone not in self.milestones:
            self.milestones.add(milestone)
            self.actions,self.last=0,now
        elif action:
            self.actions+=1
        return 'NO_PROGRESS' if self.actions >= self.max_actions or now-self.last >= self.max_seconds else 'CONTINUE'

@dataclass
class ToolGuard:
    allowed: set
    failed: set = field(default_factory=set)
    inflight: set = field(default_factory=set)
    def before(self, tool, operation, conditions):
        k=tool,operation,conditions
        if tool not in self.allowed: return 'TOOL_UNAVAILABLE'
        if k in self.failed: return 'REPEAT_FAILED'
        if k in self.inflight: return 'EXISTING_CALL'
        self.inflight.add(k)
        return 'ALLOW'
    def result(self, tool, operation, conditions, ok):
        k=tool,operation,conditions
        self.inflight.discard(k)
        if not ok: self.failed.add(k)

@dataclass
class ContextGuard:
    window: int
    shared_busy: bool = False
    def __post_init__(self):
        if type(self.window) is not int or self.window < 1024:
            raise ValueError('verified context window must be >=1024')
    @property
    def checkpoint_at(self): return min(160000,self.window*70//100)
    @property
    def rotate_at(self): return min(180000,self.window*80//100)
    def check(self, used, projected=0, error=None):
        if error=='local_model_shared_context_exhausted':
            return 'RECONCILE_SHARED_AND_ROTATE'
        if self.shared_busy: return 'SHARED_MODEL_BUSY'
        if type(used) is not int or used<0 or type(projected) is not int or projected<0:
            return 'UNVERIFIED_WINDOW'
        total=used+projected
        if total>=self.rotate_at: return 'ROTATE'
        if total>=self.checkpoint_at: return 'CHECKPOINT'
        return 'CONTINUE'
    def verify_probe(self, used, expected, seen):
        if type(used) is not int or not 0<used<=self.window or not expected or any(type(x) is not str for x in expected):
            return False
        return set(expected)<=set(seen)

class VerificationEngine:
    @staticmethod
    def permits(required, achieved):
        return required in {'OFFLINE','LIVE'} and (achieved == required or (required=='OFFLINE' and achieved=='LIVE'))
    @staticmethod
    def digest_at(directory, name, maximum=1048576):
        import hashlib, os, stat
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,80}',name) or name in ('.','..'):
            raise ValueError('single portable artifact filename required')
        with __import__('contextlib').ExitStack() as stack:
            root=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            stack.callback(os.close,root)
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
            stack.callback(os.close,fd)
            first=os.fstat(fd)
            if not stat.S_ISREG(first.st_mode) or first.st_nlink!=1 or not 0<first.st_size<=maximum:
                raise ValueError('invalid artifact size or file type')
            h=hashlib.sha256(); n=0
            while part:=os.read(fd,65536):
                n+=len(part)
                if n>maximum: raise ValueError('artifact too large')
                h.update(part)
            last=os.fstat(fd)
            current=os.stat(name,dir_fd=root,follow_symlinks=False)
            def stamp(s):return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
            if stamp(first)!=stamp(last) or stamp(last)!=stamp(current) or n!=last.st_size:
                raise ValueError('artifact changed during verification')
            return {'sha256':h.hexdigest(),'bytes':n}
    @classmethod
    def verify(cls,directory,name,expected,required,achieved):
        out=cls.digest_at(directory,name)
        if out['sha256']!=expected: raise ValueError('artifact hash mismatch')
        if not cls.permits(required,achieved): raise ValueError('insufficient evidence: OFFLINE is not LIVE')
        return out
