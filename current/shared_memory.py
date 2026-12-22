"""Bounded scoped project notes with optimistic revision and hashes."""
import hashlib,re,sqlite3,os
from pathlib import Path
KEY=re.compile(r'^[a-z0-9][a-z0-9_-]{0,40}$')
SECRET=re.compile(r'(?i)sk-[a-zA-Z0-9_-]{12,}|gh[pousr]_[a-zA-Z0-9]{12,}|PRIVATE KEY-----|(?:password|bearer|api[_-]?key)\s*[:= ]\s*[^\s]{10,}')
def require(value,fmt,label):
    if not isinstance(value,str) or not fmt.fullmatch(value): raise ValueError('invalid '+label)
    return value
class Memory:
    def __init__(self, base):
        self.base=Path(base)
        if os.name=="nt":
            from win_security import assert_private
            assert_private(self.base,directory=True)
        else:self.base.mkdir(mode=0o700,parents=True,exist_ok=True)
        if self.base.is_symlink(): raise ValueError('memory path is a symlink')
        self.db=self.base/'project-memory.sqlite'
        if self.db.is_symlink():raise ValueError('memory database is a symlink')
        with self.conn() as c:
            c.execute("""create table if not exists records(project text,key text,revision integer,body text,sha256 text,
            primary key(project,key,revision))""")
    def conn(self):
        if os.name=="nt":
            from win_security import create_private_file,sqlite_guard
            if not self.db.exists():
                try:create_private_file(self.db)
                except FileExistsError:pass
            from contextlib import contextmanager,closing
            @contextmanager
            def owned_conn():
                with sqlite_guard(self.db),closing(sqlite3.connect(self.db,timeout=4)) as c:
                    yield c
            return owned_conn()
        c=sqlite3.connect(self.db,timeout=4)
        return __import__('contextlib').closing(c)
    def write(self,project,key,expected,body):
        require(project,KEY,'project');require(key,KEY,'record')
        if type(expected) is not int or expected<0 or not isinstance(body,str) or not 0<len(body.encode())<=4096:raise ValueError('invalid bounded note')
        if SECRET.search(body):raise ValueError('credential-like note rejected')
        sha=hashlib.sha256(body.encode()).hexdigest()
        with self.conn() as c:
            c.execute('begin immediate')
            count=c.execute('select count(*) from records where project=?',(project,)).fetchone()[0]
            prev=c.execute('select coalesce(max(revision),0) from records where project=? and key=?',(project,key)).fetchone()[0]
            if prev!=expected: raise ValueError('revision conflict')
            if count>=250:raise ValueError('project memory cap')
            c.execute('insert into records values(?,?,?,?,?)',(project,key,prev+1,body,sha))
            c.commit()
        return dict(project=project,key=key,revision=prev+1,sha256=sha)
    def read(self,project,key):
        require(project,KEY,'project');require(key,KEY,'record')
        with self.conn() as c:
            r=c.execute('select revision,body,sha256 from records where project=? and key=? order by revision desc limit 1',(project,key)).fetchone()
        if not r:raise ValueError('unknown record')
        if hashlib.sha256(r[1].encode()).hexdigest()!=r[2]:raise ValueError('memory integrity error')
        return dict(project=project,key=key,revision=r[0],body=r[1],sha256=r[2])
