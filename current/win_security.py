"""Conservative Windows primitives for existing MCP entry point.

Only local drive paths, no DOS device names/ADS/reparse/hard link or path aliases.
Win32 handles hold each ancestor against renaming; final read excludes writers.
Private files/state require owner current user; an enabled Administrators
token's actual default owner may also own files created under that same token.
DACL allows only current user, SYSTEM, or Administrators. No mode-bit fallback.
Not an ACL installer; never modifies permissions.
"""
import contextlib
import os
import re
from pathlib import PureWindowsPath

def path_parts(path):
    raw=str(path)
    p=PureWindowsPath(raw)
    if not p.is_absolute() or not re.fullmatch(r"[A-Za-z]:",p.drive) or raw.startswith(("\\\\","//")):
        raise ValueError("WINDOWS_LOCAL_PATH_REQUIRED")
    for x in p.parts[1:]:
        name=x.split(".")[0].upper()
        if (not x or x in (".","..") or x.endswith((".", " ")) or any(c in x for c in ':<>|?*"')
            or any(ord(c)<32 for c in x) or name in {"CON","PRN","AUX","NUL","CONIN$","CONOUT$"}
            or re.fullmatch(r"(?:COM|LPT)[1-9¹²³]",name)):
            raise ValueError("WINDOWS_UNSAFE_PATH")
    return p

ADMIN_SID="S-1-5-32-544"
def owner_allowed(owner,user,default,admin_enabled):
    # The administrator principal already has the same trusted ACL authority;
    # never accept any other group (including Domain Admins) as default owner.
    return owner==user or (owner==default==ADMIN_SID and admin_enabled is True)

if os.name=="nt":
    import ctypes as C
    from ctypes import wintypes as W
    import msvcrt
    K=C.WinDLL("kernel32",use_last_error=True)
    A=C.WinDLL("advapi32",use_last_error=True)
    P=C.c_void_p
    D=W.DWORD
    H=W.HANDLE
    def fn(dll,name,res,*args):
        f=getattr(dll,name);f.restype=res;f.argtypes=args;return f
    create=fn(K,"CreateFileW",H,W.LPCWSTR,D,D,P,D,D,H)
    close=fn(K,"CloseHandle",W.BOOL,H)
    filetype=fn(K,"GetFileType",D,H)
    finalpath=fn(K,"GetFinalPathNameByHandleW",D,H,W.LPWSTR,D,D)
    class INFO(C.Structure):
        _fields_=[("attrs",D),("created",W.FILETIME),("access",W.FILETIME),("write",W.FILETIME),
                  ("vol",D),("high",D),("low",D),("links",D),("indexhigh",D),("indexlow",D)]
    getinfo=fn(K,"GetFileInformationByHandle",W.BOOL,H,C.POINTER(INFO))
    volumeinfo=fn(K,"GetVolumeInformationByHandleW",W.BOOL,H,W.LPWSTR,D,C.POINTER(D),C.POINTER(D),C.POINTER(D),W.LPWSTR,D)
    windir=fn(K,"GetWindowsDirectoryW",W.UINT,W.LPWSTR,W.UINT)
    current=fn(K,"GetCurrentProcess",H)
    token=fn(A,"OpenProcessToken",W.BOOL,H,D,C.POINTER(H))
    tokeninfo=fn(A,"GetTokenInformation",W.BOOL,H,D,P,D,C.POINTER(D))
    duplicate_token=fn(A,"DuplicateToken",W.BOOL,H,D,C.POINTER(H))
    membership=fn(A,"CheckTokenMembership",W.BOOL,H,P,C.POINTER(W.BOOL))
    getsd=fn(A,"GetSecurityInfo",D,H,D,D,C.POINTER(P),C.POINTER(P),C.POINTER(P),C.POINTER(P),C.POINTER(P))
    strsid=fn(A,"ConvertSidToStringSidW",W.BOOL,P,C.POINTER(P))
    localfree=fn(K,"LocalFree",P,P)
    getace=fn(A,"GetAce",W.BOOL,P,D,C.POINTER(P))
    class ACLINFO(C.Structure):
        _fields_=[("count",D),("used",D),("free",D)]
    aclinfo=fn(A,"GetAclInformation",W.BOOL,P,P,D,D)
    def checked(ok):
        if not ok:raise OSError("WINDOWS_SECURITY_QUERY_FAILED")
    def sid_text(s):
        out=P();checked(strsid(s,C.byref(out)))
        try:return C.wstring_at(out)
        finally:localfree(out)
    def system_dir():
        b=C.create_unicode_buffer(32768);n=windir(b,len(b))
        if not 0<n<len(b):raise OSError("WINDOWS_DIRECTORY_UNAVAILABLE")
        return b.value
    def _token_sid(token_handle,kind):
        n=D();tokeninfo(token_handle,kind,None,0,C.byref(n))
        if not 0<n.value<=65536:raise OSError("WINDOWS_TOKEN_UNAVAILABLE")
        b=C.create_string_buffer(n.value);checked(tokeninfo(token_handle,kind,b,n,C.byref(n)))
        return b,C.cast(b,C.POINTER(P))[0]
    def _token_identity():
        t=H();checked(token(current(),8|2,C.byref(t)))
        try:
            ub,up=_token_sid(t,1)     # TokenUser
            ob,op=_token_sid(t,4)     # TokenOwner
            u,default=sid_text(up),sid_text(op)
            enabled=False
            if default==ADMIN_SID:
                it=H();checked(duplicate_token(t,2,C.byref(it)))
                try:
                    yes=W.BOOL()
                    checked(membership(it,op,C.byref(yes)))
                    enabled=bool(yes.value)
                finally:close(it)
            return u,default,enabled
        finally:close(t)
    def user_sid():
        return _token_identity()[0]
    def info(h):
        m=INFO();checked(getinfo(h,C.byref(m)));return m
    def private_acl(h,directory=False):
        owner=P();acl=P();sd=P()
        if getsd(h,1,1|4,C.byref(owner),None,C.byref(acl),None,C.byref(sd))!=0:
            raise OSError("WINDOWS_ACL_UNAVAILABLE")
        try:
            u,default,enabled=_token_identity()
            if not owner.value or not acl.value:raise ValueError("WINDOWS_PRIVATE_OWNER_OR_ACL")
            if not owner_allowed(sid_text(owner),u,default,enabled):raise ValueError("WINDOWS_PRIVATE_OWNER_OR_ACL")
            a=ACLINFO();checked(aclinfo(acl,C.byref(a),C.sizeof(a),2))
            if not 0<a.count<=128:raise ValueError("WINDOWS_PRIVATE_ACL")
            inherited_allow=False; direct_user_allow=False
            for i in range(a.count):
                ace=P();checked(getace(acl,i,C.byref(ace)))
                base=ace.value
                kind=C.c_ubyte.from_address(base).value
                size=C.c_ushort.from_address(base+2).value
                if size<12 or kind not in (0,1):
                    raise ValueError("WINDOWS_UNRECOGNIZED_ACE")
                if kind==0:
                    who=sid_text(base+8)
                    if who not in {u,"S-1-5-18","S-1-5-32-544"}:raise ValueError("WINDOWS_NONPRIVATE_ACL")
                    flags=C.c_ubyte.from_address(base+1).value
                    mask=C.c_uint32.from_address(base+4).value
                    user_read=bool(mask&0x90000000) or mask&0x20001==0x20001
                    if who==u and user_read:
                        if not flags&8:direct_user_allow=True
                        if flags&3==3 and not flags&4:inherited_allow=True
            if not direct_user_allow:raise ValueError("WINDOWS_PRIVATE_USER_ACCESS_UNPROVEN")
            if directory and not inherited_allow:raise ValueError("WINDOWS_PRIVATE_INHERITANCE_UNPROVEN")
        finally:
            if sd.value:localfree(sd)
    def require_ntfs(h):
        fs=C.create_unicode_buffer(64);flags=D()
        checked(volumeinfo(h,None,0,None,None,C.byref(flags),fs,len(fs)))
        if fs.value.upper()!="NTFS" or not flags.value&8:raise ValueError("WINDOWS_PRIVATE_NTFS_REQUIRED")
    @contextlib.contextmanager
    def open_chain(path, *, directory=False, read=False, private=False):
        p=path_parts(path); held=[]
        parts=[PureWindowsPath(p.anchor)]
        for x in p.parts[1:]:parts.append(parts[-1]/x)
        try:
            for i,q in enumerate(parts):
                end=i==len(parts)-1; isdir=not end or directory
                # Actual data/list access makes share restrictions effective, not
                # merely READ_ATTRIBUTES. Ancestors are held against write/reparse/delete.
                access=1|0x80 | (0x20000 if end and private else 0) | (0x80000000 if end and read else 0)
                share=1 if not end or read else 1|2
                h=create(str(q),access,share,None,3,0x02000000|0x00200000,None)
                if h in (None,C.c_void_p(-1).value):raise OSError("WINDOWS_OPEN_FAILED")
                held.append(h);m=info(h)
                if filetype(h)!=1 or m.attrs&0x400 or bool(m.attrs&0x10)!=isdir or (not isdir and m.links!=1):
                    raise ValueError("WINDOWS_REPARSE_OR_UNSAFE_TYPE")
                b=C.create_unicode_buffer(32768);n=finalpath(h,b,len(b),0)
                if n<=0 or n>=len(b) or b.value.casefold()!=("\\\\?\\"+str(q)).casefold():
                    raise ValueError("WINDOWS_PATH_ALIAS")
            if private:
                require_ntfs(held[-1]);private_acl(held[-1],directory)
            yield held[-1],m
        finally:
            for h in reversed(held):close(h)
    def assert_private(path,directory=False):
        with open_chain(path,directory=directory,private=True):pass
    def create_private_file(path):
        p=path_parts(path)
        with open_chain(p.parent,directory=True,private=True):
            h=create(str(p),0x80|0x20000|0x40000000,1,None,1,0x00200000,None)
            if h in (None,C.c_void_p(-1).value):
                if C.get_last_error() in (80,183):raise FileExistsError("WINDOWS_FILE_EXISTS")
                raise OSError("WINDOWS_CREATE_FAILED")
            try:
                m=info(h)
                if filetype(h)!=1 or m.attrs&0x410 or m.links!=1:raise ValueError("WINDOWS_UNSAFE_FILE")
                private_acl(h)
            finally:close(h)
    @contextlib.contextmanager
    def sqlite_guard(path):
        p=path_parts(path)
        with open_chain(p.parent,directory=True,private=True):
            with open_chain(p,private=True):
                for suffix in ("-wal","-shm","-journal"):
                    q=str(p)+suffix
                    if os.path.lexists(q):assert_private(q)
                yield
    def check_sqlite(path):
        with sqlite_guard(path):pass
    def append_observed(state,data):
        p=path_parts(state)/"mcp-observed.jsonl"
        with open_chain(p.parent,directory=True,private=True):
            try:create_private_file(p)
            except FileExistsError:pass
            # Hold existing file against rename, then write on one verified append handle.
            with open_chain(p,private=True):
                h=create(str(p),0x4|0x80|0x20000,1|2,None,3,0x00200000,None)
                if h in (None,C.c_void_p(-1).value):raise OSError("WINDOWS_AUDIT_OPEN_FAILED")
                try:
                    m=info(h)
                    if m.attrs&0x410 or m.links!=1 or filetype(h)!=1:raise ValueError("WINDOWS_UNSAFE_AUDIT")
                    private_acl(h)
                    if (m.high<<32)|m.low>1024*1024:return
                    writefile=fn(K,"WriteFile",W.BOOL,H,P,D,C.POINTER(D),P)
                    n=D();b=C.create_string_buffer(data);checked(writefile(h,b,len(data),C.byref(n),None))
                    if n.value!=len(data):raise OSError("WINDOWS_AUDIT_SHORT_WRITE")
                finally:close(h)
    def safe_read(path,cap,private=False):
        with open_chain(path,read=True,private=private) as (h,m):
            size=(m.high<<32)|m.low
            if size>cap:raise ValueError("UNSAFE_OR_LARGE_FILE")
            # ReadFile directly, retain the original handle and all ancestor pins.
            readfile=fn(K,"ReadFile",W.BOOL,H,P,D,C.POINTER(D),P)
            out=bytearray()
            while len(out)<size:
                b=C.create_string_buffer(min(262144,size-len(out)));n=D()
                checked(readfile(h,b,len(b),C.byref(n),None))
                if not n.value:raise ValueError("FILE_CHANGED")
                out.extend(b.raw[:n.value])
            end=info(h)
            if bytes(m)!=bytes(end):
                # Last-access timestamps may legitimately change; compare identity/write/size only.
                stable=lambda s:(s.attrs,s.vol,s.high,s.low,s.links,s.indexhigh,s.indexlow,s.write.dwLowDateTime,s.write.dwHighDateTime)
                if stable(m)!=stable(end):raise ValueError("FILE_CHANGED")
            return bytes(out)
else:
    def assert_private(*a,**kw):raise OSError("WINDOWS_NATIVE_SECURITY_UNAVAILABLE")
    def safe_read(*a,**kw):raise OSError("WINDOWS_NATIVE_SECURITY_UNAVAILABLE")
    create_private_file=check_sqlite=append_observed=sqlite_guard=system_dir=assert_private
