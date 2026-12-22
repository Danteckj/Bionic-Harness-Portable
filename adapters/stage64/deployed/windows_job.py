"""Owned-job implementation derived from accepted Stage61 bootstrap runner."""
import ctypes as C, ctypes.wintypes as W

JOB_HANDLES=[]
def check(ok,msg):
    if not ok: raise RuntimeError(msg)

def arm_owned_job(lease_tag):
    """Place watchdog itself in an unnamed Job; descendants inherit unless explicitly broken away (not enabled)."""
    k=C.WinDLL('kernel32',use_last_error=True)
    k.CreateMutexW.argtypes=[C.c_void_p,W.BOOL,W.LPCWSTR]; k.CreateMutexW.restype=W.HANDLE
    C.set_last_error(0); mutex=k.CreateMutexW(None,False,'Local\\BionicPinnedReviewStrata18098'); last=C.get_last_error()
    check(mutex and last!=183,'ANOTHER_PILOT_GUARD_PRESENT')
    k.CreateJobObjectW.argtypes=[C.c_void_p,W.LPCWSTR]; k.CreateJobObjectW.restype=W.HANDLE
    k.SetInformationJobObject.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD]; k.SetInformationJobObject.restype=W.BOOL
    k.AssignProcessToJobObject.argtypes=[W.HANDLE,W.HANDLE]; k.AssignProcessToJobObject.restype=W.BOOL
    k.GetCurrentProcess.restype=W.HANDLE
    class Basic(C.Structure):
        _fields_=[('a',C.c_int64),('b',C.c_int64),('LimitFlags',W.DWORD),('lo',C.c_size_t),('hi',C.c_size_t),('n',W.DWORD),('a2',C.c_size_t),('pc',W.DWORD),('sc',W.DWORD)]
    class Extended(C.Structure):
        _fields_=[('basic',Basic),('io',C.c_uint64*6),('mem',C.c_size_t*4)]
    job=k.CreateJobObjectW(None,None); check(job,'JOB_CREATE_FAILED')
    x=Extended(); x.basic.LimitFlags=0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    check(C.sizeof(Extended)==144,'JOB_LAYOUT_NOT_WIN64')
    check(k.SetInformationJobObject(job,9,C.byref(x),C.sizeof(x)),f'JOB_ARM_FAILED_{C.get_last_error()}')
    check(k.AssignProcessToJobObject(job,k.GetCurrentProcess()),f'JOB_ASSIGN_FAILED_{C.get_last_error()}')
    JOB_HANDLES.extend((mutex,job))
