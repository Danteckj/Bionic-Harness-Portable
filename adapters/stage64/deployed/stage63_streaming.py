"""Authenticated SSE front-end keepalive and cancellation; never relays unverified model bytes."""
import select
import socket
import threading
import time

from stage63_profile import Reject

KEEPALIVE_PERIOD_S=12.0
DISCONNECT_POLL_S=0.25
SAFE_COMMENT=b': keepalive\n\n'

class StreamAbort:
    """One owned upstream TCP socket, never a process/Strata listener or another request."""
    def __init__(self):
        self._lock=threading.Lock()
        self._sock=None
        self.requested=threading.Event()
        self._shutdown_succeeded=False

    def _shutdown(self):
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
                self._shutdown_succeeded=True
            except OSError:
                pass  # An already-closed socket is not proof of engine shutdown.

    def attach(self,sock):
        with self._lock:
            self._sock=sock
            if self.requested.is_set():
                self._shutdown()
                raise Reject('STREAM_REQUEST_CANCELLED')

    def detach(self):
        with self._lock:
            self._sock=None

    def cancel(self):
        with self._lock:
            self.requested.set()
            self._shutdown()
            return self._shutdown_succeeded

class Worker:
    """Single bounded admitted upstream response slot."""
    def __init__(self,run):
        self.done=threading.Event()
        self.result=None
        self.failure=None
        self.thread=threading.Thread(target=self._perform,args=(run,),daemon=True)

    def _perform(self,run):
        try:
            self.result=run()
        except Exception as exc:
            self.failure=exc
        finally:
            self.done.set()

    def start(self):
        self.thread.start()

    def wait(self,n):
        return self.done.wait(n)

def peer_gone(conn,worker,seconds):
    """The socket is not reused or pipelined. Check FIN independently of slow downstream writes."""
    try:
        r,_,err=select.select([conn],[],[conn],seconds)
        if err:
            return True
        if not r:
            return False
        if not conn.recv(1,socket.MSG_PEEK):
            return True
        # Discard nothing: a pipelined peer might make select immediately ready. Avoid busy loop.
        worker.wait(seconds)
        return False
    except (OSError,ValueError):
        return True
