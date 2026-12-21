"""Advisory process lock for a single local operator-owned state directory."""
import contextlib,os,threading,time
from .common import Denied

class FileLock:
    def __init__(self,path): self.path=path;self.local=threading.RLock();self.depth=0;self.handle=None
    @contextlib.contextmanager
    def acquire(self):
        with self.local:
            if self.depth:
                self.depth+=1
                try: yield
                finally:self.depth-=1
                return
            f=open(self.path,'a+b');f.seek(0,2)
            if f.tell()==0:f.write(b'0');f.flush()
            end=time.monotonic()+10
            while True:
                try:
                    f.seek(0)
                    if os.name=='nt':
                        import msvcrt
                        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
                    else:
                        import fcntl
                        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic()>end:f.close();raise Denied('STATE_BUSY','Another local process is using this state directory')
                    time.sleep(.025)
            self.depth=1
            try:yield
            finally:
                self.depth=0;f.seek(0)
                if os.name=='nt':msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
                else:fcntl.flock(f,fcntl.LOCK_UN)
                f.close()
