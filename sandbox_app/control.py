"""Cooperative task cancellation; never turns interrupted work into success."""
import contextlib,threading
from .common import Denied

class Cancelled(Denied):
    def __init__(self):super().__init__('CANCELLED','Task cancelled; inspect actual effect receipts before submitting more work')

class TaskControl:
    def __init__(self,task):self.task=task;self.event=threading.Event();self.code='CANCELLED';self.message='Task cancelled; inspect actual effect receipts before submitting more work';self.lock=threading.Lock()
    def cancel(self,code='CANCELLED',message='Task cancelled; effects are not rolled back'):
        with self.lock:
            if not self.event.is_set():self.code=code;self.message=message;self.event.set()
    def check(self):
        if self.event.is_set():
            error=Cancelled();error.code=self.code;error.args=(self.message,);raise error

class Controls:
    def __init__(self):self.local=threading.local()
    @contextlib.contextmanager
    def bind(self,control):
        previous=getattr(self.local,'control',None);self.local.control=control
        try:yield
        finally:self.local.control=previous
    def current(self):return getattr(self.local,'control',None)
    def check(self):
        control=self.current()
        if control:control.check()
