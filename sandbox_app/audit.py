"""SQLite source of truth plus a verifiable, atomically replaced JSONL mirror."""
import hashlib,json,os,sqlite3,threading,time,contextlib
from pathlib import Path
from .common import canonical,redact_object
from .locking import FileLock

class Ledger:
    def __init__(self,directory):
        self.root=Path(directory); self.root.mkdir(parents=True,exist_ok=True)
        self.path=self.root/'audit.sqlite';self.mirror=self.root/'audit.jsonl';self.lock=threading.RLock();self.filelock=FileLock(self.root/'audit.lock');self.context=threading.local()

        with self.connect() as c:
            c.execute('CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL UNIQUE)')
        self.verify(require_mirror=False)
        if not self.mirror.exists(): self.export()
        else: self.verify()

    @contextlib.contextmanager
    def task_context(self,task):
        old=getattr(self.context,'task',None);self.context.task=task
        try:yield
        finally:self.context.task=old
    def connect(self):
        c=sqlite3.connect(self.path,timeout=30);c.execute('PRAGMA synchronous=FULL');return c
    def events(self):
        with self.connect() as c: rows=c.execute('SELECT seq,payload,previous,hash FROM events ORDER BY seq').fetchall()
        return [dict(seq=s,payload=json.loads(p),previous=prev,hash=h) for s,p,prev,h in rows]
    def append(self,kind,data):
        with self.lock,self.filelock.acquire(),self.connect() as c:
            # Data is recursively redacted before persistence; results have no hidden raw copy.
            self.verify()
            payload=redact_object(dict(kind=kind,time_ns=time.time_ns(),data=data))
            task=getattr(self.context,'task',None)
            if task is not None:payload['task']=task
            c.execute('BEGIN IMMEDIATE'); last=c.execute('SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1').fetchone();seq=(last[0]+1) if last else 1;prev=last[1] if last else '0'*64
            h=hashlib.sha256(canonical(dict(seq=seq,payload=payload,previous=prev)).encode()).hexdigest()
            c.execute('INSERT INTO events VALUES(?,?,?,?)',(seq,canonical(payload),prev,h));c.commit();self.export();return dict(seq=seq,hash=h)
    def export(self):
        with self.lock,self.filelock.acquire(): return self._export()
    def _export(self):
        temp=self.root/'audit.jsonl.tmp'
        with temp.open('w',encoding='utf-8',newline='\n') as f:
            for e in self.events(): f.write(canonical(e)+'\n')
            f.flush();os.fsync(f.fileno())
        os.replace(temp,self.mirror)
    def verify(self,require_mirror=True):
        with self.lock,self.filelock.acquire(): return self._verify(require_mirror)
    def _verify(self,require_mirror=True):
        events=self.events();prev='0'*64
        for index,e in enumerate(events,1):
            if e['seq']!=index or e['previous']!=prev or hashlib.sha256(canonical({k:e[k] for k in ('seq','payload','previous')}).encode()).hexdigest()!=e['hash']: raise ValueError('Audit chain mismatch')
            prev=e['hash']
        if require_mirror:
            mirror=[json.loads(line) for line in self.mirror.read_text(encoding='utf-8').splitlines()]
            if mirror!=events: raise ValueError('Audit mirror differs from SQLite; explicit repair required')
        return dict(valid=True,events=len(events),head=prev)
    def metrics(self):
        events=self.events();commands=[e['payload']['data'] for e in events if e['payload']['kind']=='command_result'];denials=[e for e in events if e['payload']['kind']=='denied'];lat=[c['latency_ms'] for c in commands if 'latency_ms' in c]
        return dict(events=len(events),commands_executed=len(commands),denied=len(denials),mean_execution_ms=round(sum(lat)/len(lat),2) if lat else None)
