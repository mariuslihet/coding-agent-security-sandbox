"""Durable local task journal; queued input is never automatically replayed."""
import hashlib,json,re,sqlite3,threading,time,uuid
from collections import deque
from .common import Denied,canonical,redact,redact_object
from .control import TaskControl,Cancelled

OPERATIONS={'ask','agent','check','run','doctor','gpu-start','gpu-stop','patch-apply','change-review','suite','ask-related','release-create','scan-delta-review','explain-finding','search','verification-run','suite-compare-review'}
OPERATIONS|={'ask-focused','propose-change','proposal-apply','change-experiment','test-run','repair-proposal','source-refresh'}
OPERATIONS|={'artifact-capture','artifact-ask'}
OPERATIONS|={'acceptance-run','recipe-run','acceptance-compare-review','agent-experiment'}
OPERATIONS|={'api-review','mutation-run'}
TERMINAL={'DONE','FAILED','CANCELLED','INTERRUPTED'}
RETRYABLE={'ask','ask-related','check','change-review','doctor','gpu-start','gpu-stop','scan-delta-review','explain-finding','search','suite-compare-review'}
RETRYABLE|={'ask-focused'}
RETRYABLE|={'artifact-ask'}
RETRYABLE|={'acceptance-compare-review'}
RETRYABLE|={'api-review'}


class WorkQueue:
    """One-worker queue with actual removal of cancelled waiting IDs."""
    def __init__(self):self.items=deque();self.ready=threading.Condition()
    def put(self,item):
        with self.ready:self.items.append(item);self.ready.notify()
    def get(self):
        with self.ready:
            while not self.items:self.ready.wait()
            return self.items.popleft()
    def remove(self,item):
        with self.ready:
            try:self.items.remove(item)
            except ValueError:pass  # The worker may already be waiting for the engine lock.
    def empty(self):
        with self.ready:return not self.items

class JobStore:
    def __init__(self,directory):
        self.path=directory/'tasks.sqlite'
        with self.connect() as c:
            c.execute('CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,status TEXT NOT NULL,operation TEXT NOT NULL,payload_sha256 TEXT NOT NULL,request_key TEXT UNIQUE,created_ns INTEGER NOT NULL,updated_ns INTEGER NOT NULL,summary TEXT NOT NULL,result TEXT,error TEXT,parent TEXT)')
    def connect(self):
        c=sqlite3.connect(self.path,timeout=30);c.row_factory=sqlite3.Row;c.execute('PRAGMA synchronous=FULL');return c
    def get(self,job):
        if not isinstance(job,str) or not re.fullmatch('[0-9a-f]{32}',job):raise Denied('JOB','Invalid task ID')
        with self.connect() as c:row=c.execute('SELECT * FROM jobs WHERE id=?',(job,)).fetchone()
        if row is None:raise Denied('JOB','Task not found')
        value=dict(row)
        for key in ('summary','result','error'):
            if value[key] is not None:value[key]=json.loads(value[key])
        return value
    def update(self,job,status,result=None,error=None):
        with self.connect() as c:c.execute('UPDATE jobs SET status=?,updated_ns=?,result=?,error=? WHERE id=?',(status,time.time_ns(),canonical(redact_object(result)) if result is not None else None,canonical(redact_object(error)) if error is not None else None,job))
    def listing(self,status=None,limit=100):
        if type(limit)is not int or not 1<=limit<=500:raise Denied('JOB_LIMIT','Choose 1–500 task records')
        if status is not None and status not in TERMINAL|{'QUEUED','RUNNING','CANCEL_REQUESTED'}:raise Denied('JOB','Unknown task state')
        with self.connect() as c:
            rows=c.execute('SELECT id FROM jobs'+(' WHERE status=?' if status else '')+' ORDER BY created_ns DESC LIMIT ?',((status,limit) if status else (limit,))).fetchall()
        return [{k:v for k,v in self.get(row['id']).items() if k not in {'result'}} for row in rows]

class TaskManager:
    def __init__(self,app):
        self.app=app;self.store=JobStore(app.directory);self.lock=threading.RLock();self.pending={};self.controls={};self.queue=WorkQueue();self.closed=False
        with self.store.connect() as c:unfinished=c.execute("SELECT id FROM jobs WHERE status IN ('QUEUED','RUNNING','CANCEL_REQUESTED')").fetchall()
        if len(unfinished)>16:raise Denied('TASK_JOURNAL','Persisted active task count exceeds the queue boundary')
        for item in unfinished:
            row=self.store.get(item['id']);self._verify_submission(row)
            error=dict(code='INTERRUPTED',message='Service stopped before a durable terminal result; inspect effects and resupply input explicitly')
            app.ledger.append('task_interrupted',dict(job=row['id'],previous_state=row['status'],error_sha256=hashlib.sha256(canonical(error).encode()).hexdigest()))
            self.store.update(row['id'],'INTERRUPTED',error=error)
        self.thread=threading.Thread(target=self._worker,daemon=True);self.thread.start()
    def submit(self,data,parent=None):
        if not isinstance(data,dict) or data.get('operation') not in OPERATIONS:raise Denied('TASK','Unknown or malformed task operation')
        data=dict(data);key=data.pop('request_id',None)
        if key is not None and (not isinstance(key,str) or not re.fullmatch('[A-Za-z0-9_.-]{1,80}',key)):raise Denied('REQUEST_ID','Use a bounded literal idempotency key')
        raw=canonical(data)
        data=json.loads(raw)  # Freeze nested caller-owned lists before hashing/executing asynchronous work.
        for field in ('run','checkpoint','suite','baseline','candidate','proposal','experiment','capture','recipe','acceptance','agent_experiment'):
            if field in data and (not isinstance(data[field],str) or not re.fullmatch('[0-9a-f]{32}',data[field])):raise Denied('TASK_TARGET','Task '+field+' must be an actual 32-character local identifier')
        budget=data.get('budget_seconds',300)
        if type(budget)is not int or not 1<=budget<=300:raise Denied('TASK_BUDGET','A task wall budget must be 1–300 seconds')
        if len(raw.encode())>131072:raise Denied('TASK_LIMIT','Task input exceeds 128 KiB')
        sha=hashlib.sha256(raw.encode()).hexdigest()
        with self.lock:
            if self.closed:raise Denied('TASK_CLOSED','Task manager is stopping')
            if key is not None:
                with self.store.connect() as c:old=c.execute('SELECT id,payload_sha256 FROM jobs WHERE request_key=?',(key,)).fetchone()
                if old:
                    if old['payload_sha256']!=sha:raise Denied('REQUEST_REUSE','Idempotency key already names different actual input')
                    return dict(self.get(old['id']),reused=True)
            if len(self.pending)>=16:raise Denied('QUEUE_FULL','At most sixteen active or queued tasks are accepted')
            job=uuid.uuid4().hex;now=time.time_ns();summary={k:data[k] for k in ('run','checkpoint','suite','entry','baseline','candidate','proposal','experiment','capture','recipe','acceptance','agent_experiment') if k in data};summary['budget_seconds']=budget
            with self.store.connect() as c:c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)',(job,'QUEUED',data['operation'],sha,key,now,now,canonical(redact_object(summary)),None,None,parent))
            self.app.ledger.append('task_submitted',dict(job=job,operation=data['operation'],payload_sha256=sha,request_id=key,request_key_sha256=hashlib.sha256(key.encode()).hexdigest() if key is not None else None,summary_sha256=hashlib.sha256(canonical(redact_object(summary)).encode()).hexdigest(),created_ns=now,parent=parent))
            self.pending[job]=data;self.controls[job]=TaskControl(job);self.queue.put(job)
            return self.store.get(job)
    def effects(self,job):
        rows=[e for e in self.app.ledger.events() if e['payload'].get('task')==job]
        return dict(events=[dict(seq=e['seq'],hash=e['hash'],kind=e['payload']['kind']) for e in rows[-200:]],omitted=max(0,len(rows)-200),execution_attempted=any(e['payload']['kind']=='command_attempt' for e in rows),forks=[e['payload']['data']['run'] for e in rows if e['payload']['kind']=='fork_committed'])
    def _verify_submission(self,row):
        self.app.ledger.verify();events=self.app.ledger.events()
        submitted=[e for e in events if e['payload']['kind']=='task_submitted' and e['payload']['data'].get('job')==row['id']]
        if len(submitted)!=1:raise Denied('TASK_JOURNAL','Task has no unique submission receipt')
        expected=submitted[0]['payload']['data'];key_sha=hashlib.sha256(row['request_key'].encode()).hexdigest() if row['request_key'] is not None else None
        if expected['payload_sha256']!=row['payload_sha256'] or expected['operation']!=row['operation'] or expected['request_key_sha256']!=key_sha or expected['summary_sha256']!=hashlib.sha256(canonical(row['summary']).encode()).hexdigest() or expected['created_ns']!=row['created_ns'] or expected['parent']!=row['parent']:raise Denied('TASK_JOURNAL','Task row does not match its submission receipt')
        return events
    def get(self,job):
        with self.lock:return self._get(job)
    def _get(self,job,include_result=True):
        row=self.store.get(job);events=self._verify_submission(row)
        terminal=[e for e in events if e['payload']['kind'] in {'task_finished','task_interrupted'} and e['payload']['data'].get('job')==job]
        if row['status'] in TERMINAL:
            if not terminal:raise Denied('TASK_JOURNAL','Terminal task has no durable receipt')
            event=terminal[-1];data=event['payload']['data'];state='INTERRUPTED' if event['payload']['kind']=='task_interrupted' else data['state']
            if state!=row['status']:raise Denied('TASK_JOURNAL','Task state differs from its latest terminal receipt')
            key='result' if state=='DONE' else 'error'
            if hashlib.sha256(canonical(row[key]).encode()).hexdigest()!=data[key+'_sha256']:raise Denied('TASK_JOURNAL','Task result or error differs from its terminal receipt')
            if row['error' if key=='result' else 'result'] is not None:raise Denied('TASK_JOURNAL','Task has contradictory terminal payloads')
        elif terminal:raise Denied('TASK_JOURNAL','Terminal task was changed back to a live state')
        elif row['result'] is not None:raise Denied('TASK_JOURNAL','Unfinished task cannot contain a successful result')
        if include_result and (row['result'] is not None or row['status']=='FAILED'):
            from .policies import require
            from . import records
            keys=('run','source_run','baseline_run','candidate_run','test_run','proposed_run','result_run','agent_run')
            sources={v for v in [row['summary'].get('run'),*[(row['result'] or {}).get(k) for k in keys]] if isinstance(v,str)}
            sources.update(v for v in (row['result'] or {}).get('read_runs',[]) if isinstance(v,str))
            for field,collection in [('proposal','proposals'),('experiment','experiments'),('capture','artifact_captures'),('recipe','acceptance_recipes'),('acceptance','acceptance_runs'),('agent_experiment','agent_experiments')]:
                identifier=row['summary'].get(field)
                if identifier and any(e['payload']['kind']==collection+'_created' and e['payload']['data'].get('id')==identifier for e in events):
                    document=records.load(self.app,collection,identifier)
                    sources.update(document[k] for k in keys if isinstance(document.get(k),str))
            if row['summary'].get('suite'):
                for event in events:
                    data=event['payload']['data']
                    if event['payload']['kind']=='suite_started' and data.get('suite')==row['summary']['suite']:sources.update(data[k] for k in ('source_run','test_run'))
            known={e['payload']['data']['id'] for e in events if e['payload']['kind']=='run_created'}|{e['payload']['data']['run'] for e in events if e['payload']['kind']=='fork_committed'}
            for source in sources&known:require(self.app,source,'read')
        if not include_result:row.pop('result',None)
        return dict(row,effects=self.effects(job))
    def listing(self,status=None,limit=100):
        with self.lock:
            values=[{k:v for k,v in self._get(row['id'],include_result=False).items() if k not in {'effects'}} for row in self.store.listing(status,limit)]
            for value in values:
                if value['error'] is not None:value['error']=dict(code=value['error']['code'])
            return values
    def health(self):
        with self.store.connect() as c:counts={row['status']:row['n'] for row in c.execute('SELECT status,COUNT(*) AS n FROM jobs GROUP BY status')}
        return dict(states=counts,accepting=not self.closed,worker_alive=self.thread.is_alive(),pending=len(self.pending),capacity=16)
    def cancel(self,job):
        with self.lock:
            row=self.store.get(job)
            if row['status'] in TERMINAL:return self.get(job)
            control=self.controls.get(job)
            if control is None:raise Denied('INTERRUPTED','No live task input exists; restart recovery is required')
            control.cancel();status='CANCELLED' if row['status']=='QUEUED' else 'CANCEL_REQUESTED'
            error=dict(code='CANCELLED',message='Cancellation requested; effects are not rolled back')
            self.app.ledger.append('task_cancel_requested',dict(job=job,previous_state=row['status']))
            if status=='CANCELLED':self.app.ledger.append('task_finished',dict(job=job,state=status,error_sha256=hashlib.sha256(canonical(error).encode()).hexdigest()))
            self.store.update(job,status,error=error)
            if status=='CANCELLED':self.pending.pop(job,None);self.controls.pop(job,None);self.queue.remove(job)
            return self.get(job)
    def retry(self,job,data):
        old=self.get(job)
        if old['status'] not in {'FAILED','CANCELLED','INTERRUPTED'} or old['operation'] not in RETRYABLE:raise Denied('RETRY_UNSAFE','Only explicitly resupplied read/review tasks may be retried; mutating/executing tasks are never replayed')
        payload=dict(data);payload.pop('request_id',None)
        if hashlib.sha256(canonical(payload).encode()).hexdigest()!=old['payload_sha256']:raise Denied('RETRY_INPUT','Resupplied task input differs from its stored digest')
        if data.get('request_id') is not None and data.get('request_id')==old['request_key']:raise Denied('RETRY_ID','A retry needs a fresh idempotency key or no key')
        return self.submit(data,parent=job)
    def _execute(self,data,control):
        app=self.app;op=data['operation']
        if data.get('expected_manifest') is not None and data.get('run'):
            from .checkpoints import fingerprint,manifest
            _,_,work=app._active(data['run'])
            if fingerprint(manifest(work))!=data['expected_manifest']:raise Denied('STALE_TASK','Workspace differs from the submitted task precondition')
        if op=='ask':return app.question(data['run'],data['question'],data.get('paths'))
        if op=='agent':return app.agent(data['run'],data['question'],data.get('steps',4))
        if op in {'check','run'}:return app.command(data['run'],data['argv'],op=='run')
        if op=='patch-apply':return app.patch_apply(data['run'],data['changes'],data['expected_plan'])
        if op=='change-review':return app.change_report(data['run'],data['checkpoint'],True)
        if op=='suite':return app.isolated_suite(data['run'],data['commands'])
        if op=='ask-related':return app.related_question(data['run'],data['entry'],data['question'])
        if op=='release-create':return app.release_create(data['run'],data['checkpoint'],data['suite'],data['expected_plan'])
        if op=='scan-delta-review':return app.scan_delta(data['run'],data['checkpoint'],True)
        if op=='explain-finding':return app.explain_finding(data['run'],data['finding'])
        if op=='search':return app.search(data['run'],data['query'],data.get('patterns'),data.get('case_sensitive',True),data.get('limit',100))
        if op=='verification-run':return app.verification_run(data['run'],data['commands'],data.get('repetitions',2),data['expected_plan'])
        if op=='ask-focused':return app.focused_question(data['run'],data['question'],data.get('paths'))
        if op=='propose-change':return app.propose_change(data['run'],data['question'],data['targets'],data.get('paths'),data.get('allow_deletions',False))
        if op=='proposal-apply':return app.apply_proposal(data['run'],data['proposal'],data['expected_plan'])
        if op=='change-experiment':return app.change_experiment(data['run'],data['proposal'],data['expected_plan'],data['commands'])
        if op=='test-run':return app.test_run(data['run'],data['changed_paths'],data['expected_plan'],data.get('selectors'))
        if op=='repair-proposal':return app.repair_proposal(data['experiment'],data['question'],data.get('targets'))
        if op=='source-refresh':return app.refresh_source(data['run'],data['expected_plan'])
        if op=='artifact-capture':return app.capture_artifacts(data['suite'],data['paths'],data['expected_inventory'])
        if op=='artifact-ask':return app.explain_artifacts(data['capture'],data['question'],data['paths'])
        if op=='acceptance-run':return app.acceptance_run(data['run'],data['spec'],data['expected_plan'])
        if op=='recipe-run':return app.run_recipe(data['run'],data['recipe'],data['expected_plan'])
        if op=='acceptance-compare-review':return app.acceptance_compare(data['baseline'],data['candidate'],True)
        if op=='agent-experiment':return app.agent_experiment(data['run'],data['question'],data['spec'],data['expected_plan'],data.get('steps',4))
        if op=='api-review':return app.api_diff(data['run'],data['checkpoint'],data.get('paths'),data.get('include_private',False),True)
        if op=='mutation-run':return app.mutation_run(data['run'],data['question'],data['targets'],data['spec'],data['expected_plan'],data.get('mutants',1))
        if op=='suite-compare-review':return app.compare_suites(data['baseline'],data['candidate'],True)
        if op=='doctor':
            from .runtime import doctor
            app._isolation=doctor(app.directory/'isolation',cancel_event=control.event);control.check();app.ledger.append('isolation_probe',app._isolation);return app._isolation
        if op=='gpu-stop':app.gpu.close();app.gpu.meta=dict(state='not loaded',prompt_version=app.gpu.meta['prompt_version']);app.ledger.append('gpu_stopped',{});return dict(app.gpu.meta)
        app.gpu.start(cancel_event=control.event);control.check();result=dict(app.gpu.meta);app.ledger.append('gpu_started',result);return result
    def _worker(self):
        while True:
            job=self.queue.get()
            if job is None:return
            with self.lock:
                data=self.pending.get(job);control=self.controls.get(job)
                if data is None:continue
                if control.event.is_set():self.pending.pop(job,None);self.controls.pop(job,None);continue
            try:
                with self.app.lock,self.app.controls.bind(control),self.app.ledger.task_context(job):
                    with self.lock:
                        if control.event.is_set():continue
                        self.store.update(job,'RUNNING')
                    control.check();self.app.ledger.append('task_started',dict(job=job,operation=data['operation'],budget_seconds=data.get('budget_seconds',300)))
                    timer=threading.Timer(data.get('budget_seconds',300),lambda:control.cancel('DEADLINE_EXCEEDED','Task reached its actual wall-clock budget; inspect committed effect receipts'));timer.daemon=True;timer.start()
                    try:result=self._execute(data,control);control.check()
                    finally:timer.cancel();timer.join(timeout=1)
                    if len(canonical(result).encode())>8388608:raise Denied('RESULT_LIMIT','Actual task result exceeds durable storage bound; inspect effect receipts')
                    with self.lock:
                        self.app.ledger.append('task_finished',dict(job=job,state='DONE',result_sha256=hashlib.sha256(canonical(redact_object(result)).encode()).hexdigest()))
                        self.store.update(job,'DONE',result=result)
            except Exception as e:
                cancelled=control.event.is_set() or isinstance(e,Cancelled);state='CANCELLED' if cancelled else 'FAILED'
                error=dict(code=control.code if cancelled else getattr(e,'code','ERROR'),message=control.message if cancelled else redact(str(e)))
                with self.lock:
                    try:self.app.ledger.append('task_finished',dict(job=job,state=state,error=error,error_sha256=hashlib.sha256(canonical(redact_object(error)).encode()).hexdigest()))
                    except Exception as journal_error:
                        self.closed=True
                        error=dict(code='JOURNAL_FAILED',message=redact(str(journal_error)))
                    finally:self.store.update(job,state,error=error)
            finally:
                with self.lock:self.pending.pop(job,None);self.controls.pop(job,None)
    def close(self):
        with self.lock:
            self.closed=True
            for control in self.controls.values():control.cancel()
            self.queue.put(None)
        self.thread.join(timeout=150)
        if self.thread.is_alive():raise RuntimeError('Task is still stopping; state lease remains held')
