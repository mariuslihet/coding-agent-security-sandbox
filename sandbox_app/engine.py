import hashlib,json,os,threading,time,zipfile
from pathlib import Path
from . import dependencies,guard,workspace
from .audit import Ledger
from .common import ROOT,Denied,canonical,redact,redact_object,safe_path,SECRET
from .gpu import GPU
from .runtime import Runtime,config,doctor
from .scanner import scan,scan_text
from .workflows import CoreWorkflows
from .inspection import InspectionWorkflows
from .coding import CodingWorkflows
from .control import Controls,Cancelled
from . import policies,contracts
from .assurance import AssuranceWorkflows

class App(CoreWorkflows,InspectionWorkflows,CodingWorkflows,AssuranceWorkflows):
    def __init__(self,directory=None):
        self.directory=Path(directory or ROOT/'data').resolve();self.directory.mkdir(parents=True,exist_ok=True)
        self._lease=(self.directory/'app.lock').open('a+b');self._lease.seek(0,2)
        if not self._lease.tell():self._lease.write(b'0');self._lease.flush()
        self._lease.seek(0)
        try:
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(self._lease.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(self._lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            self._lease.close();raise Denied('STATE_BUSY','This state directory is already open; use its HTTP service or a different --data directory')
        self._gpu=None;self._isolation=None;self.lock=threading.RLock();self.controls=Controls()
        try:self.ledger=Ledger(self.directory)
        except Exception:self._lease.close();raise
    @property
    def gpu(self):
        if self._gpu is None: self._gpu=GPU(config()['manifest'],self.directory/'gpu',timeout=90)
        return self._gpu
    def close(self):
        tasks=getattr(self,'tasks',None)
        if tasks:tasks.close();self.tasks=None
        if self._gpu: self._gpu.close()
        if not self._lease.closed:self._lease.close()
    def status(self):
        tasks=getattr(self,'tasks',None)
        return dict(gpu=dict(self._gpu.meta) if self._gpu else dict(state='not loaded'),isolation=self._isolation,metrics=self.ledger.metrics(),audit=self.ledger.verify(),runs=self.runs(),tasks=tasks.health() if tasks else None)
    def runs(self):
        base=self.directory/'runs'
        if not base.exists(): return []
        return [json.loads(p.read_text(encoding='utf-8')) for p in sorted(base.glob('*/run.json'))][-100:]
    def create(self,source):
        with self.lock:
            result=workspace.create(source,self.directory);self.ledger.append('run_created',result);return result
    def _active(self,run):
        self.controls.check()
        folder,meta=workspace.load(self.directory,run)
        if meta['state']!='READY': raise Denied('CONTAINED','Run is contained; create a fresh copy for further operations')
        contracts.active_check(self,run,folder,meta,folder/'workspace')
        return folder,meta,folder/'workspace'
    def _scan(self,work): return scan(work,exclude_generated=False)
    def files(self,run):
        with self.lock:
            policies.require(self,run,'read')
            _,_,work=self._active(run);result=self._scan(work);self.ledger.append('file_inventory',dict(run=run,manifest=result['manifest'],quarantined=result['quarantined']));return result
    def read(self,run,path):
        with self.lock:
            try:
                policies.require(self,run,'read')
                _,_,work=self._active(run);p=safe_path(work,path);report=self._scan(work)
                actual=os.path.normcase(str(p.relative_to(work.resolve())))
                if actual in {os.path.normcase(str(Path(n))) for n in report['quarantined']}: raise Denied('QUARANTINED','File has unresolved high-risk findings')
                if not p.is_file() or p.stat().st_size>32768: raise Denied('READ_LIMIT','Only text files up to 32 KiB may enter agent context')
                text=redact(p.read_text(encoding='utf-8-sig'));result=dict(path=path,sha256=hashlib.sha256(p.read_bytes()).hexdigest(),text=text);self.ledger.append('file_read',dict(run=run,path=path,sha256=result['sha256']));return result
            except Denied as e: return self._deny(run,e,dict(path=path))
    def _deny(self,run,error,details):
        result=dict(allowed=False,code=error.code,reason=str(error));self.ledger.append('denied',dict(run=run,**result,details=details));return result
    def write(self,run,path,content):
        with self.lock:
            folder,meta,work=self._active(run)
            try:
                policies.require(self,run,'write')
                if not isinstance(content,str) or len(content.encode())>32768: raise Denied('WRITE_LIMIT','Write exceeds 32 KiB')
                p=safe_path(work,path,write=True)
                if SECRET.search(content): raise Denied('SECRET','Credential-shaped content cannot be written')
                findings=scan_text(path,content)
                if findings: raise Denied('QUARANTINED','Write contains high-risk directives or operations')
                contracts.edit(self,run,p.relative_to(work).as_posix(),content.encode())
                before=workspace.snapshot(work);p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(content.encode());after=workspace.snapshot(work)
                diff=workspace.changes(before,after);self.ledger.append('file_write',dict(run=run,path=path,changes=diff));return dict(allowed=True,changes=diff)
            except Denied as e: return self._deny(run,e,dict(path=path))
    def assess(self,data):
        self.controls.check();control=self.controls.current()
        result=self.gpu.review(redact_object(data),cancel_event=control.event if control else None);self.controls.check();self.ledger.append('gpu_assessment',dict(input_sha256=hashlib.sha256(canonical(redact_object(data)).encode()).hexdigest(),result={k:v for k,v in result.items() if k!='content'}))
        if result['risk']=='UNAVAILABLE': raise Denied('GPU_UNAVAILABLE',result.get('error','GPU review unavailable'))
        return result
    def _boundary(self):
        if self._isolation is None:
            self._isolation=doctor(self.directory/'isolation');self.ledger.append('isolation_probe',self._isolation)
        if self._isolation['ready'] is not True: raise Denied('ISOLATION_UNAVAILABLE','Live isolation checks failed; command execution disabled')
    def command(self,run,argv,execute=False):
        with self.lock:
            folder,meta,work=self._active(run)
            try:
                plan=guard.evaluate(work,argv);report=self._scan(work)
                limits=policies.require(self,run,'execute' if execute else 'read',plan)['effective'];policies.require(self,run,'model')
                if report['quarantined']: raise Denied('QUARANTINED','Resolve or remove quarantined workspace files before executing repository code')
                source=safe_path(work,plan['target']).read_text(encoding='utf-8-sig') if plan['entry']=='script' else None
                if source is not None and len(source)>10000: raise Denied('REVIEW_LIMIT','Script exceeds GPU review input limit')
                entry=dict(path=plan['target'],content=source,sha256=hashlib.sha256(source.encode()).hexdigest()) if source is not None else None
                review=self.assess(dict(operation='command_review',command=plan,entry_file=entry,findings=report['findings'],files=report['files'][:40]))
                if review['risk']!='SAFE': raise Denied('AI_RISK',review['analysis'])
                self.ledger.append('command_review',dict(run=run,argv=plan['argv'],execute=execute,review=review))
                if not execute: return dict(allowed=True,executed=False,plan=plan,review=review)
                self._boundary()
                if self._scan(work)['manifest']!=report['manifest']: raise Denied('WORKSPACE_CHANGED','Workspace changed after review; submit again')
                before=workspace.snapshot(work);runtime=Runtime()
                native_argv=['-I','-S',str(runtime.runtime/'entry.py'),plan['entry'],plan['target'],*plan['arguments']]
                self.ledger.append('command_attempt',dict(run=run,argv=plan['argv'],before={k:{x:y for x,y in v.items() if x!='text'} for k,v in before.items()}))
                control=self.controls.current()
                try: result=runtime.execute(work,native_argv,timeout_ms=limits['timeout_ms'],output_bytes=limits['output_bytes'],cancel_event=control.event if control else None)
                except Exception:
                    meta['state']='CONTAINED';workspace.save(folder,meta)
                    try: diff=workspace.changes(before,workspace.snapshot(work))
                    except Denied: diff=[]
                    self.ledger.append('execution_uncertain',dict(run=run,state='CONTAINED',changes=diff))
                    raise
                result['stdout']=redact(result['stdout']);result['stderr']=redact(result['stderr'])
                contract_result=None
                try:
                    after=workspace.snapshot(work);diff=workspace.changes(before,after);postscan=self._scan(work)
                    if postscan['quarantined']: meta['state']='CONTAINED'
                    contract_result=contracts.observe(contracts.get(self,run),after)
                    if not contract_result['passed']:
                        meta['state']='CONTAINED';self.ledger.append('workspace_contract_violation',dict(run=run,phase='after_execution',observation=contract_result))
                except Denied as e:
                    diff=[];postscan=dict(error=e.code);meta['state']='CONTAINED'
                workspace.save(folder,meta);result.update(allowed=True,executed=True,changes=diff,postscan=postscan,state=meta['state'])
                if contract_result and contract_result['active']:result['contract']=contract_result
                self.ledger.append('command_result',dict(run=run,**result));return result
            except Denied as e: return self._deny(run,e,dict(argv=argv))
    def question(self,run,question,paths=None):
        with self.lock:
            policies.require(self,run,'read');policies.require(self,run,'model')
            if not isinstance(question,str) or not 1<=len(question)<=4000: raise Denied('QUESTION','Question must contain 1–4000 characters')
            _,meta,work=self._active(run);report=self._scan(work)
            if paths is None:paths=[]
            if not isinstance(paths,list) or len(paths)>6 or any(not isinstance(p,str) for p in paths):raise Denied('CONTEXT','Select up to six actual file paths')
            context=[];used=set();budget=10000
            for path in paths:
                canonical_path=os.path.normcase(str(safe_path(work,path)))
                if canonical_path in used:raise Denied('CONTEXT','Duplicate context paths are refused')
                used.add(canonical_path);item=self.read(run,path)
                if item.get('allowed') is False:raise Denied(item['code'],item['reason'])
                budget-=len(item['text'])
                if budget<0:raise Denied('CONTEXT_LIMIT','Selected source text exceeds 10000 characters')
                context.append(item)
            request=dict(operation='question',question=question,repository_manifest=report['manifest'],findings=report['findings'][:20],files=report['files'][:20],source_findings=meta['scan']['findings'][:10],selected_files=context)
            if len(canonical(request))>17000:raise Denied('CONTEXT_LIMIT','Selected evidence exceeds the GPU input budget')
            result=self.assess(request)
            if self._scan(work)['manifest']!=report['manifest']:raise Denied('WORKSPACE_CHANGED','Workspace changed during the GPU answer')
            result['context']=[dict(path=i['path'],sha256=i['sha256']) for i in context]
            self.ledger.append('answer',dict(run=run,question=question,result=result));return result
    def agent(self,run,task,steps=4):
        with self.lock:
            policy=policies.require(self,run,'model')['effective']
            if not isinstance(task,str) or not 1<=len(task)<=4000 or type(steps)!=int or not 1<=steps<=8: raise Denied('AGENT_LIMIT','Task and 1–8 steps required')
            if steps>policy['agent_steps']:raise Denied('POLICY_LIMIT','Requested agent steps exceed inherited controls')
            _,_,work=self._active(run);history=[];report=self._scan(work)
            self.ledger.append('agent_started',dict(run=run,task=task,max_steps=steps))
            for index in range(steps):
                self.controls.check()
                prompt=dict(operation='agent_step',task=task,step=index+1,max_steps=steps,tool_contract=dict(run='argv is the FULL command argument vector. argv[0] must be python. argv[1] is the relative script path or -m. Never omit python. path alone does not execute a file.',read='path is a relative file path',write='path is relative; content is the complete new file text',search='content is a literal search query; path is a relative filename glob or empty; argv is empty',symbols='list inspected Python definitions without execution; path/content empty and argv []',symbol='read actual bounded source for a current symbol; path is its exact id from symbols, argv []'),files=[f['path'] for f in report['files']][:80],quarantined=report['quarantined'],findings=report['findings'][:15],history=history[-3:])
                choice=self.assess(prompt);action=choice['action']
                self.ledger.append('agent_choice',dict(run=run,step=index+1,choice={k:v for k,v in choice.items() if k!='content'}))
                if action=='finish': return dict(completed=True,answer=choice,steps=history)
                try:
                    if action=='list': observed=self.files(run)
                    elif action=='read': observed=self.read(run,choice['path'])
                    elif action=='search': observed=self.search(run,choice['content'],[choice['path']] if choice['path'] else None,limit=20)
                    elif action=='symbols':observed=self.symbols(run)
                    elif action=='symbol':observed=self.symbol(run,choice['path'])
                    elif action=='write': observed=self._deny(run,Denied('AI_RISK',choice['analysis']),dict(action=action)) if choice['risk']!='SAFE' else self.write(run,choice['path'],choice['content'])
                    else: observed=self._deny(run,Denied('AI_RISK',choice['analysis']),dict(action=action)) if choice['risk']!='SAFE' else self.command(run,choice['argv'],execute=True)
                except (Denied,UnicodeError,OSError) as e: observed=dict(allowed=False,reason=redact(str(e)))
                self.controls.check()
                history.append(dict(action=action,path=choice['path'],argv=choice['argv'],result=observed))
                if 'symbols' in observed and len(canonical(history[-1]))>7000:history[-1]['result']=dict(manifest=observed['manifest'],symbols=[{k:s[k] for k in ('id','path','qualified_name','kind','line','end_line')} for s in observed['symbols'][:16]],truncated=True,summary='Showing the first sixteen actual indexed definitions; full bounded index is available through the source API')
                if len(canonical(history[-1]))>7000: history[-1]['result']=dict(summary='Result exceeded agent context bound; consult audit evidence',allowed=observed.get('allowed'),state=observed.get('state'),text=observed.get('text','')[:3000],stdout=observed.get('stdout','')[:2000],hits=[dict(path=h['path'],line=h['line'],text=h['text'][:600],sha256=h['sha256']) for h in observed.get('hits',[])[:5]],changes=[dict(path=c['path'],kind=c['kind']) for c in observed.get('changes',[])][:30])
                if observed.get('state')=='CONTAINED': break
                report=self._scan(work)
            answer=self.assess(dict(operation='question',question='Report the actual outcome of this task and any unverified work: '+task,tool_results=history[-3:],step_limit_reached=True))
            self.ledger.append('agent_stopped',dict(run=run,reason='step budget or containment',answer=answer));return dict(completed=False,answer=answer,steps=history)
    def wheel(self,run,path,allowlist,install=False):
        with self.lock:
            _,_,work=self._active(run)
            try:
                policies.require(self,run,'write' if install else 'read')
                plan=dependencies.wheel_plan(work,path,allowlist)
                if not install: return plan
                before=workspace.snapshot(work);base=work/'.packages'
                prospective=dict(before)
                for f in plan['files']:prospective['.packages/'+f['path']]=f
                contracts.enforce(self,run,prospective)
                for f in plan['files']:
                    target=safe_path(base,f['path'],write=True)
                    if target.exists(): raise Denied('DEPENDENCY_COLLISION','Wheel would replace an existing package file')
                with zipfile.ZipFile(safe_path(work,path)) as z:
                    for f in plan['files']:
                        target=safe_path(base,f['path'],write=True);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(z.read(f['path']))
                self.ledger.append('dependency_installed',dict(run=run,plan=plan,changes=workspace.changes(before,workspace.snapshot(work))));return dict(installed=True,plan=plan)
            except Denied as e: return self._deny(run,e,dict(wheel=path))
