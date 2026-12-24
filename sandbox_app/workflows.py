"""Core operations shared by the engine, CLI and local API; no UI dependency."""
import hashlib,json,os,shutil,tempfile,uuid
from pathlib import Path
from . import checkpoints,guard,patches,workspace
from .common import Denied,canonical,redact,sensitive,safe_path,bounded_json
from . import policies

class CoreWorkflows:
    def checkpoint(self,run,label=''):
        with self.lock:
            try:return checkpoints.capture(self,run,label)
            except Denied as e:return self._deny(run,e,dict(operation='checkpoint'))

    def checkpoint_list(self):
        with self.lock:return checkpoints.inventory(self)

    def restore(self,checkpoint):
        with self.lock:
            value=checkpoints.load(self,checkpoint)
            policies.require(self,value['run'],'read')
            staging=self.directory/'staging';staging.mkdir(exist_ok=True)
            temp=Path(tempfile.mkdtemp(prefix='restore-',dir=staging))
            try:
                checkpoints.materialize(self,value,temp/'workspace')
                return checkpoints.publish(self,temp/'workspace',checkpoint,'checkpoint',dict(source_run=value['run']))
            finally:checkpoints.discard(self,temp)

    def recover(self,run):
        with self.lock:
            try:return checkpoints.recover(self,run)
            except Denied as e:return self._deny(run,e,dict(operation='recover'))

    def patch_plan(self,run,changes):
        with self.lock:
            try:
                policies.require(self,run,'read');policies.require(self,run,'write')
                temp,_,plan,_=patches.prepare(self,run,changes)
                try:
                    self.ledger.append('patch_planned',dict(run=run,plan_sha256=plan['sha256'],base_manifest=plan['base_manifest'],result_manifest=plan['result_manifest'],changed_files=len(plan['changes'])))
                    return plan
                finally:checkpoints.discard(self,temp)
            except Denied as e:return self._deny(run,e,dict(operation='patch_plan'))

    def patch_apply(self,run,changes,expected_plan):
        with self.lock:
            temp=None
            try:
                policies.require(self,run,'read');policies.require(self,run,'write');policies.require(self,run,'model')
                temp,stage,plan,normalized=patches.prepare(self,run,changes)
                if expected_plan!=plan['sha256']:raise Denied('STALE_PLAN','The reviewed patch plan does not match the current workspace and proposal')
                _,_,work=self._active(run);before=[];budget=2000
                for change in normalized:
                    path=safe_path(work,change['path']);raw=path.read_bytes() if path.is_file() else b''
                    excerpt=redact(raw.decode('utf-8',errors='replace')[:budget]);budget=max(0,budget-len(excerpt))
                    before.append(dict(path=change['path'],bytes=len(raw),excerpt=excerpt,excerpt_complete=len(raw)<=len(excerpt.encode())))
                request=dict(operation='patch_review',plan_sha256=plan['sha256'],base_manifest=plan['base_manifest'],proposed_changes=normalized,before=before)
                if len(canonical(request))>17000:raise Denied('PATCH_LIMIT','Escaped patch content exceeds the GPU input budget; submit a smaller batch')
                review=self.assess(request)
                if review['risk']!='SAFE':raise Denied('AI_RISK',review['analysis'])
                if checkpoints.fingerprint(checkpoints.manifest(work))!=plan['base_manifest']:raise Denied('WORKSPACE_CHANGED','Workspace changed after GPU review')
                if checkpoints.fingerprint(checkpoints.manifest(stage))!=plan['result_manifest']:raise Denied('WORKSPACE_CHANGED','Staged patch changed after GPU review')
                result=checkpoints.publish(self,stage,run,'patch',dict(plan_sha256=plan['sha256'],base_manifest=plan['base_manifest']))
                receipt=self.ledger.append('patch_applied',dict(source_run=run,result_run=result['run'],plan_sha256=plan['sha256'],review=review))
                return dict(allowed=True,**result,plan=plan,review=review,patch_receipt=receipt)
            except Denied as e:return self._deny(run,e,dict(operation='patch_apply'))
            finally:
                if temp:checkpoints.discard(self,temp)

    def change_report(self,run,checkpoint,review=False):
        with self.lock:
            policies.require(self,run,'read')
            if review:policies.require(self,run,'model')
            if type(review)is not bool:raise Denied('REVIEW','review must be a boolean')
            _,meta=workspace.load(self.directory,run);work=self.directory/'runs'/run/'workspace'
            value=checkpoints.load(self,checkpoint);policies.require(self,value['run'],'read');before={}
            if review:policies.require(self,value['run'],'model')
            for name,entry in value['files'].items():
                blob=self.directory/'checkpoints/blobs'/entry['sha256']
                text=redact(blob.read_bytes().decode('utf-8',errors='replace')) if entry['bytes']<=32768 and not sensitive(name) else None
                before[name]=dict(entry,text=text)
            after=workspace.snapshot(work)
            for name in after:
                if sensitive(name):after[name]['text']=None
            result=dict(run=run,baseline_run=value['run'],checkpoint=checkpoint,state=meta['state'],before_manifest=value['manifest'],after_manifest=checkpoints.fingerprint(checkpoints.manifest(work)),changes=workspace.changes(before,after))
            if review:
                request=dict(operation='question',question='Review these actual file changes for security and correctness concerns. Distinguish observed changes from anything the evidence cannot establish. Do not claim tests ran without execution receipts.',change_report=result)
                if len(canonical(request))>17000:raise Denied('REVIEW_LIMIT','Change report exceeds GPU context; use smaller checkpoints or read the deterministic report')
                result['review']=self.assess(request)
                if checkpoints.fingerprint(checkpoints.manifest(work))!=result['after_manifest']:raise Denied('WORKSPACE_CHANGED','Workspace changed during change review')
            result['receipt']=self.ledger.append('change_report',dict(run=run,checkpoint=checkpoint,before_manifest=result['before_manifest'],after_manifest=result['after_manifest'],changed_files=len(result['changes']),review=result.get('review')))
            return result

    def isolated_suite(self,run,commands):
        with self.lock:
            _,_,work=self._active(run)
            try:
                policies.require(self,run,'read');policies.require(self,run,'execute');policies.require(self,run,'model')
                if not isinstance(commands,list) or not 1<=len(commands)<=4:raise Denied('SUITE','One to four actual commands are required')
                plans=[guard.evaluate(work,c) for c in commands]
                for plan in plans:policies.require(self,run,'execute',plan)
                if self._scan(work)['quarantined']:raise Denied('QUARANTINED','Quarantined files must be resolved before running tests')
            except Denied as e:return self._deny(run,e,dict(operation='isolated_suite'))
            base=checkpoints.capture(self,run,'isolated test suite');fork=self.restore(base['id']);suite=uuid.uuid4().hex;steps=[]
            self.ledger.append('suite_started',dict(suite=suite,source_run=run,test_run=fork['run'],checkpoint=base['id'],commands=[p['argv'] for p in plans]))
            for plan in plans:
                self.controls.check()
                try:result=self.command(fork['run'],plan['argv'],execute=True)
                except Exception as e:result=dict(allowed=False,code=getattr(e,'code','EXECUTION_ERROR'),reason=redact(str(e)))
                self.controls.check()
                success=result.get('executed') is True and result.get('exit_code')==0 and not result.get('timed_out') and not result.get('output_limited') and result.get('state')=='READY'
                steps.append(dict(argv=plan['argv'],passed=success,result=result))
                if not success:break
            unchanged=checkpoints.fingerprint(checkpoints.manifest(work))==base['manifest']
            result=dict(id=suite,source_run=run,test_run=fork['run'],checkpoint=base['id'],base_manifest=base['manifest'],source_unchanged=unchanged,passed=len(steps)==len(plans) and all(s['passed'] for s in steps) and unchanged,steps=steps)
            # Save the actual command evidence before asking the model for its interpretation.
            root=self.directory/'suites';root.mkdir(exist_ok=True);path=root/(suite+'.json')
            path.write_text(json.dumps(result,indent=2),encoding='utf-8')
            try:
                observed=[dict(argv=s['argv'],passed=s['passed'],exit_code=s['result'].get('exit_code'),stdout=s['result'].get('stdout','')[:1800],stderr=s['result'].get('stderr','')[:1800],denial=s['result'].get('reason')) for s in steps]
                for item,step in zip(observed,steps):
                    contract=step['result'].get('contract')
                    if contract and contract['active']:item['workspace_contract']=dict(passed=contract['passed'],violations=contract['violations'][:5],violation_count=contract['violation_count'])
                result['review']=self.assess(dict(operation='question',question='Explain the observed test-suite result, including failures and unverified claims. Do not reinterpret a failed command as a passing test.',passed=result['passed'],source_unchanged=unchanged,steps=observed))
                result['summary_status']='AVAILABLE'
            except Denied as e:result.update(summary_status='UNAVAILABLE',summary_error=dict(code=e.code,message=str(e)))
            path.write_text(json.dumps(result,indent=2),encoding='utf-8')
            receipt=self.ledger.append('suite_completed',dict(suite=suite,source_run=run,test_run=fork['run'],passed=result['passed'],document_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),summary_status=result['summary_status']))
            return dict(result,receipt=receipt)

    def suite_report(self,suite):
        with self.lock:
            checkpoints.identifier(suite);path=self.directory/'suites'/(suite+'.json');value=bounded_json(path,16777216)
            policies.require(self,value['source_run'],'read')
            policies.require(self,value['test_run'],'read')
            self.ledger.verify();events=[e for e in self.ledger.events() if e['payload']['kind']=='suite_completed' and e['payload']['data'].get('suite')==suite]
            if len(events)!=1 or events[0]['payload']['data']['document_sha256']!=hashlib.sha256(path.read_bytes()).hexdigest():raise Denied('SUITE_CORRUPT','Suite has no matching completion receipt')
            return dict(value,receipt=dict(seq=events[0]['seq'],hash=events[0]['hash']))
