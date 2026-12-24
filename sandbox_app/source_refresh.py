"""Three-way refresh from the originally selected source; originals are read-only."""
import hashlib,os,shutil,tempfile
from pathlib import Path
from . import checkpoints,policies,records,workspace,contracts
from .common import Denied,canonical,digest,safe_path,sensitive
from .scanner import scan


def imported(app,root):
    app.ledger.verify();events=[e for e in app.ledger.events() if e['payload']['kind']=='run_created' and e['payload']['data'].get('id')==root]
    if len(events)!=1:raise Denied('SOURCE_ORIGIN','No unique original repository import receipt')
    return events[0]['payload']['data']


def files_for(report):
    return {f['path']:dict(sha256=f['sha256'],bytes=f['bytes']) for f in report['files'] if not sensitive(f['path']) and f['path'].casefold()!='.git' and not f['path'].casefold().startswith('.git/')}


def slim(files):return {name:dict(sha256=f['sha256'],bytes=f['bytes']) for name,f in files.items()}


def track(app,run,checkpoint=None):
    policies.require(app,run,'read');policies.require(app,run,'write');chain=app.policy(run)['ancestors']
    if len(chain)!=1:raise Denied('SOURCE_ORIGIN','Initial source tracking must be established on the original imported run')
    origin=imported(app,run);expected=files_for(origin['scan']);_,_,work=app._active(run)
    if checkpoint is None:
        if slim(checkpoints.manifest(work))!=expected:raise Denied('SOURCE_BASELINE','Current files differ from the actual original import; supply an original matching checkpoint or create a fresh import')
        checkpoint=app.checkpoint(run,'Original imported source baseline')['id']
    value=checkpoints.load(app,checkpoint);policies.require(app,value['run'],'read')
    if value['run']!=run or slim(value['files'])!=expected:raise Denied('SOURCE_BASELINE','Baseline checkpoint must match the exact original imported file hashes and sizes')
    return records.store(app,'source_tracks',dict(format='coding-sandbox-source-track-v1',run=run,root_run=run,source=origin['source'],base_files=expected,source_manifest=origin['scan']['manifest'],checkpoint=checkpoint,previous=None))


def anchor(app,run):
    ancestors=app.policy(run)['ancestors'];app.ledger.verify();events=[e['payload']['data'] for e in app.ledger.events() if e['payload']['kind']=='source_tracks_created']
    for ancestor in ancestors:
        found=[e for e in events if e['run']==ancestor]
        if found:return records.load(app,'source_tracks',found[-1]['id'])
    raise Denied('SOURCE_BASELINE','Track the original imported source before planning a refresh')


def plan(app,run):
    policies.require(app,run,'read');policy=policies.require(app,run,'write');baseline=anchor(app,run)
    origin=imported(app,baseline['root_run'])
    if origin['source']!=baseline['source']:raise Denied('SOURCE_ORIGIN','Tracking origin differs from the original import receipt')
    _,_,work=app._active(run);local=checkpoints.manifest(work);source=Path(origin['source']);remote_report=scan(source);remote=files_for(remote_report);base=baseline['base_files']
    incoming=[];retained=[];conflicts=[]
    def sha(files,name):return files.get(name,{}).get('sha256')
    for name in sorted(set(base)|set(local)|set(remote)):
        b,l,r=sha(base,name),sha(local,name),sha(remote,name)
        row=dict(path=name,base_sha256=b,local_sha256=l,source_sha256=r,source_bytes=remote.get(name,{}).get('bytes'))
        if l==r:continue
        if l==b:
            if name.split('/')[0].casefold()=='.packages':conflicts.append(dict(row,reason='dependency_store_change'));continue
            target=safe_path(work,name,write=True)
            collision=target.is_dir() or any(parent.is_file() for parent in target.parents if parent!=work and parent.is_relative_to(work))
            if collision:conflicts.append(dict(row,reason='file_directory_collision'));continue
            incoming.append(dict(row,action='delete' if r is None else 'create' if l is None else 'replace'))
        elif r==b:retained.append(dict(row,reason='local_only_change'))
        else:conflicts.append(dict(row,reason='both_changed_differently'))
    if scan(source)['manifest']!=remote_report['manifest'] or checkpoints.manifest(work)!=local:raise Denied('SOURCE_CHANGED','Source or working copy changed while planning the refresh')
    body=dict(format='coding-sandbox-source-refresh-plan-v1',run=run,root_run=baseline['root_run'],anchor=baseline['id'],source=baseline['source'],base_manifest=hashlib.sha256(canonical(base).encode()).hexdigest(),local_manifest=checkpoints.fingerprint(local),source_manifest=remote_report['manifest'],source_files=remote,incoming=incoming,retained=retained,conflicts=conflicts,policy_sha256=policy['sha256'])
    contract=contracts.get(app,run)
    if contract['active']:body['contract_sha256']=contract['sha256']
    return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest(),can_refresh=not conflicts,coverage='File-level three-way comparison of actual hashes; no line merge, Git fetch, remote access or original-repository writes. Conflicting and file/directory changes require separate resolution.')


def apply(app,run,expected_plan):
    proposal=plan(app,run)
    if proposal['sha256']!=expected_plan:raise Denied('STALE_PLAN','Original source, working copy or controls changed after refresh planning')
    if proposal['conflicts']:raise Denied('SOURCE_CONFLICT','Resolve actual source conflicts before refreshing; no force overwrite is available')
    if not proposal['incoming']:raise Denied('NO_CHANGES','There are no incoming source changes to publish')
    checkpoint=app.checkpoint(run,'Before actual source refresh');value=checkpoints.load(app,checkpoint['id'])
    if value['manifest']!=proposal['local_manifest']:raise Denied('SOURCE_CHANGED','Working copy changed before refresh staging')
    staging=app.directory/'staging';staging.mkdir(exist_ok=True);temp=Path(tempfile.mkdtemp(prefix='source-refresh-',dir=staging));stage=temp/'workspace'
    try:
        checkpoints.materialize(app,value,stage);source=Path(proposal['source'])
        for change in proposal['incoming']:
            app.controls.check();name=change['path'];target=safe_path(stage,name,write=True)
            if change['action']=='delete':target.unlink()
            else:
                original=safe_path(source,name)
                if original.stat().st_nlink!=1 or digest(original)!=change['source_sha256']:raise Denied('SOURCE_CHANGED','Incoming source file changed during staging')
                target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(original,target)
                if digest(target)!=change['source_sha256']:raise Denied('SOURCE_CHANGED','Copied source file differs from its plan')
                if os.name!='nt':target.chmod(original.stat().st_mode&0o777)
        report=app._scan(stage)
        if report['quarantined']:raise Denied('QUARANTINED','Refreshed source contains actual quarantined files; no fork was published')
        current=plan(app,run)
        if current['sha256']!=expected_plan:raise Denied('SOURCE_CHANGED','Source or working copy changed during refresh staging')
        result=checkpoints.publish(app,stage,run,'refresh',dict(plan_sha256=expected_plan,anchor=proposal['anchor'],source_manifest=proposal['source_manifest']))
        tracked=records.store(app,'source_tracks',dict(format='coding-sandbox-source-track-v1',run=result['run'],root_run=proposal['root_run'],source=proposal['source'],base_files=proposal['source_files'],source_manifest=proposal['source_manifest'],checkpoint=None,previous=proposal['anchor']))
        record=records.store(app,'source_refreshes',dict(format='coding-sandbox-source-refresh-v1',run=run,result_run=result['run'],source_track=tracked['id'],plan=proposal,fork_receipt=result['receipt']))
        return dict(allowed=True,**record)
    finally:checkpoints.discard(app,temp)


def report(app,identifier):
    value=records.load(app,'source_refreshes',identifier);policies.require(app,value['result_run'],'read');records.load(app,'source_tracks',value['source_track']);return value
