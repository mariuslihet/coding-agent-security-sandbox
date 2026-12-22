"""Local, evidence-bound change archives. No deployment, extraction or source update."""
import hashlib,json,shutil,uuid,zipfile
from pathlib import Path
from . import checkpoints,workspace
from .common import Denied,canonical,digest,redact,safe_path,reparse

MAX_ARCHIVE=40*1024*1024

def plan(app,run,checkpoint,suite):
    from .policies import require
    require(app,run,'read')
    _,_,work=app._active(run);base=checkpoints.load(app,checkpoint);require(app,base['run'],'read');test=app.suite_report(suite)
    files=checkpoints.manifest(work);current=checkpoints.fingerprint(files)
    if test['source_run']!=run or test['base_manifest']!=current:raise Denied('STALE_SUITE','Suite did not test this exact current source run')
    if test['passed'] is not True or test['source_unchanged'] is not True:raise Denied('FAILED_SUITE','A genuinely passing suite with unchanged source is required')
    if not test['steps'] or any(s.get('passed') is not True or s['result'].get('executed') is not True or s['result'].get('exit_code')!=0 or s['result'].get('timed_out') or s['result'].get('output_limited') for s in test['steps']):raise Denied('FAILED_SUITE','Suite receipts do not establish successful command execution')
    for step in test['steps']:
        for change in step['result'].get('changes',[]):
            if change['path'] in files and change.get('before')!=change.get('after'):raise Denied('MUTATING_SUITE','Suite changed or deleted existing source files in its test fork; release requires unchanged test inputs')
    scan=app._scan(work)
    if scan['quarantined']:raise Denied('QUARANTINED','Quarantined content cannot be released')
    inventory=app.dependency_inventory(run)
    if not inventory['consistent']:raise Denied('DEPENDENCY_DRIFT','Installed dependency bytes do not match their local approval receipts')
    changed=[];removed=[]
    for path in sorted(set(base['files'])|set(files)):
        before=base['files'].get(path);after=files.get(path)
        if before==after:continue
        safe_path(work,path,write=True)
        if after is None:removed.append(dict(path=path,before=before))
        else:changed.append(dict(path=path,before=before,after=after))
    if not changed and not removed:raise Denied('EMPTY_RELEASE','There are no file changes relative to the selected checkpoint')
    body=dict(format='coding-sandbox-release-plan-v1',run=run,checkpoint=checkpoint,suite=suite,suite_receipt=test['receipt'],base_manifest=base['manifest'],current_manifest=current,files=changed,removed=removed,dependency_consistent=True)
    return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest())

def create(app,run,checkpoint,suite,expected_plan):
    from .policies import require
    require(app,run,'model')
    require(app,checkpoints.load(app,checkpoint)['run'],'model')
    proposal=plan(app,run,checkpoint,suite)
    if proposal['sha256']!=expected_plan:raise Denied('STALE_PLAN','Release plan does not match the reviewed run, baseline and suite')
    _,_,work=app._active(run);selected=[];budget=10000
    for file in proposal['files']:
        path=safe_path(work,file['path']);raw=path.read_bytes()
        try:text=raw.decode('utf-8-sig')
        except UnicodeError:raise Denied('RELEASE_REVIEW','Changed binary files cannot receive this text-only GPU release review')
        budget-=len(text)
        if budget<0:raise Denied('RELEASE_REVIEW','Changed text exceeds the 10000-character GPU review budget')
        selected.append(dict(path=file['path'],content=text,sha256=file['after']['sha256']))
    tests=app.suite_report(suite)
    request=dict(operation='release_review',proposal=proposal,actual_changed_text=selected,actual_commands=[dict(argv=s['argv'],exit_code=s['result']['exit_code'],timed_out=s['result']['timed_out'],output_limited=s['result']['output_limited']) for s in tests['steps']])
    if len(canonical(request))>17000:raise Denied('RELEASE_REVIEW','Exact escaped review evidence exceeds the GPU input budget')
    review=app.assess(request)
    if review['risk']!='SAFE':raise Denied('AI_RISK',review['analysis'])
    if plan(app,run,checkpoint,suite)['sha256']!=proposal['sha256']:raise Denied('WORKSPACE_CHANGED','Release inputs changed during GPU review')
    release=uuid.uuid4().hex;root=app.directory/'releases';root.mkdir(exist_ok=True);path=root/(release+'.zip')
    anchor=app.ledger.verify();manifest=dict(format='coding-sandbox-release-v1',id=release,plan=proposal,review=review,anchor=dict(seq=anchor['events'],hash=anchor['head']),coverage='Actual local change bytes and successful command receipts; not a deployment or comprehensive correctness proof')
    with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('manifest.json',canonical(manifest))
        for file in proposal['files']:
            raw=safe_path(work,file['path']).read_bytes()
            if hashlib.sha256(raw).hexdigest()!=file['after']['sha256']:raise Denied('WORKSPACE_CHANGED','Release file changed while packaging')
            archive.writestr('files/'+file['path'],raw)
    if checkpoints.fingerprint(checkpoints.manifest(work))!=proposal['current_manifest']:raise Denied('WORKSPACE_CHANGED','Workspace changed while packaging')
    if path.stat().st_size>MAX_ARCHIVE:raise Denied('RELEASE_LIMIT','Archive exceeds its size bound')
    receipt=app.ledger.append('release_created',dict(release=release,run=run,checkpoint=checkpoint,suite=suite,plan_sha256=proposal['sha256'],archive_sha256=digest(path),manifest_sha256=hashlib.sha256(canonical(manifest).encode()).hexdigest(),anchor=manifest['anchor']))
    return dict(id=release,run=run,archive_sha256=digest(path),bytes=path.stat().st_size,files=len(proposal['files']),removed=len(proposal['removed']),review=review,receipt=receipt)

def check(app,release,archive=None):
    checkpoints.identifier(release);app.ledger.verify()
    events=[e for e in app.ledger.events() if e['payload']['kind']=='release_created' and e['payload']['data'].get('release')==release]
    if len(events)!=1:raise Denied('RELEASE','No unique local release creation receipt')
    event=events[0];receipt=event['payload']['data'];path=Path(archive) if archive is not None else app.directory/'releases'/(release+'.zip')
    from .policies import require
    require(app,receipt['run'],'read')
    if not path.is_file() or reparse(path) or path.stat().st_size>MAX_ARCHIVE or digest(path)!=receipt['archive_sha256']:raise Denied('RELEASE_CORRUPT','Release bytes do not match the local creation receipt')
    with zipfile.ZipFile(path) as z:
        entries=z.infolist();names=[e.filename for e in entries]
        if len(entries)>2001 or len(names)!=len(set(names)) or 'manifest.json' not in names or z.getinfo('manifest.json').file_size>2097152:raise Denied('RELEASE_CORRUPT','Invalid archive member set')
        manifest=json.loads(z.read('manifest.json'))
        if manifest.get('format')!='coding-sandbox-release-v1' or manifest.get('id')!=release or hashlib.sha256(canonical(manifest).encode()).hexdigest()!=receipt['manifest_sha256']:raise Denied('RELEASE_CORRUPT','Release manifest mismatch')
        proposal=manifest['plan'];body={k:v for k,v in proposal.items() if k!='sha256'}
        if hashlib.sha256(canonical(body).encode()).hexdigest()!=proposal['sha256'] or proposal['sha256']!=receipt['plan_sha256']:raise Denied('RELEASE_CORRUPT','Release plan mismatch')
        expected={'manifest.json'};total=0
        for file in proposal['files']:
            target=safe_path(app.directory/'release-path-validation',file['path'],write=True)
            if target.relative_to((app.directory/'release-path-validation').resolve()).as_posix()!=file['path']:raise Denied('RELEASE_CORRUPT','Noncanonical release path')
            name='files/'+file['path'];expected.add(name);info=z.getinfo(name);total+=info.file_size
            if total>33554432 or info.file_size!=file['after']['bytes']:raise Denied('RELEASE_CORRUPT','Release file sizes differ')
            if hashlib.sha256(z.read(name)).hexdigest()!=file['after']['sha256']:raise Denied('RELEASE_CORRUPT','Release file content mismatch')
        if set(names)!=expected:raise Denied('RELEASE_CORRUPT','Unlisted release payload')
        if manifest['anchor']!=receipt['anchor'] or event['previous']!=manifest['anchor']['hash'] or event['seq']!=manifest['anchor']['seq']+1:raise Denied('RELEASE_CORRUPT','Release anchor does not match its ledger position')
    return dict(id=release,valid=True,archive_sha256=receipt['archive_sha256'],bytes=path.stat().st_size,manifest=manifest,receipt=dict(seq=event['seq'],hash=event['hash']),authenticated=None,scope='Historical local consistency; current workspace eligibility is not reasserted')

def export(app,release,destination):
    report=check(app,release);source=app.directory/'releases'/(release+'.zip');target=Path(destination)
    safe_path(target.parent,target.name,write=True)
    with target.open('xb') as f,source.open('rb') as src:shutil.copyfileobj(src,f)
    if digest(target)!=report['archive_sha256']:raise Denied('RELEASE_CORRUPT','Exported bytes differ from verified archive')
    return dict(id=release,path=str(target.resolve()),sha256=report['archive_sha256'],bytes=target.stat().st_size)
