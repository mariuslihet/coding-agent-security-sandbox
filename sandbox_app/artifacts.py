"""Capture actual execution outputs, never a deployment or executable release."""
import hashlib,os
from pathlib import Path
from . import checkpoints,policies,records,workspace
from .common import Denied,SECRET,canonical,digest,safe_path
from .scanner import TEXT

MEDIA={'.png':b'\x89PNG\r\n\x1a\n','.jpg':b'\xff\xd8\xff','.jpeg':b'\xff\xd8\xff','.pdf':b'%PDF-'}
MAX_FILE=8*1024*1024
MAX_TOTAL=16*1024*1024


def inventory(app,suite):
    value=app.suite_report(suite);policies.require(app,value['test_run'],'read');folder,_=workspace.load(app.directory,value['test_run']);work=folder/'workspace'
    executed=[s['result'] for s in value['steps'] if s['result'].get('executed')]
    if not executed or 'files' not in executed[-1].get('postscan',{}):raise Denied('ARTIFACT_EVIDENCE','Suite has no completed execution snapshot to capture')
    witnessed=executed[-1]['postscan'];current=app._scan(work)
    if current['manifest']!=witnessed['manifest']:raise Denied('ARTIFACT_STALE','Execution workspace changed after its last actual command snapshot')
    before=checkpoints.load(app,value['checkpoint'])['files'];eligible=[];skipped=[]
    for file in current['files']:
        name=file['path']
        if before.get(name,{}).get('sha256')==file['sha256']:continue
        suffix=Path(name).suffix.lower()
        if name in current['quarantined'] or name.casefold().startswith('.packages/') or '__pycache__' in Path(name).parts or suffix not in TEXT|set(MEDIA) or file['bytes']>MAX_FILE:
            skipped.append(dict(path=name,reason='quarantined, dependency/cache, unsupported format or size'));continue
        safe_path(work,name)
        eligible.append(dict(file,kind='text' if suffix in TEXT else 'media',change='created' if name not in before else 'modified'))
    body=dict(suite=suite,run=value['source_run'],test_run=value['test_run'],suite_receipt=value['receipt'],execution_manifest=current['manifest'],files=eligible,skipped=skipped)
    return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest(),coverage='Actual created/modified files witnessed after execution; source inputs and deleted files are not output artifacts. File bytes remain untrusted.')


def capture(app,suite,paths,expected_inventory):
    if not isinstance(paths,list) or not 1<=len(paths)<=16 or any(not isinstance(p,str) for p in paths):raise Denied('ARTIFACT_LIMIT','Select 1–16 actual output paths')
    value=inventory(app,suite)
    if value['sha256']!=expected_inventory:raise Denied('STALE_PLAN','Actual artifact inventory changed after selection')
    work=app.directory/'runs'/value['test_run']/'workspace';selected=[];seen=set();total=0
    by_name={f['path']:f for f in value['files']};payload=[]
    for path in paths:
        app.controls.check();target=safe_path(work,path);name=target.relative_to(work).as_posix()
        if name not in by_name or name.casefold() in seen:raise Denied('ARTIFACT_PATH','Select distinct current eligible output paths')
        seen.add(name.casefold());file=by_name[name];raw=target.read_bytes();total+=len(raw)
        if total>MAX_TOTAL or len(raw)>MAX_FILE:raise Denied('ARTIFACT_LIMIT','Selected output exceeds the actual capture budget')
        if len(raw)!=file['bytes'] or hashlib.sha256(raw).hexdigest()!=file['sha256']:raise Denied('ARTIFACT_STALE','Output changed while capturing')
        if SECRET.search(raw.decode('utf-8',errors='ignore')):raise Denied('SECRET','Credential-shaped output cannot be captured')
        if file['kind']=='text':
            try:raw.decode('utf-8-sig')
            except UnicodeError:raise Denied('ARTIFACT_TEXT','Text output must be inspected UTF-8')
        elif not raw.startswith(MEDIA[target.suffix.lower()]):raise Denied('ARTIFACT_FORMAT','Media bytes do not match the selected bounded format')
        payload.append((file,raw));selected.append(file)
    if inventory(app,suite)['sha256']!=expected_inventory:raise Denied('ARTIFACT_STALE','Output workspace changed while capturing')
    for file,raw in payload:
        blob=safe_path(app.directory,'artifact_blobs/'+file['sha256'],write=True);blob.parent.mkdir(exist_ok=True)
        if blob.exists():
            if digest(blob)!=file['sha256']:raise Denied('ARTIFACT_CORRUPT','Existing captured blob differs from its address')
        else:
            with blob.open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return records.store(app,'artifact_captures',dict(format='coding-sandbox-artifacts-v1',run=value['run'],test_run=value['test_run'],suite=suite,suite_receipt=value['suite_receipt'],execution_manifest=value['execution_manifest'],files=selected,bytes=total))


def report(app,identifier):
    value=records.load(app,'artifact_captures',identifier);policies.require(app,value['test_run'],'read');app.suite_report(value['suite'])
    for file in value['files']:
        blob=safe_path(app.directory,'artifact_blobs/'+file['sha256'])
        if not blob.is_file() or blob.stat().st_nlink!=1 or blob.stat().st_size!=file['bytes'] or digest(blob)!=file['sha256']:raise Denied('ARTIFACT_CORRUPT','Captured output bytes differ from their actual receipt')
    return value


def read(app,identifier,path):
    value=report(app,identifier);matches=[f for f in value['files'] if f['path']==path]
    if len(matches)!=1:raise Denied('ARTIFACT_PATH','Path is not a member of this actual capture')
    return (app.directory/'artifact_blobs'/matches[0]['sha256']).read_bytes()
