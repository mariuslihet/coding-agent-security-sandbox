"""Local content-addressed snapshots. A digest is consistency, not authentication."""
import hashlib,json,os,re,shutil,uuid
from pathlib import Path
from .common import Denied,bounded_json,canonical,digest,reparse,safe_path
from . import workspace

def identifier(value):
    if not isinstance(value,str) or not re.fullmatch('[0-9a-f]{32}',value): raise Denied('IDENTIFIER','A local 32-character ID is required')
    return value

def manifest(work):
    return {p:{k:v for k,v in entry.items() if k!='text'} for p,entry in workspace.snapshot(work).items()}

def fingerprint(files):return hashlib.sha256(canonical(files).encode()).hexdigest()

def discard(app,temp):
    temp=Path(temp);base=app.directory/'staging'
    if reparse(temp) or temp.resolve().parent!=base.resolve():raise Denied('STAGING','Refusing cleanup outside the owned staging directory')
    shutil.rmtree(temp)

def capture(app,run,label=''):
    from .policies import require
    require(app,run,'read')
    if not isinstance(label,str) or len(label)>120:raise Denied('LABEL','Checkpoint label must be at most 120 characters')
    _,_,work=app._active(run);files=manifest(work);base=app.directory/'checkpoints';blobs=base/'blobs';blobs.mkdir(parents=True,exist_ok=True)
    for name,entry in files.items():
        path=safe_path(work,name);raw=path.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=entry['sha256']:raise Denied('WORKSPACE_CHANGED','Workspace changed while checkpointing')
        blob=blobs/entry['sha256']
        if blob.exists():
            if reparse(blob) or digest(blob)!=entry['sha256']:raise Denied('CHECKPOINT_CORRUPT','Existing content blob differs from its address')
        else:
            try:
                with blob.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            except FileExistsError:
                if digest(blob)!=entry['sha256']:raise Denied('CHECKPOINT_CORRUPT','Content-addressed blob collision')
    if manifest(work)!=files:raise Denied('WORKSPACE_CHANGED','Workspace changed while checkpointing')
    value=dict(format='coding-sandbox-checkpoint-v1',id=uuid.uuid4().hex,run=run,label=label,files=files,manifest=fingerprint(files))
    path=base/(value['id']+'.json')
    with path.open('x',encoding='utf-8') as f:json.dump(value,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    receipt=app.ledger.append('checkpoint_created',dict(checkpoint=value['id'],run=run,manifest=value['manifest'],document_sha256=digest(path),files=len(files),label=label))
    return dict(id=value['id'],run=run,label=label,manifest=value['manifest'],files=len(files),receipt=receipt)

def load(app,checkpoint):
    identifier(checkpoint);path=app.directory/'checkpoints'/(checkpoint+'.json')
    if not path.is_file() or reparse(path):raise Denied('CHECKPOINT','Checkpoint not found')
    app.ledger.verify();value=bounded_json(path,2097152)
    receipts=[e for e in app.ledger.events() if e['payload']['kind']=='checkpoint_created' and e['payload']['data'].get('checkpoint')==checkpoint]
    if len(receipts)!=1 or receipts[0]['payload']['data']['document_sha256']!=digest(path):raise Denied('CHECKPOINT_CORRUPT','Checkpoint has no matching local creation receipt')
    if value.get('id')!=checkpoint or value.get('format')!='coding-sandbox-checkpoint-v1' or fingerprint(value['files'])!=value['manifest']:raise Denied('CHECKPOINT_CORRUPT','Checkpoint manifest mismatch')
    if len(value['files'])>2000 or sum(e['bytes'] for e in value['files'].values())>33554432:raise Denied('CHECKPOINT_CORRUPT','Checkpoint exceeds workspace bounds')
    for entry in value['files'].values():
        sha=entry['sha256']
        if not isinstance(sha,str) or not re.fullmatch('[0-9a-f]{64}',sha):raise Denied('CHECKPOINT_CORRUPT','Invalid content address')
        blob=app.directory/'checkpoints/blobs'/sha
        if not blob.is_file() or reparse(blob) or blob.stat().st_nlink!=1 or blob.stat().st_size!=entry['bytes'] or digest(blob)!=sha:raise Denied('CHECKPOINT_CORRUPT','Checkpoint content is missing or changed')
    return value

def materialize(app,value,destination):
    destination=Path(destination);destination.mkdir(parents=True,exist_ok=False)
    for name,entry in value['files'].items():
        target=safe_path(destination,name,write=True);target.parent.mkdir(parents=True,exist_ok=True)
        source=app.directory/'checkpoints/blobs'/entry['sha256'];shutil.copyfile(source,target)
        if digest(target)!=entry['sha256']:raise Denied('CHECKPOINT_CORRUPT','Content changed during materialization')
        if os.name!='nt':target.chmod(0o755 if entry['executable'] else 0o644)
    if manifest(destination)!=value['files']:raise Denied('CHECKPOINT_CORRUPT','Materialized files differ from checkpoint')

def publish(app,stage,origin,kind,details):
    """Publish a new run, with durable commit before activation. Never replace a live run."""
    from . import contracts
    files=manifest(stage);control_run=load(app,origin)['run'] if kind=='checkpoint' else origin
    contracts.enforce(app,control_run,files)
    run=uuid.uuid4().hex;folder=app.directory/'runs'/run;folder.mkdir(parents=True)
    report=app._scan(stage)
    meta=dict(id=run,source=kind+':'+origin,manifest=report['manifest'],excluded=[],scan=report,state='PREPARED',publication=dict(kind=kind,origin=origin,manifest=fingerprint(files),details=details))
    workspace.save(folder,meta)
    app.ledger.append('fork_intent',dict(run=run,origin=origin,kind=kind,manifest=fingerprint(files),details=details))
    os.replace(stage,folder/'workspace')
    receipt=app.ledger.append('fork_committed',dict(run=run,origin=origin,kind=kind,manifest=fingerprint(files)))
    meta['state']='READY';workspace.save(folder,meta)
    return dict(run=run,manifest=fingerprint(files),state='READY',receipt=receipt,origin=origin,kind=kind)

def recover(app,run):
    identifier(run)
    if not (app.directory/'runs'/run/'workspace').is_dir():raise Denied('RECOVERY','Prepared workspace was never published; no recovery activation is permitted')
    folder,meta=workspace.load(app.directory,run)
    if meta['state']=='READY':return dict(run=run,state='READY',recovered=False)
    if meta['state']!='PREPARED' or 'publication' not in meta:raise Denied('RECOVERY','Only a prepared fork can be recovered')
    app.ledger.verify();actual=fingerprint(manifest(folder/'workspace'));expected=meta['publication']['manifest']
    receipts=[e for e in app.ledger.events() if e['payload']['kind']=='fork_committed' and e['payload']['data'].get('run')==run]
    if len(receipts)!=1 or actual!=expected or receipts[0]['payload']['data']['manifest']!=actual:raise Denied('RECOVERY','No matching committed fork with unchanged files; run remains inactive')
    meta['state']='READY';workspace.save(folder,meta);receipt=app.ledger.append('fork_recovered',dict(run=run,manifest=actual))
    return dict(run=run,state='READY',recovered=True,manifest=actual,receipt=receipt)

def inventory(app):
    receipts=[e for e in app.ledger.events() if e['payload']['kind']=='checkpoint_created']
    return [dict(e['payload']['data'],receipt=dict(seq=e['seq'],hash=e['hash'])) for e in receipts]
