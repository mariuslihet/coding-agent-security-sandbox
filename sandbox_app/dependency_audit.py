"""Inventory actual installed bytes against locally recorded wheel approvals."""
import os
from email.parser import Parser
from pathlib import Path
from . import checkpoints,workspace
from .common import Denied,canonical,redact,safe_path

def ancestry(app,run):
    seen=[]
    while run is not None:
        if run in seen or len(seen)>=128:raise Denied('LINEAGE','Run ancestry is cyclic or exceeds its bound')
        seen.append(run);_,meta=workspace.load(app.directory,run);publication=meta.get('publication')
        if not publication:break
        if publication['kind'] in {'patch','refresh'}:run=publication['origin']
        elif publication['kind']=='checkpoint':run=checkpoints.load(app,publication['origin'])['run']
        else:raise Denied('LINEAGE','Unknown run publication kind')
    return seen

def inventory(app,run):
    _,_,work=app._active(run);app.ledger.verify();lineage=ancestry(app,run);files=workspace.snapshot(work)
    installed={p.removeprefix('.packages/'):e for p,e in files.items() if p.startswith('.packages/')}
    expected={};approvals=[];issues=[]
    norm=lambda p:os.path.normcase(str(Path(p)))
    for event in app.ledger.events():
        data=event['payload']['data']
        if event['payload']['kind']!='dependency_installed' or data.get('run') not in lineage:continue
        plan=data['plan'];approval=dict(name=plan['name'],version=plan['version'],wheel=plan['wheel'],wheel_sha256=plan['sha256'],run=data['run'],receipt=dict(seq=event['seq'],hash=event['hash']))
        approvals.append(approval)
        for f in plan['files']:
            key=norm(f['path'])
            if key in expected and expected[key]['path']!=f['path']:issues.append(dict(code='APPROVED_PATH_COLLISION',path=f['path']))
            expected[key]=dict(f,approval=approval['receipt'])
    actual={norm(p):dict(e,path=p) for p,e in installed.items()}
    for key,entry in expected.items():
        found=actual.get(key)
        if found is None:issues.append(dict(code='MISSING',path=entry['path'],expected_sha256=entry['sha256']))
        elif found['sha256']!=entry['sha256'] or found['bytes']!=entry['bytes']:issues.append(dict(code='MODIFIED',path=found['path'],expected_sha256=entry['sha256'],actual_sha256=found['sha256']))
    for key,entry in actual.items():
        if key not in expected:issues.append(dict(code='UNTRACKED',path=entry['path'],actual_sha256=entry['sha256']))
    packages=[]
    for path,entry in sorted(installed.items()):
        if not path.endswith('.dist-info/METADATA'):continue
        if entry['bytes']>131072:issues.append(dict(code='METADATA_LIMIT',path=path));continue
        try:
            headers=Parser().parsestr(safe_path(work,'.packages/'+path).read_text(encoding='utf-8'))
            if any(len(headers.get_all(key,[]))!=1 for key in ('Name','Version')):raise ValueError('Package identity headers missing or repeated')
            packages.append(dict(name=redact(headers['Name']),version=redact(headers['Version']),requires=[redact(x) for x in headers.get_all('Requires-Dist',[])],metadata_path='.packages/'+path,metadata_sha256=entry['sha256']))
        except (ValueError,UnicodeError):issues.append(dict(code='INVALID_METADATA',path=path))
    result=dict(run=run,lineage=lineage,manifest=checkpoints.fingerprint(checkpoints.manifest(work)),packages=packages,approved_wheels=approvals,installed_files=len(installed),issues=sorted(issues,key=lambda x:(x['path'],x['code'])),consistent=not issues,coverage='Local byte integrity and declared metadata; no advisory database, vulnerability claim or dependency resolution')
    return result
