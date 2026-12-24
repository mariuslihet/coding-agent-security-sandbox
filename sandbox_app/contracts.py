"""Inherited file invariants derived from actual workspace bytes, never model claims."""
import fnmatch,hashlib
from . import checkpoints,policies,workspace
from .common import Denied,canonical,safe_path

DEFAULT=dict(protected_paths=[],forbidden_paths=[],max_files=2000,max_bytes=33554432)


def get(app,run,override=None):
    app.ledger.verify();events=app.ledger.events();workspace.load(app.directory,run)
    changes=[e['payload']['data'] for e in events if e['payload']['kind']=='workspace_contract_set']
    if not changes and override is None:return dict(run=run,revision=0,active=False,own=None,effective=None,sha256=None)
    ancestors=policies.lineage(app,run,events);settings={};revisions={}
    for data in changes:
        source=data['run']
        if source not in ancestors:continue
        if data['revision']!=revisions.get(source,0)+1:raise Denied('CONTRACT_LEDGER','Contract revision sequence is invalid')
        settings[source]=dict(rules=data['rules'],pins=data['pins']);revisions[source]=data['revision']
    if override is not None:settings[run]=override;revisions[run]=revisions.get(run,0)+1
    if not settings:return dict(run=run,revision=0,active=False,own=None,effective=None,sha256=None)
    effective=dict(pins=[],forbidden_paths=[],max_files=2000,max_bytes=33554432);pins={}
    for source in ancestors:
        if source not in settings:continue
        value=settings[source]
        for pin in value['pins']:
            key=pin['path'].casefold()
            if key in pins and pins[key]['sha256']!=pin['sha256']:raise Denied('CONTRACT_CONFLICT','Ancestor contracts disagree on protected file bytes')
            pins[key]=pin
        effective['forbidden_paths']=sorted(set(effective['forbidden_paths'])|set(value['rules']['forbidden_paths']))
        for key in ('max_files','max_bytes'):effective[key]=min(effective[key],value['rules'][key])
    effective['pins']=[pins[k] for k in sorted(pins)]
    body=dict(run=run,revision=revisions.get(run,0),active=True,own=settings.get(run),effective=effective,ancestors=ancestors,revisions=revisions)
    return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest())


def observe(contract,files):
    if not contract['active']:return dict(active=False,passed=True,contract_sha256=None,violations=[],violation_count=0)
    rules=contract['effective'];by_name={p.casefold():(p,v) for p,v in files.items()};violations=[]
    for pin in rules['pins']:
        actual=by_name.get(pin['path'].casefold())
        if actual is None or actual[1]['sha256']!=pin['sha256']:violations.append(dict(code='PROTECTED_FILE',path=pin['path'],expected_sha256=pin['sha256'],actual_sha256=actual[1]['sha256'] if actual else None))
    for name in sorted(files):
        if any(fnmatch.fnmatchcase(name.casefold(),pattern.casefold()) for pattern in rules['forbidden_paths']):violations.append(dict(code='FORBIDDEN_FILE',path=name))
    total=sum(f['bytes'] for f in files.values())
    if len(files)>rules['max_files']:violations.append(dict(code='FILE_COUNT',actual=len(files),maximum=rules['max_files']))
    if total>rules['max_bytes']:violations.append(dict(code='BYTE_COUNT',actual=total,maximum=rules['max_bytes']))
    return dict(active=True,passed=not violations,contract_sha256=contract['sha256'],files=len(files),bytes=total,violations=violations[:64],violation_count=len(violations),omitted=max(0,len(violations)-64),coverage='Actual file hashes/counts, not an ACL, disk quota or proof of program behavior')


def enforce(app,run,files):
    result=observe(get(app,run),files)
    if not result['passed']:raise Denied('CONTRACT','Actual or proposed files violate inherited workspace invariants: '+', '.join(sorted({v['code'] for v in result['violations']})))
    return result


def active_check(app,run,folder,meta,work):
    contract=get(app,run)
    if not contract['active']:return
    result=observe(contract,checkpoints.manifest(work))
    if not result['passed']:
        meta['state']='CONTAINED';workspace.save(folder,meta);app.ledger.append('workspace_contract_violation',dict(run=run,phase='before_operation',observation=result))
        raise Denied('CONTRACT','Workspace violates actual inherited file invariants and is contained; inspect the contract report')


def edit(app,run,name,raw):
    contract=get(app,run)
    if not contract['active']:return
    if any(p['path'].casefold()==name.casefold() for p in contract['effective']['pins']):raise Denied('CONTRACT','Broker writes cannot replace a protected file')
    _,_,work=app._active(run);files=checkpoints.manifest(work)
    if raw is None:files.pop(name,None)
    else:files[name]=dict(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw))
    enforce(app,run,files)


def set_contract(app,run,rules,expected_revision):
    policies.require(app,run,'read');folder,meta=workspace.load(app.directory,run);work=folder/'workspace'
    if type(expected_revision)is not int or expected_revision<0:raise Denied('CONTRACT_REVISION','An explicit nonnegative expected revision is required')
    current=get(app,run)
    if current['revision']!=expected_revision:raise Denied('STALE_CONTRACT','Contract revision changed; inspect it again')
    if not isinstance(rules,dict) or set(rules)!=set(DEFAULT):raise Denied('CONTRACT_RULES','Specify protected_paths, forbidden_paths, max_files and max_bytes')
    if type(rules['max_files'])is not int or not 1<=rules['max_files']<=2000 or type(rules['max_bytes'])is not int or not 1<=rules['max_bytes']<=33554432:raise Denied('CONTRACT_RULES','Contract limits can only tighten the fixed workspace bounds')
    protected=rules['protected_paths'];forbidden=rules['forbidden_paths']
    if not isinstance(protected,list) or len(protected)>32 or any(not isinstance(p,str) for p in protected):raise Denied('CONTRACT_RULES','Choose at most 32 existing regular files to protect')
    if not isinstance(forbidden,list) or len(forbidden)>16 or any(not isinstance(p,str) or not p or len(p)>160 or '\\' in p or ':' in p or p.startswith('/') or '..' in p.split('/') for p in forbidden):raise Denied('CONTRACT_RULES','Use at most sixteen bounded relative forbidden file globs')
    files=checkpoints.manifest(work);pins=[];seen=set()
    for path in protected:
        name=safe_path(work,path).relative_to(work).as_posix();entry=files.get(name)
        if entry is None or name.casefold() in seen:raise Denied('CONTRACT_RULES','Protected paths must identify distinct existing regular files')
        seen.add(name.casefold());pins.append(dict(path=name,sha256=entry['sha256'],bytes=entry['bytes']))
    normalized=dict(protected_paths=sorted(p['path'] for p in pins),forbidden_paths=sorted(set(forbidden)),max_files=rules['max_files'],max_bytes=rules['max_bytes'])
    proposed=get(app,run,override=dict(rules=normalized,pins=pins));observed=observe(proposed,files)
    if not observed['passed']:raise Denied('CONTRACT_BASELINE','Current bytes do not satisfy the proposed/inherited contract')
    receipt=app.ledger.append('workspace_contract_set',dict(run=run,revision=expected_revision+1,rules=normalized,pins=pins))
    return dict(get(app,run),receipt=receipt)
