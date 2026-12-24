"""Pinned multi-file proposals applied only to independent staged copies."""
import ast,hashlib,os,re,shutil,tempfile
from pathlib import Path
from . import checkpoints,workspace,contracts
from .common import Denied,SECRET,canonical,digest,safe_path
from .scanner import scan_text

def prepare(app,run,changes):
    _,_,work=app._active(run)
    if not isinstance(changes,list) or not 1<=len(changes)<=16:raise Denied('PATCH','A patch requires 1–16 explicit file changes')
    before=workspace.snapshot(work);files=checkpoints.manifest(work);normalized=[];seen=set();total=0
    for change in changes:
        if not isinstance(change,dict) or set(change)!={'path','before_sha256','content'}:raise Denied('PATCH','Each change requires exactly path, before_sha256 and content')
        path=safe_path(work,change['path'],write=True);name=path.relative_to(work.resolve()).as_posix();identity=os.path.normcase(name)
        if identity in seen or name.split('/')[0].casefold()=='.packages':raise Denied('PATCH','Duplicate paths or dependency-store modifications are refused')
        seen.add(identity);expected=change['before_sha256'];content=change['content']
        if expected is not None and (not isinstance(expected,str) or not re.fullmatch('[0-9a-f]{64}',expected)):raise Denied('PATCH','before_sha256 must be an actual digest, or null for a new file')
        if path.exists() and not path.is_file():raise Denied('PATCH','Only individual regular files may be changed')
        actual=digest(path) if path.is_file() else None
        if actual!=expected:raise Denied('STALE_PATCH','File precondition does not match the actual current bytes: '+name)
        if content is None:
            if actual is None:raise Denied('PATCH','Cannot delete a missing file')
        else:
            if not isinstance(content,str):raise Denied('PATCH','Content must be UTF-8 text or null for deletion')
            total+=len(content.encode())
            if total>12000:raise Denied('PATCH_LIMIT','Combined new text exceeds the GPU review budget of 12000 bytes')
            if path.suffix.lower()=='.py':
                try:ast.parse(content,filename=name)
                except SyntaxError as e:raise Denied('SYNTAX','Proposed Python does not parse: '+str(e))
            if SECRET.search(content) or scan_text(name,content):raise Denied('QUARANTINED','Proposed text contains credential-shaped content or high-risk instructions')
        normalized.append(dict(path=name,before_sha256=expected,content=content))
    staging=app.directory/'staging';staging.mkdir(exist_ok=True);temp=Path(tempfile.mkdtemp(prefix='patch-',dir=staging));stage=temp/'workspace'
    try:
        # Snapshot copying includes all runtime-created directories, not only import-time selections.
        stage.mkdir()
        for name,entry in files.items():
            source=safe_path(work,name);dest=safe_path(stage,name,write=True);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,dest)
            if digest(dest)!=entry['sha256']:raise Denied('WORKSPACE_CHANGED','Workspace changed while staging patch')
            if os.name!='nt':dest.chmod(0o755 if entry['executable'] else 0o644)
        for change in normalized:
            target=safe_path(stage,change['path'],write=True)
            if change['content'] is None:target.unlink()
            else:target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(change['content'].encode())
        after=workspace.snapshot(stage);report=app._scan(stage)
        contract=contracts.enforce(app,run,after)
        if report['quarantined']:raise Denied('QUARANTINED','The resulting workspace still contains quarantined files')
        if checkpoints.manifest(work)!=files:raise Denied('WORKSPACE_CHANGED','Workspace changed during patch planning')
        proposal=dict(format='coding-sandbox-patch-v1',run=run,base=checkpoints.fingerprint(files),changes=normalized,result=checkpoints.fingerprint(checkpoints.manifest(stage)))
        if contract['active']:proposal['contract_sha256']=contract['contract_sha256']
        plan=dict(run=run,base_manifest=proposal['base'],result_manifest=proposal['result'],sha256=hashlib.sha256(canonical(proposal).encode()).hexdigest(),changes=workspace.changes(before,after),file_count=len(after))
        return temp,stage,plan,normalized
    except Exception:checkpoints.discard(app,temp);raise
