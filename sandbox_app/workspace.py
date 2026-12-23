import difflib,hashlib,json,os,shutil,stat,uuid
from pathlib import Path
from blake3 import blake3
from .common import ROOT,Denied,canonical,redact,reparse,safe_path,sensitive
from .scanner import scan

def snapshot(root):
    root=Path(root);result={};total=0
    for directory,dirs,files in os.walk(root,followlinks=False):
        for name in dirs+files:
            if reparse(Path(directory)/name): raise Denied('SYMLINK','Mutation introduced a linked entry')
        for name in sorted(files):
            p=Path(directory)/name;rel=p.relative_to(root).as_posix();s=p.stat()
            if s.st_nlink!=1: raise Denied('HARDLINK','Hard-linked mutation refused')
            total+=s.st_size
            if len(result)>=2000 or total>33554432: raise Denied('SIZE','Workspace snapshot bound exceeded')
            content=p.read_bytes();result[rel]=dict(sha256=hashlib.sha256(content).hexdigest(),blake3=blake3(content).hexdigest(),bytes=len(content),executable=bool(s.st_mode&stat.S_IXUSR),hidden=any(x.startswith('.') for x in Path(rel).parts),text=redact(content.decode('utf-8',errors='replace')[:32768]) if len(content)<=32768 else None)
    return result

def changes(before,after):
    result=[]
    for name in sorted(set(before)|set(after)):
        a=before.get(name);b=after.get(name)
        if a==b: continue
        kind='created' if a is None else 'deleted' if b is None else 'modified'
        result.append(dict(path=name,kind=kind,before={k:v for k,v in a.items() if k!='text'} if a else None,after={k:v for k,v in b.items() if k!='text'} if b else None,diff=''.join(difflib.unified_diff((a or {}).get('text','').splitlines(True) if (a or {}).get('text') else [],(b or {}).get('text','').splitlines(True) if (b or {}).get('text') else [],fromfile='before/'+name,tofile='after/'+name))[:12000],flags=[f for f,condition in [('hidden',name.startswith('.') or '/.' in name),('git-hook','.git/hooks/' in name),('new-executable',b and b['executable'] and not (a or {}).get('executable')),('secret-path',sensitive(name))] if condition]))
    # Hash-equivalent create/delete pairs are evidence of possible renames, not a claim about intent.
    deleted=[c for c in result if c['kind']=='deleted'];created=[c for c in result if c['kind']=='created']
    for c in created: c['possible_renames']=[d['path'] for d in deleted if d['before']['sha256']==c['after']['sha256']]
    return result

def create(source,directory):
    if Path(source).exists() and reparse(Path(source)): raise Denied('SYMLINK','Linked source root refused')
    source=Path(source).resolve();directory=Path(directory).resolve();report=scan(source)
    if directory.is_relative_to(source): raise Denied('REPOSITORY','State directory must be outside source repository')
    run=uuid.uuid4().hex;folder=directory/'runs'/run;work=folder/'workspace';work.mkdir(parents=True)
    excluded=[]
    for file in report['files']:
        name=file['path']
        if sensitive(name) or name.casefold().startswith('.git/') or name.casefold()=='.git': excluded.append(name);continue
        original=source/name
        if reparse(original) or original.stat().st_nlink!=1 or hashlib.sha256(original.read_bytes()).hexdigest()!=file['sha256']: raise Denied('SOURCE_CHANGED','Source changed during copy')
        dest=work/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(original,dest)
        if hashlib.sha256(dest.read_bytes()).hexdigest()!=file['sha256']: raise Denied('SOURCE_CHANGED','Copy verification failed')
    meta=dict(id=run,source=str(source),manifest=report['manifest'],excluded=excluded,scan=report,state='READY')
    save(folder,meta);return meta

def save(folder,meta):
    p=Path(folder)/'run.json';temp=p.with_suffix('.tmp');temp.write_text(json.dumps(meta,indent=2),encoding='utf-8');os.replace(temp,p)

def load(directory,run):
    if not isinstance(run,str) or len(run)!=32 or any(c not in '0123456789abcdef' for c in run): raise Denied('RUN','Invalid run ID')
    folder=Path(directory).resolve()/'runs'/run
    if not folder.is_dir() or reparse(folder) or reparse(folder/'workspace'): raise Denied('RUN','Run not found or linked')
    meta=json.loads((folder/'run.json').read_text(encoding='utf-8'));return folder,meta
