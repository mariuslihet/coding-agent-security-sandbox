"""Offline wheel gate. No package setup or lifecycle hooks are executed."""
import csv,hashlib,io,json,re,zipfile
from pathlib import Path
from .common import Denied,digest,safe_path,bounded_json

NAME=re.compile(r'^[a-z0-9][a-z0-9_.-]*$',re.I)
def inspect_requirements(text):
    findings=[]
    for n,line in enumerate(text.splitlines(),1):
        line=line.strip()
        if not line or line.startswith('#'): continue
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*==[A-Za-z0-9_.+!-]+(?:\s+--hash=sha256:[0-9a-f]{64})+',line): findings.append(dict(line=n,code='UNPINNED_OR_UNHASHED',evidence='Exact name==version and SHA-256 required; URLs, ranges and options refused'))
    return findings

def wheel_plan(workspace,wheel,allowlist):
    p=safe_path(workspace,wheel);rules=bounded_json(allowlist)
    if p.suffix!='.whl' or p.stat().st_size>16777216: raise Denied('DEPENDENCY','Only bounded local wheels are accepted')
    h=digest(p);entry=rules.get(p.name)
    if not isinstance(entry,dict) or set(entry)!={'sha256','name','version'} or entry['sha256']!=h: raise Denied('DEPENDENCY_HASH','Wheel is not exactly allowlisted')
    if not NAME.fullmatch(entry['name']) or not NAME.fullmatch(entry['version']): raise Denied('DEPENDENCY','Invalid pinned package identity')
    files=[];total=0
    with zipfile.ZipFile(p) as z:
        names=z.namelist()
        if len({n.casefold().replace('\\','/') for n in names})!=len(names) or len(names)>1000: raise Denied('DEPENDENCY','Duplicate, aliased or excessive wheel entries')
        for info in z.infolist():
            n=info.filename
            if info.is_dir(): continue
            safe_path(workspace,n,write=True)
            if n.lower().endswith(('.pth','.exe','.dll','.pyd','.so','.bat','.cmd','.ps1')) or '.data/' in n.lower() or ((info.external_attr>>16)&0o170000)==0o120000: raise Denied('INSTALL_SCRIPT','Native code, startup hooks, scripts and wheel redirects are refused')
            total+=info.file_size
            if total>33554432: raise Denied('DEPENDENCY','Expanded wheel exceeds bound')
            files.append(dict(path=n,sha256=hashlib.sha256(z.read(info)).hexdigest(),bytes=info.file_size))
        metadata=[n for n in names if n.endswith('.dist-info/METADATA')]
        if len(metadata)!=1: raise Denied('DEPENDENCY','One wheel metadata record required')
        text=z.read(metadata[0]).decode('utf-8')
        fields=dict(line.split(': ',1) for line in text.splitlines() if ': ' in line)
        norm=lambda s:re.sub('[-_.]+','-',s).lower()
        if norm(fields.get('Name',''))!=norm(entry['name']) or fields.get('Version')!=entry['version']: raise Denied('DEPENDENCY','Wheel metadata differs from approval')
    return dict(wheel=wheel,sha256=h,name=entry['name'],version=entry['version'],files=files,bytes=total,mode='pure-python-offline')
