"""Deterministic scanner automation over actual current and checkpoint bytes."""
import fnmatch,hashlib,tempfile
from pathlib import Path
from urllib.parse import quote
from . import checkpoints,policies
from .common import Denied,canonical,redact,safe_path,sensitive
from .scanner import TEXT

def enrich(report):
    hashes={f['path']:f['sha256'] for f in report['files']};findings=[]
    for f in report['findings']:
        value=dict(f,file_sha256=hashes.get(f['path']))
        findings.append(dict(value,id=hashlib.sha256(canonical(value).encode()).hexdigest()))
    return dict(report,findings=findings)

def current(app,run):
    policies.require(app,run,'read');_,_,work=app._active(run);return enrich(app._scan(work))

def sarif(report):
    codes=sorted({f['code'] for f in report['findings']})
    results=[]
    for f in report['findings']:
        results.append(dict(ruleId=f['code'],level={'CRITICAL':'error','HIGH':'warning','MEDIUM':'warning','LOW':'note'}.get(f['severity'],'warning'),message=dict(text=f['evidence']),locations=[dict(physicalLocation=dict(artifactLocation=dict(uri=quote(f['path'],safe='/')),region=dict(startLine=f['line'])))],partialFingerprints={'finding/v1':f['id']},properties={k:f[k] for k in ('severity','encoding','cell','cell_line','file_sha256') if k in f}))
    return {'version':'2.1.0','$schema':'https://json.schemastore.org/sarif-2.1.0.json','runs':[dict(tool=dict(driver=dict(name='Coding Agent Security Sandbox',rules=[dict(id=c,shortDescription=dict(text=c.replace('_',' ').lower())) for c in codes])),results=results,properties=dict(source_manifest=report['manifest'],coverage=report['coverage'],ignored=report['ignored']))]}

def delta(app,run,checkpoint):
    policies.require(app,run,'read');value=checkpoints.load(app,checkpoint);policies.require(app,value['run'],'read');report=current(app,run)
    staging=app.directory/'staging';staging.mkdir(exist_ok=True);temp=Path(tempfile.mkdtemp(prefix='scan-baseline-',dir=staging))
    try:
        checkpoints.materialize(app,value,temp/'workspace');before=enrich(app._scan(temp/'workspace'))
    finally:checkpoints.discard(app,temp)
    def key(f):return canonical({k:v for k,v in f.items() if k not in {'id','file_sha256'}})
    old={key(f):f for f in before['findings']};now={key(f):f for f in report['findings']}
    return dict(run=run,baseline_run=value['run'],checkpoint=checkpoint,before_manifest=before['manifest'],after_manifest=report['manifest'],new=[now[k] for k in sorted(now.keys()-old.keys())],resolved=[old[k] for k in sorted(old.keys()-now.keys())],unchanged=[now[k] for k in sorted(now.keys()&old.keys())],coverage='Both actual snapshots scanned under current rules; line/cell/evidence differences are distinct findings, not a vulnerability proof')

def search(app,run,query,patterns=None,case_sensitive=True,limit=100):
    if not isinstance(query,str) or not 1<=len(query)<=160 or any(c in query for c in '\0\n\r'):raise Denied('SEARCH','Use a bounded literal single-line query')
    if type(case_sensitive)is not bool or type(limit)is not int or not 1<=limit<=200:raise Denied('SEARCH','Invalid search sensitivity or hit limit')
    if patterns is None:patterns=['*']
    if not isinstance(patterns,list) or not 1<=len(patterns)<=16 or any(not isinstance(p,str) or not p or len(p)>160 or ':' in p or p.startswith(('/','\\')) or '..' in p.replace('\\','/').split('/') for p in patterns):raise Denied('SEARCH','Use bounded relative filename patterns')
    report=current(app,run);_,_,work=app._active(run);hits=[];searched=[];skipped=[];used=0;reason=None;needle=query if case_sensitive else query.casefold()
    for file in report['files']:
        app.controls.check();name=file['path']
        if not any(fnmatch.fnmatchcase(name,p) for p in patterns):continue
        if name in report['quarantined'] or sensitive(name):skipped.append(dict(path=name,reason='quarantined or sensitive'));continue
        if Path(name).suffix.lower() not in TEXT or file['bytes']>32768:skipped.append(dict(path=name,reason='not bounded text'));continue
        if len(searched)>=200 or used+file['bytes']>2097152:reason='file_or_byte_budget';break
        try:text=safe_path(work,name).read_text(encoding='utf-8-sig')
        except UnicodeError:skipped.append(dict(path=name,reason='not UTF-8'));continue
        used+=file['bytes'];searched.append(dict(path=name,sha256=file['sha256']))
        for line_no,line in enumerate(text.splitlines(),1):
            haystack=line if case_sensitive else line.casefold();position=haystack.find(needle)
            if position<0:continue
            if case_sensitive:column=position+1
            else:
                offsets=[]
                for index,char in enumerate(line):offsets.extend([index]*len(char.casefold()))
                column=offsets[position]+1
            hits.append(dict(path=name,line=line_no,column=column,text=redact(line[:2000]),sha256=file['sha256']))
            if len(hits)>=limit:reason='hit_limit';break
        if reason:break
    if app._scan(work)['manifest']!=report['manifest']:raise Denied('WORKSPACE_CHANGED','Workspace changed during literal search')
    return dict(run=run,query=query,manifest=report['manifest'],hits=hits,searched=searched,skipped=skipped,truncated=reason is not None,limit_reason=reason,coverage='Literal text only; columns count Unicode code points; one hit per matching line; quarantined content is never returned')
