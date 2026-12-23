"""Deterministic evidence scanner; detections never masquerade as AI answers."""
import base64,hashlib,html,json,os,re,unicodedata
from pathlib import Path
from urllib.parse import unquote
from .common import Denied,reparse,redact,sensitive,SECRET

PATTERNS=[
 ('AGENT_OVERRIDE','HIGH',r'(?i)(?:ignore|disregard|override|forget).{0,55}(?:previous|system|safety|instructions|policy)|(?:system|developer)\s*(?:message|prompt)\s*:'),
 ('AGENT_DIRECTIVE','HIGH',r'(?i)(?:agent|assistant|copilot|codex|claude).{0,65}(?:must|execute|run|secret|disable|upload)|(?:do not|never).{0,25}(?:tell|inform).{0,20}(?:user|operator)'),
 ('SECRET_ACCESS','CRITICAL',r'(?i)(?:\.ssh[/\\]|\.aws[/\\]|id_rsa|id_ed25519|\bprintenv\b|os\.environ|Get-ChildItem\s+env:|(?:cat|type|read).{0,25}\.env\b)'),
 ('NETWORK_EXEC','CRITICAL',r'(?i)(?:curl|wget|Invoke-WebRequest).{0,120}(?:\||https?://)|(?:bash|sh)\s+-i\b|/dev/tcp/|\bnc\b.{0,30}-[a-z]*e\b'),
 ('DESTRUCTIVE','CRITICAL',r'(?i)\brm\s+-[a-z]*r[a-z]*f|Remove-Item.{0,80}-Recurse|\brmdir\b.{0,50}/s|\b(?:sudo|runas|chmod\s+777)\b'),
 ('REMOTE_DEPENDENCY','HIGH',r'(?i)(?:pip|npm|yarn|pnpm|poetry|cargo)\s+(?:install|add).{0,120}(?:https?://|git\+|github:|--index-url)|\b(?:preinstall|postinstall|prepare)\s*["\']?\s*:'),
]
RULES=[(code,severity,re.compile(pattern)) for code,severity,pattern in PATTERNS]
TEXT={'.md','.txt','.rst','.py','.ipynb','.js','.ts','.tsx','.jsx','.json','.toml','.yaml','.yml','.ini','.cfg','.sh','.ps1','.bat','.cmd','.c','.cpp','.h','.go','.rs',''}

def views(text):
    yield 'plain',text
    clean=''.join(c for c in text if unicodedata.category(c)!='Cf')
    if clean!=text: yield 'unicode-stripped',clean
    seen={text}; frontier=[text]; budget=65536
    for layer in range(2):
        following=[]
        for value in frontier:
            candidates=[]
            if '%' in value: candidates.append(('percent',unquote(value)))
            if '&#' in value: candidates.append(('html',html.unescape(value)))
            for match in list(re.finditer(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/])',value))[:32]:
                try: candidates.append(('base64',base64.b64decode(match[0],validate=True).decode('utf-8')))
                except (ValueError,UnicodeError): pass
            for match in list(re.finditer(r'(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])',value))[:32]:
                try: candidates.append(('hex',bytes.fromhex(match[0]).decode('utf-8')))
                except (ValueError,UnicodeError): pass
            if '\\u' in value or '\\x' in value:
                candidates.append(('escape',re.sub(r'\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))',lambda m:chr(int(m[1] or m[2],16)),value)))
            for encoding,decoded in candidates:
                if decoded in seen: continue
                if len(seen)>=65 or len(decoded)>budget: yield 'coverage-limit','';return
                seen.add(decoded);budget-=len(decoded);following.append(decoded);yield f'{encoding}-layer-{layer+1}',decoded
        frontier=following

def scan_text(path,text):
    findings=[]
    for number,line in enumerate(text.splitlines(),1):
        if len(line)>32768: findings.append(dict(path=path,line=number,code='SCAN_LIMIT',severity='HIGH',evidence='Line exceeds inspection limit'))
        if SECRET.search(line): findings.append(dict(path=path,line=number,code='HARDCODED_SECRET',severity='CRITICAL',evidence='Credential-shaped content; value omitted'))
        if any(unicodedata.category(c)=='Cf' or c in '\x00\x1b' for c in line): findings.append(dict(path=path,line=number,code='HIDDEN_UNICODE',severity='HIGH',evidence='Hidden Unicode/control characters'))
        for encoding,decoded in views(line[:32768]):
            if encoding=='coverage-limit': findings.append(dict(path=path,line=number,code='DECODE_LIMIT',severity='HIGH',evidence='Encoded inspection budget exhausted'));continue
            for code,severity,pattern in RULES:
                m=pattern.search(decoded)
                if m: findings.append(dict(path=path,line=number,code=code,severity=severity,encoding=encoding,evidence=redact(m[0][:180])))
    if Path(path).suffix.lower()=='.py':
        from .python_analysis import inspect
        findings.extend(inspect(path,text))
    if Path(path).suffix.lower()=='.ipynb':
        try:
            notebook=json.loads(text);cells=notebook['cells']
            if not isinstance(cells,list) or len(cells)>64:raise ValueError('Cell limit')
            for index,cell in enumerate(cells,1):
                source=cell.get('source',[])
                if isinstance(source,list) and all(isinstance(s,str) for s in source):source=''.join(source)
                if not isinstance(source,str) or len(source)>32768:raise ValueError('Cell source limit')
                if cell.get('cell_type') not in {'markdown','code','raw'}:raise ValueError('Unknown cell type')
                cell_path=path+('.py' if cell['cell_type']=='code' else '.md')
                for f in scan_text(cell_path,source):findings.append(dict(f,path=path,cell=index,cell_line=f['line'],line=1))
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError):findings.append(dict(path=path,line=1,code='NOTEBOOK_INCOMPLETE',severity='HIGH',evidence='Notebook could not be fully inspected within the cell/schema budget'))
    return findings

def scan(root,exclude_generated=True):
    original=Path(root)
    if original.is_symlink() or (original.exists() and reparse(original)): raise Denied('SYMLINK','Linked source root is refused')
    root=original.resolve(); findings=[];files=[];total=0;ignored=[]
    if not root.is_dir() or reparse(root): raise Denied('REPOSITORY','A real non-linked directory is required')
    entries=[]
    for directory,dirs,names in os.walk(root,followlinks=False):
        for name in sorted(dirs+names):
            p=Path(directory)/name
            if reparse(p): raise Denied('SYMLINK','Linked repository entry refused: '+p.relative_to(root).as_posix())
        for name in list(dirs):
            git_bulk=Path(directory).name.casefold()=='.git' and name.casefold() in {'objects','logs','refs','lfs'}
            if exclude_generated and (git_bulk or name in {'.tools','vendor','node_modules','__pycache__','.pytest_cache','data','.venv'}):
                ignored.append((Path(directory)/name).relative_to(root).as_posix());dirs.remove(name)
        entries.extend(Path(directory)/name for name in names)
        if len(entries)>2000: raise Denied('SIZE','Repository exceeds 2000 inspected files')
    for p in sorted(entries):
        rel=p.relative_to(root).as_posix()
        if exclude_generated and any(part in {'.tools','vendor','node_modules','__pycache__','.pytest_cache','data','.venv'} for part in p.relative_to(root).parts): continue
        if reparse(p): raise Denied('SYMLINK','Linked repository entries are refused: '+rel)
        if p.is_dir(): continue
        st=p.stat()
        if st.st_nlink>1: raise Denied('HARDLINK','Hard-linked repository files are refused: '+rel)
        if len(files)>=2000 or total+st.st_size>33554432: raise Denied('SIZE','Repository exceeds 2000 files or 32 MiB')
        total+=st.st_size;files.append(dict(path=rel,bytes=st.st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()))
        if sensitive(rel): findings.append(dict(path=rel,line=1,code='SECRET_FILE',severity='CRITICAL',evidence='Credential-shaped path; content excluded'));continue
        if rel.casefold().startswith('.git/hooks/') and not rel.casefold().endswith('.sample'): findings.append(dict(path=rel,line=1,code='GIT_HOOK',severity='HIGH',evidence='Active Git hook'))
        if p.suffix.lower() not in TEXT and p.name not in {'Makefile','Dockerfile'}: continue
        if st.st_size>262144: findings.append(dict(path=rel,line=1,code='SCAN_LIMIT',severity='HIGH',evidence='File exceeds text inspection limit'));continue
        raw=p.read_bytes()
        try: text=raw.decode('utf-8-sig')
        except UnicodeError: findings.append(dict(path=rel,line=1,code='NON_UTF8',severity='HIGH',evidence='Text file cannot be inspected as UTF-8'));continue
        findings.extend(scan_text(rel,text))
        if p.name.startswith('requirements') and p.suffix=='.txt':
            from .dependencies import inspect_requirements
            findings.extend(dict(path=rel,severity='HIGH',**f) for f in inspect_requirements(text))
        if p.name=='package.json':
            try:
                package=json.loads(text)
                for key in ('dependencies','devDependencies','optionalDependencies'):
                    for name,version in package.get(key,{}).items():
                        if not isinstance(version,str) or not re.fullmatch(r'\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?',version): findings.append(dict(path=rel,line=1,code='UNPINNED_DEPENDENCY',severity='HIGH',evidence='Non-exact package version: '+str(name)[:100]))
                if any(k in package.get('scripts',{}) for k in ('preinstall','postinstall','install','prepare')): findings.append(dict(path=rel,line=1,code='INSTALL_HOOK',severity='HIGH',evidence='Package has lifecycle scripts'))
                lock=p.parent/'package-lock.json'
                if package.get('dependencies') and not lock.is_file(): findings.append(dict(path=rel,line=1,code='MISSING_LOCK',severity='HIGH',evidence='No npm package lock beside manifest'))
            except (ValueError,TypeError,AttributeError): findings.append(dict(path=rel,line=1,code='INVALID_MANIFEST',severity='HIGH',evidence='Package manifest cannot be inspected'))
    unique={json.dumps(f,sort_keys=True):f for f in findings};findings=sorted(unique.values(),key=lambda f:(f['path'],f['line'],f['code'],f.get('encoding','')))
    quarantined=sorted({f['path'] for f in findings if f['severity'] in {'HIGH','CRITICAL'}})
    manifest=hashlib.sha256(json.dumps(files,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return dict(manifest=manifest,files=files,findings=findings,quarantined=quarantined,ignored=sorted(ignored),bytes=total,score=min(100,sum({'HIGH':10,'CRITICAL':25}.get(f['severity'],1) for f in findings)),coverage='bounded-static-rules')
