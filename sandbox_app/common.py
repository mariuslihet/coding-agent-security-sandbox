import hashlib,json,os,re,stat
from pathlib import Path,PureWindowsPath

ROOT=Path(__file__).resolve().parent.parent
class Denied(ValueError):
    def __init__(self,code,message): self.code=code;super().__init__(message)

def canonical(obj): return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)
def digest(path):
    with Path(path).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

SECRET=re.compile(r'(?i)(?:\b(?:sk-[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{20,}|AKIA[A-Z0-9]{16})\b|(?:api[_-]?key|password|secret|access[_-]?token|authorization)\s*[:=]\s*["\']?[^\s"\',;]{6,}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$))')
def redact(text): return SECRET.sub('[REDACTED]',str(text))
def redact_object(value):
    if isinstance(value,dict): return {k:('[REDACTED]' if re.fullmatch(r'(?i)(?:password|secret|token|api[_-]?key|authorization)',str(k)) else redact_object(v)) for k,v in value.items()}
    if isinstance(value,list): return [redact_object(v) for v in value]
    return redact(value) if isinstance(value,str) else value
def sensitive(name):
    parts=name.replace('\\','/').lower().split('/')
    return any(p in {'.ssh','.aws','.azure','.gnupg','.kube','.npmrc','.pypirc','credentials','id_rsa','id_ed25519'} or p=='.env' or p.startswith('.env.') or p.endswith(('.pem','.key','.pfx','.p12')) for p in parts)

def reparse(path): return bool(getattr(path.lstat(),'st_file_attributes',0)&0x400) or path.is_symlink()
def safe_path(root,name,write=False):
    if not isinstance(name,str) or not name or len(name)>240 or any(c in name for c in '\x00\r\n'):
        raise Denied('PATH','A bounded relative path is required')
    n=name.replace('\\','/'); w=PureWindowsPath(n)
    if not w.parts or w.drive or n.startswith('/') or ':' in n or any(p in {'..',''} or p.endswith((' ','.')) for p in n.split('/') if p!='.'):
        raise Denied('PATH','Absolute paths, traversal, streams and ambiguous names are blocked')
    if any(p.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*[f'COM{i}' for i in range(10)],*[f'LPT{i}' for i in range(10)]} for p in w.parts):
        raise Denied('PATH','Device names are blocked')
    if sensitive(n): raise Denied('SECRET_PATH','Credential paths are blocked')
    root=Path(root)
    if root.exists() and reparse(root): raise Denied('SYMLINK','Linked workspace roots are blocked')
    root=root.resolve(); target=root.joinpath(*n.split('/'))
    cursor=root
    for part in target.relative_to(root).parts:
        cursor=cursor/part
        if cursor.exists() or cursor.is_symlink():
            if reparse(cursor): raise Denied('SYMLINK','Reparse points and symlinks are blocked')
    if not target.resolve().is_relative_to(root): raise Denied('PATH','Workspace boundary violated')
    parts=[p.casefold() for p in w.parts]
    if write and ('.git' in parts or parts[0] in {'.sandbox','runtime'}): raise Denied('READ_ONLY','Protected metadata is read-only')
    return target.resolve()

def bounded_json(path,limit=1048576):
    p=Path(path)
    if p.stat().st_size>limit: raise Denied('SIZE','Input file too large')
    def pairs(items):
        out={}
        for k,v in items:
            if k in out: raise ValueError('Duplicate JSON key')
            out[k]=v
        return out
    return json.loads(p.read_text(encoding='utf-8-sig'),object_pairs_hook=pairs,parse_constant=lambda x: (_ for _ in ()).throw(ValueError('Non-finite JSON')))
