"""Allowlist grammar: shell syntax is recognized and rejected, never evaluated."""
import re,shlex,importlib.machinery
from pathlib import Path
from .common import Denied,safe_path,SECRET
from .scanner import scan_text

def tokenize(command):
    if not isinstance(command,str) or not 1<=len(command)<=4096: raise Denied('COMMAND','Bounded command text required')
    if any(c in command for c in ';|&><`\n\r\x00') or '$(' in command or '${' in command or '%' in command: raise Denied('SHELL_SYNTAX','Pipelines, expansion, redirection and chained commands are blocked')
    try: return shlex.split(command,posix=True)
    except ValueError as e: raise Denied('COMMAND',str(e))

def evaluate(workspace,argv):
    if isinstance(argv,str): argv=tokenize(argv)
    if not isinstance(argv,list) or not 1<=len(argv)<=32 or any(not isinstance(a,str) or len(a)>1000 or any(c in a for c in '\x00\r\n') for a in argv): raise Denied('COMMAND','Invalid argument vector')
    combined=' '.join(argv)
    if SECRET.search(combined): raise Denied('SECRET','Command includes credential-shaped content')
    if any(any(c in a for c in ';|&><`') or '$(' in a for a in argv): raise Denied('SHELL_SYNTAX','Shell metacharacters refused')
    binary=argv[0].lower()
    if binary in {'pip','pip3','npm','npx','yarn','pnpm','poetry','cargo','uv','conda','gem'}: raise Denied('DEPENDENCY','Use the hash-pinned offline wheel gate; package-manager execution is blocked')
    if binary in {'env','printenv','set','setx'} or re.search(r'(?i)os\.environ|env:|\$env|\.ssh|\.aws|\.env\b',combined): raise Denied('SECRET','Environment and credential access refused')
    if binary in {'curl','wget','ssh','scp','nc','ncat','netcat','ftp','powershell','pwsh','cmd','bash','sh','sudo','runas','rm','del','rmdir','chmod'}: raise Denied('UNSAFE_BINARY','Network, shell, elevation and destructive tools are blocked')
    if binary not in {'python','python3'}: raise Denied('ALLOWLIST','Only the pinned Python execution profile is enabled')
    if len(argv)<2: raise Denied('INTERACTIVE','Interactive interpreters are disabled')
    if argv[1] in {'-c','-','-i','-I','-S'} or argv[1].startswith('-c'): raise Denied('INLINE_CODE','Interpreter switches and inline payloads are blocked')
    if argv[1]=='-m':
        if len(argv)<3 or argv[2] not in {'py_compile','unittest'}: raise Denied('MODULE','Only py_compile and unittest are enabled')
        for root in (Path(workspace),Path(workspace)/'.packages'):
            if (root/argv[2]).exists() or any((root/(argv[2]+suffix)).exists() for suffix in importlib.machinery.all_suffixes()):raise Denied('MODULE_SHADOW','Workspace files cannot replace an allowlisted standard-library module')
        for arg in argv[3:]:
            if arg.startswith('-'):
                if arg not in {'-v','-q','-b','-f','-c','-s','-p','-t','--verbose','--quiet','--failfast'}: raise Denied('FLAGS','Unsupported test flag')
                continue
            if arg=='discover': continue
            if any(x in arg for x in ('/', '\\')) or arg.endswith('.py'): safe_path(workspace,arg)
            elif not re.fullmatch(r'[A-Za-z0-9_.*-]+',arg): raise Denied('FLAGS','Unsupported module argument')
        return dict(argv=argv,entry='module',target=argv[2],arguments=argv[3:])
    p=safe_path(workspace,argv[1])
    if p.suffix.lower()!='.py' or not p.is_file(): raise Denied('SCRIPT','A workspace Python script is required')
    for arg in argv[2:]:
        if arg.startswith(('/', '\\')) or '..' in arg.replace('\\','/').split('/') or ':' in arg: raise Denied('PATH','Script arguments cannot reference outside paths')
    return dict(argv=argv,entry='script',target=argv[1],arguments=argv[2:])
