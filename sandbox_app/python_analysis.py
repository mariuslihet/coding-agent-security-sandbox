"""Bounded syntactic inspection. Parses source without importing or executing it."""
import ast,os
from pathlib import Path,PureWindowsPath
from .common import Denied,digest,safe_path,sensitive

def tree_for(text):
    tree=ast.parse(text)
    if sum(1 for _ in ast.walk(tree))>30000:raise ValueError('Python AST node budget exceeded')
    return tree

def aliases(tree):
    names={}
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for entry in node.names:names[entry.asname or entry.name.split('.')[0]]=entry.name if entry.asname else entry.name.split('.')[0]
        elif isinstance(node,ast.ImportFrom) and node.level==0:
            for entry in node.names:names[entry.asname or entry.name]=(node.module+'.' if node.module else '')+entry.name
    return names

def qualified(node,names,depth=0):
    if depth>=64:return '__analysis_depth_limit__'
    if isinstance(node,ast.Name):return names.get(node.id,node.id)
    if isinstance(node,ast.Attribute):
        prefix=qualified(node.value,names,depth+1)
        return prefix+'.'+node.attr if prefix else ''
    return ''

def literal_path(node,names):
    if isinstance(node,ast.Constant) and isinstance(node.value,str):return node.value
    if isinstance(node,ast.Call) and qualified(node.func,names) in {'Path','pathlib.Path','PurePath','pathlib.PurePath'} and len(node.args)==1:return literal_path(node.args[0],names)
    if isinstance(node,ast.BinOp) and isinstance(node.op,ast.Div):
        left=literal_path(node.left,names);right=literal_path(node.right,names)
        if left is not None and right is not None:return left.rstrip('/\\')+'/'+right
    return None

def inspect(path,text):
    findings=[]
    try:tree=tree_for(text)
    except (SyntaxError,ValueError,RecursionError) as e:
        return [dict(path=path,line=getattr(e,'lineno',1) or 1,code='PYTHON_SYNTAX_OR_LIMIT',severity='HIGH',evidence='Python could not be completely parsed under the AST budget')]
    names=aliases(tree)
    def add(node,code,evidence,severity='HIGH'):
        findings.append(dict(path=path,line=node.lineno,code=code,severity=severity,evidence=evidence,encoding='python-ast'))
    for node in ast.walk(tree):
        if isinstance(node,ast.ImportFrom) and any(n.name=='*' for n in node.names):add(node,'PY_WILDCARD_IMPORT','Wildcard import obscures callable origins')
        if isinstance(node,(ast.Name,ast.Attribute)) and qualified(node,names)=='os.environ':add(node,'PY_ENVIRONMENT','Environment mapping access')
        if not isinstance(node,ast.Call):continue
        name=qualified(node.func,names)
        if '__analysis_depth_limit__' in name:add(node,'PY_ANALYSIS_LIMIT','Callable attribute chain exceeds the resolution budget')
        if name in {'eval','exec','compile','builtins.eval','builtins.exec','builtins.compile'}:add(node,'PY_DYNAMIC_EXEC','Dynamic code evaluation: '+name)
        if name.startswith('subprocess.') or name in {'os.system','os.popen','asyncio.create_subprocess_exec','asyncio.create_subprocess_shell'} or name.startswith(('os.spawn','os.exec')):add(node,'PY_PROCESS','Process or shell invocation: '+name,'CRITICAL')
        if name in {'os.getenv','os.putenv','os.unsetenv'}:add(node,'PY_ENVIRONMENT','Environment access: '+name)
        if name.startswith(('socket.','requests.','urllib.request.','urllib3.','http.client.','httpx.','ftplib.','paramiko.','telnetlib.')):add(node,'PY_NETWORK','Network-capable call: '+name,'CRITICAL')
        if name in {'pickle.load','pickle.loads','marshal.load','marshal.loads','shelve.open'}:add(node,'PY_DESERIALIZATION','Executable deserialization: '+name)
        if name=='yaml.load' and not any(k.arg=='Loader' and qualified(k.value,names) in {'yaml.SafeLoader','yaml.CSafeLoader'} for k in node.keywords):add(node,'PY_DESERIALIZATION','YAML load without an explicit safe loader')
        if name.startswith('ctypes.') and name.split('.')[-1] in {'CDLL','WinDLL','PyDLL','LoadLibrary'}:add(node,'PY_NATIVE_LOAD','Native library loading: '+name)
        if name in {'importlib.import_module','__import__','builtins.__import__'}:
            if not node.args or not isinstance(node.args[0],ast.Constant) or not isinstance(node.args[0].value,str):add(node,'PY_DYNAMIC_IMPORT','Nonliteral dynamic import cannot be statically resolved')
        value=None
        if name in {'open','io.open','os.open','builtins.open'} and node.args:value=literal_path(node.args[0],names)
        elif isinstance(node.func,ast.Attribute) and node.func.attr in {'read_text','read_bytes','write_text','write_bytes','open','unlink','rmdir','mkdir','touch'}:value=literal_path(node.func.value,names)
        if value is not None:
            value=value.replace('\\','/')
            if sensitive(value):add(node,'PY_SECRET_PATH','Credential-shaped file access','CRITICAL')
            elif PureWindowsPath(value).drive or value.startswith('/') or '..' in value.split('/'):add(node,'PY_OUTSIDE_PATH','Literal file access outside the workspace','CRITICAL')
    return findings

def import_graph(app,run,entry=None):
    _,_,work=app._active(run);report=app._scan(work);python=[f['path'] for f in report['files'] if f['path'].lower().endswith('.py')]
    if len(python)>200:raise Denied('GRAPH_LIMIT','At most 200 Python files may be traced')
    modules={};nodes=[];trees={};errors=[];bytes_parsed=0
    for path in python:
        p=safe_path(work,path)
        if p.stat().st_size>131072:errors.append(dict(path=path,reason='File exceeds import parsing bound'));continue
        bytes_parsed+=p.stat().st_size
        if bytes_parsed>1048576:raise Denied('GRAPH_LIMIT','Combined Python source exceeds the 1 MiB import graph budget')
        relative=path.removeprefix('.packages/')
        parts=Path(relative).with_suffix('').parts;module='.'.join(parts[:-1] if parts[-1]=='__init__' else parts)
        if module in modules:errors.append(dict(path=path,reason='Ambiguous local module identity: '+module))
        modules[module]=path
        try:trees[path]=tree_for(p.read_text(encoding='utf-8-sig'))
        except (SyntaxError,UnicodeError,ValueError,RecursionError):errors.append(dict(path=path,reason='Source could not be parsed'));continue
        nodes.append(dict(path=path,module=module,sha256=digest(p),quarantined=path in report['quarantined']))
    edges=[];external=[]
    def resolve(name):return modules.get(name)
    for path,tree in trees.items():
        parts=list(Path(path.removeprefix('.packages/')).with_suffix('').parts);package=parts[:-1]
        for node in ast.walk(tree):
            targets=[]
            if isinstance(node,ast.Import):targets=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom):
                if node.level:
                    if node.level>len(package):errors.append(dict(path=path,line=node.lineno,reason='Relative import escapes the known package'));continue
                    base=package[:len(package)-node.level+1]+(node.module.split('.') if node.module else [])
                else:base=node.module.split('.') if node.module else []
                targets=['.'.join(base)] + ['.'.join(base+[a.name]) for a in node.names if a.name!='*']
            else:continue
            matched=False
            for target in targets:
                # Importing a dotted module also executes the local package initializers.
                local=[]
                for count in range(1,len(target.split('.'))+1):
                    found=resolve('.'.join(target.split('.')[:count]))
                    if found:local.append(found)
                if local:
                    matched=True
                    for found in local:edges.append(dict(source=path,target=found,line=node.lineno,module=target))
            if not matched:external.append(dict(source=path,line=node.lineno,module=' | '.join(targets),resolution='not resolved to local source; not a claim of installation'))
            if len(edges)+len(external)>5000:raise Denied('GRAPH_LIMIT','Import graph exceeds 5000 reported relationships')
    edges=sorted({(e['source'],e['target'],e['line'],e['module']):e for e in edges}.values(),key=lambda e:(e['source'],e['line'],e['target'],e['module']))
    if entry is not None:
        p=safe_path(work,entry);entry=p.relative_to(work).as_posix()
        if entry not in trees:raise Denied('GRAPH_ENTRY','Entry must be a parsed local Python source file')
        reachable={entry};frontier=[entry]
        while frontier:
            current=frontier.pop()
            for edge in edges:
                if edge['source']==current and edge['target'] not in reachable:reachable.add(edge['target']);frontier.append(edge['target'])
    else:reachable=set(trees)
    # Iterative graph traversal reports cycle-closing edges without recursion depth risks.
    cyclic=[]
    adjacency={p:set() for p in trees}
    for e in edges:adjacency[e['source']].add(e['target'])
    for source in sorted(adjacency):
        seen=set();frontier=list(adjacency[source])
        while frontier:
            p=frontier.pop()
            if p==source:cyclic.append(source);break
            if p not in seen:seen.add(p);frontier.extend(adjacency.get(p,()))
    return dict(run=run,entry=entry,manifest=report['manifest'],nodes=nodes,edges=edges,unresolved=external,errors=errors,reachable=sorted(reachable),cycle_nodes=cyclic,coverage='static imports only; runtime imports, reassignment, sys.path mutation and condition truth are not evaluated')
