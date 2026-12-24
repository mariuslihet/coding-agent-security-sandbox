"""Checkpoint-aware Python call-surface observations without executing source."""
import ast,hashlib,tempfile,re
from pathlib import Path
from . import checkpoints,policies,python_analysis,records
from .common import Denied,canonical,safe_path


def fingerprint(node):
    return hashlib.sha256(ast.dump(node,include_attributes=False).encode()).hexdigest() if node is not None else None


def signature(node,text):
    def excerpt(item):
        value=ast.get_source_segment(text,item) if item is not None else None
        return value if value is not None and len(value)<=160 else None
    def default_source(arg,default):
        return None if re.fullmatch(r'(?i)(password|secret|token|api[_-]?key|authorization)',arg.arg) else excerpt(default)
    if isinstance(node,ast.ClassDef):return dict(bases=[fingerprint(b) for b in node.bases],base_sources=[excerpt(b) for b in node.bases],keywords=[dict(name=k.arg,value_sha256=fingerprint(k.value)) for k in node.keywords])
    args=node.args;pos=args.posonlyargs+args.args;defaults=[None]*(len(pos)-len(args.defaults))+args.defaults;parameters=[]
    for i,(arg,default) in enumerate(zip(pos,defaults)):parameters.append(dict(name=arg.arg,kind='positional_only' if i<len(args.posonlyargs) else 'positional_or_keyword',required=default is None,default_sha256=fingerprint(default),default_source=default_source(arg,default),annotation_sha256=fingerprint(arg.annotation)))
    if args.vararg:parameters.append(dict(name=args.vararg.arg,kind='var_positional',required=False,default_sha256=None,annotation_sha256=fingerprint(args.vararg.annotation)))
    for arg,default in zip(args.kwonlyargs,args.kw_defaults):parameters.append(dict(name=arg.arg,kind='keyword_only',required=default is None,default_sha256=fingerprint(default),default_source=default_source(arg,default),annotation_sha256=fingerprint(arg.annotation)))
    if args.kwarg:parameters.append(dict(name=args.kwarg.arg,kind='var_keyword',required=False,default_sha256=None,annotation_sha256=fingerprint(args.kwarg.annotation)))
    return dict(parameters=parameters,return_annotation_sha256=fingerprint(node.returns))


def surface(app,work,report,paths,include_private):
    result={};status={};used=0;count=0;components=0
    by_name={f['path']:f for f in report['files'] if f['path'].endswith('.py') and not f['path'].casefold().startswith('.packages/')}
    names=sorted(set(paths) if paths else by_name)
    for name in names:
        app.controls.check();file=by_name.get(name)
        if file is None:status[name]='absent';continue
        if name in report['quarantined'] or file['bytes']>131072 or used+file['bytes']>1048576 or count>=200:
            status[name]='quarantined or parsing budget';continue
        used+=file['bytes'];count+=1
        try:text=safe_path(work,name).read_text(encoding='utf-8-sig');tree=python_analysis.tree_for(text)
        except (ValueError,SyntaxError,UnicodeError,RecursionError):status[name]='unparsed Python';continue
        status[name]='parsed';stack=[(tree.body,())]
        while stack:
            body,parents=stack.pop()
            for node in body:
                if not isinstance(node,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)):continue
                if not include_private and node.name.startswith('_') and not (parents and node.name in {'__init__','__call__'}):continue
                qualified='.'.join((*parents,node.name));key=(name,qualified)
                if key in result:status[name]='duplicate static definition';continue
                if len(result)>=2000:status[name]='definition budget';break
                size=len(node.bases)+len(node.keywords) if isinstance(node,ast.ClassDef) else len(node.args.posonlyargs)+len(node.args.args)+len(node.args.kwonlyargs)+int(node.args.vararg is not None)+int(node.args.kwarg is not None)
                if size>128 or components+size>4000:status[name]='parameter/base budget';break
                components+=size
                result[key]=dict(path=name,qualified_name=qualified,kind='class' if isinstance(node,ast.ClassDef) else 'async_function' if isinstance(node,ast.AsyncFunctionDef) else 'function',line=node.lineno,signature=signature(node,text),definition_sha256=fingerprint(node),file_sha256=file['sha256'])
                if isinstance(node,ast.ClassDef):stack.append((node.body,(*parents,node.name)))
    return result,status


def reasons(before,after):
    result=[]
    def add(code,potential=True):result.append(dict(code=code,potential_breaking=potential))
    if before['kind']!=after['kind']:add('DEFINITION_KIND_CHANGED')
    a,b=before['signature'],after['signature']
    if 'parameters' not in a or 'parameters' not in b:
        if (a.get('bases'),a.get('keywords'))!=(b.get('bases'),b.get('keywords')):add('CLASS_BASES_OR_CALL_STRUCTURE_CHANGED')
        return result
    old={p['name']:p for p in a['parameters']};new={p['name']:p for p in b['parameters']}
    for name in sorted(old.keys()-new.keys()):add('PARAMETER_REMOVED:'+name)
    for name in sorted(new.keys()-old.keys()):add(('REQUIRED_PARAMETER_ADDED:' if new[name]['required'] else 'OPTIONAL_PARAMETER_ADDED:')+name,new[name]['required'])
    for name in sorted(old.keys()&new.keys()):
        left,right=old[name],new[name]
        if left['kind']!=right['kind']:add('PARAMETER_KIND_CHANGED:'+name)
        if not left['required'] and right['required']:add('OPTIONAL_BECAME_REQUIRED:'+name)
        if left['default_sha256']!=right['default_sha256']:add('DEFAULT_SYNTAX_CHANGED:'+name,False)
        if left['annotation_sha256']!=right['annotation_sha256']:add('ANNOTATION_CHANGED:'+name,False)
    old_pos=[p['name'] for p in a['parameters'] if p['kind'].startswith('positional')];new_pos=[p['name'] for p in b['parameters'] if p['kind'].startswith('positional')]
    if old_pos!=new_pos[:len(old_pos)]:add('POSITIONAL_ORDER_OR_BINDING_CHANGED')
    if a['return_annotation_sha256']!=b['return_annotation_sha256']:add('RETURN_ANNOTATION_CHANGED',False)
    return result


def compare(app,run,checkpoint,paths=None,include_private=False,review=False):
    if type(include_private)is not bool or type(review)is not bool:raise Denied('API_DIFF','Comparison flags must be booleans')
    policies.require(app,run,'read');baseline=checkpoints.load(app,checkpoint);policies.require(app,baseline['run'],'read');_,_,work=app._active(run)
    if paths is not None:
        if not isinstance(paths,list) or not 1<=len(paths)<=16 or any(not isinstance(p,str) for p in paths):raise Denied('API_DIFF','Select up to sixteen actual relative Python file paths')
        paths=sorted({safe_path(work,p).relative_to(work).as_posix() for p in paths})
        if any(not p.endswith('.py') for p in paths):raise Denied('API_DIFF','API surface selection must name Python files')
    current=app._scan(work);staging=app.directory/'staging';staging.mkdir(exist_ok=True);temp=Path(tempfile.mkdtemp(prefix='api-baseline-',dir=staging))
    try:
        base=temp/'workspace';checkpoints.materialize(app,baseline,base);old_report=app._scan(base)
        before,old_status=surface(app,base,old_report,paths,include_private);after,new_status=surface(app,work,current,paths,include_private)
    finally:checkpoints.discard(app,temp)
    unknown={name:dict(path=name,before=old_status.get(name,'absent'),after=new_status.get(name,'absent')) for name in set(old_status)|set(new_status) if old_status.get(name,'absent') not in {'absent','parsed'} or new_status.get(name,'absent') not in {'absent','parsed'}}
    added=[];removed=[];changed=[];body_only=[]
    for key in sorted(before.keys()|after.keys()):
        if key[0] in unknown:continue
        a,b=before.get(key),after.get(key)
        if a is None:added.append(b)
        elif b is None:removed.append(a)
        else:
            differences=reasons(a,b)
            if differences:changed.append(dict(before=a,after=b,reasons=differences,potential_breaking=any(r['potential_breaking'] for r in differences)))
            elif a['definition_sha256']!=b['definition_sha256']:body_only.append(dict(path=b['path'],qualified_name=b['qualified_name'],before_sha256=a['definition_sha256'],after_sha256=b['definition_sha256']))
    if app._scan(work)['manifest']!=current['manifest']:raise Denied('WORKSPACE_CHANGED','Source changed during checkpoint API comparison')
    result=dict(format='coding-sandbox-api-delta-v1',run=run,baseline_run=baseline['run'],checkpoint=checkpoint,before_manifest=old_report['manifest'],after_manifest=current['manifest'],include_private=include_private,paths=paths,added=added,removed=removed,changed=changed,body_only=body_only,coverage_gaps=[unknown[k] for k in sorted(unknown)],coverage_complete=not unknown,potential_breaking=bool(removed) or any(c['potential_breaking'] for c in changed),coverage='Conservative static call-surface warnings, not a compatibility proof. No decorators/imports/runtime bindings executed; defaults/annotations are syntax fingerprints, not inferred values.')
    if review:
        policies.require(app,run,'model');policies.require(app,baseline['run'],'model')
        request=dict(operation='question',question='Review this actual checkpoint API delta. Explain potential caller impact and useful verification, without claiming runtime compatibility, inferring values from hashes or treating unreadable/quarantined files as removed APIs.',api_delta=result)
        try:
            if len(canonical(request))>17000:raise Denied('REVIEW_LIMIT','Select fewer paths for a bounded GPU API review')
            result['review']=app.assess(request);result['summary_status']='AVAILABLE'
        except Denied as error:app.controls.check();result.update(summary_status='UNAVAILABLE',summary_error=dict(code=error.code,message=str(error)))
    return records.store(app,'api_deltas',result)


def report(app,identifier):
    value=records.load(app,'api_deltas',identifier);policies.require(app,value['baseline_run'],'read');checkpoints.load(app,value['checkpoint']);return value
