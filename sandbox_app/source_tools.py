"""Bounded source navigation and unittest planning; never imports repository code."""
import ast,hashlib,re
from pathlib import Path
from . import checkpoints,guard,policies,python_analysis,contracts
from .common import Denied,canonical,digest,redact,safe_path,sensitive
from .scanner import TEXT


def sources(app,run):
    policies.require(app,run,'read');_,_,work=app._active(run);report=app._scan(work)
    parsed={};skipped=[];used=0
    for file in report['files']:
        app.controls.check();name=file['path']
        if not name.lower().endswith('.py'):continue
        if name in report['quarantined'] or sensitive(name) or name.casefold().startswith('.packages/'):
            skipped.append(dict(path=name,reason='quarantined, sensitive or dependency source'));continue
        if file['bytes']>131072 or used+file['bytes']>1048576 or len(parsed)>=200:
            skipped.append(dict(path=name,reason='source parsing budget'));continue
        text=safe_path(work,name).read_text(encoding='utf-8-sig');used+=file['bytes']
        try:tree=python_analysis.tree_for(text)
        except (SyntaxError,ValueError,RecursionError):skipped.append(dict(path=name,reason='unparsed Python'));continue
        parsed[name]=dict(tree=tree,text=text,sha256=file['sha256'])
    return work,report,parsed,skipped


def unchanged(app,work,manifest):
    if app._scan(work)['manifest']!=manifest:raise Denied('WORKSPACE_CHANGED','Source changed during inspection')


def symbols(app,run):
    work,report,parsed,skipped=sources(app,run);items=[];truncated=False
    for path,source in parsed.items():
        stack=[(source['tree'],())]
        while stack:
            node,parents=stack.pop()
            if isinstance(node,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)):
                if len(items)>=2000:truncated=True;break
                qual='.'.join((*parents,node.name));kind='class' if isinstance(node,ast.ClassDef) else 'async_function' if isinstance(node,ast.AsyncFunctionDef) else 'function'
                args=None if kind=='class' else [a.arg for a in node.args.posonlyargs+node.args.args+node.args.kwonlyargs]
                entry=dict(path=path,name=node.name,qualified_name=qual,kind=kind,line=min([node.lineno]+[d.lineno for d in node.decorator_list]),end_line=node.end_lineno,arguments=args,sha256=source['sha256'])
                items.append(dict(entry,id=hashlib.sha256(canonical(entry).encode()).hexdigest()))
                parents=(*parents,node.name)
            stack.extend((child,parents) for child in reversed(list(ast.iter_child_nodes(node))))
    unchanged(app,work,report['manifest'])
    return dict(run=run,manifest=report['manifest'],symbols=items,parsed_files=len(parsed),skipped=skipped,truncated=truncated,coverage='Bounded Python definitions, including nested and async definitions; no imports or decorators executed')


def read_range(app,run,path,start=1,end=None,expected_sha256=None):
    policies.require(app,run,'read');_,_,work=app._active(run);report=app._scan(work);target=safe_path(work,path);name=target.relative_to(work).as_posix()
    if name in report['quarantined']:raise Denied('QUARANTINED','Quarantined source cannot enter context')
    file=next((f for f in report['files'] if f['path']==name),None)
    if Path(name).suffix.lower() not in TEXT:raise Denied('RANGE_LIMIT','Only inspected UTF-8 text formats may enter source context')
    if file is None or file['bytes']>262144:raise Denied('RANGE_LIMIT','Select an inspected UTF-8 file up to 256 KiB')
    if expected_sha256 is not None and file['sha256']!=expected_sha256:raise Denied('STALE_SOURCE','Selected source digest is no longer current')
    if type(start)is not int or start<1 or (end is not None and type(end)is not int):raise Denied('RANGE','Use positive integer line bounds')
    lines=target.read_text(encoding='utf-8-sig').splitlines(keepends=True)
    if not lines and start==1 and end is None:
        unchanged(app,work,report['manifest'])
        return dict(run=run,path=name,start_line=None,end_line=None,total_lines=0,sha256=file['sha256'],manifest=report['manifest'],text='',complete_file=True)
    end=min(start+119,len(lines)) if end is None else end
    if start>len(lines) or end<start or end>len(lines) or end-start>=120:raise Denied('RANGE','Select at most 120 existing lines')
    text=''.join(lines[start-1:end])
    if len(text)>8000:raise Denied('RANGE_LIMIT','Selected lines exceed 8000 characters; narrow the range')
    unchanged(app,work,report['manifest'])
    return dict(run=run,path=name,start_line=start,end_line=end,total_lines=len(lines),sha256=file['sha256'],manifest=report['manifest'],text=redact(text),complete_file=start==1 and end==len(lines))


def symbol(app,run,identifier):
    index=symbols(app,run);found=[s for s in index['symbols'] if s['id']==identifier]
    if len(found)!=1:raise Denied('STALE_SYMBOL','Symbol ID does not match the current bounded index')
    item=found[0];result=read_range(app,run,item['path'],item['line'],min(item['end_line'],item['line']+119),item['sha256'])
    return dict(result,symbol=item,truncated=item['end_line']>result['end_line'])


def context(app,run,question,paths=None):
    if not isinstance(question,str) or not 1<=len(question)<=4000:raise Denied('QUESTION','Question must contain 1–4000 characters')
    if paths is None:paths=[]
    if not isinstance(paths,list) or len(paths)>4 or any(not isinstance(p,str) for p in paths):raise Denied('CONTEXT','Select up to four explicit source paths')
    work,report,parsed,skipped=sources(app,run);selected=[];seen=set();remaining=8000
    tokens={t.casefold() for t in re.findall(r'[^\W\d]\w{2,}',question)}
    for path in paths:
        target=safe_path(work,path);name=target.relative_to(work).as_posix()
        if name in seen:raise Denied('CONTEXT','Duplicate context paths')
        if name in parsed:
            lines=parsed[name]['text'].splitlines()
            scores=[len(tokens&{t.casefold() for t in re.findall(r'[^\W\d]\w{2,}',line)}) for line in lines]
            offset=max(range(len(scores)),key=lambda i:(scores[i],-i)) if scores else 0
            start=max(1,offset-7);end=min(len(lines),start+59);item=read_range(app,run,name,start,end if lines else None)
        else:item=read_range(app,run,name,1)
        text=item['text']
        if len(text)>remaining:raise Denied('CONTEXT_LIMIT','Explicit context exceeds 8000 characters')
        selected.append(dict(item,selection='explicit',score=None));seen.add(name);remaining-=len(text)
    ranked=[]
    for path,source in parsed.items():
        if path in seen:continue
        lines=source['text'].splitlines(keepends=True);scores=[]
        for i,line in enumerate(lines):
            terms={t.casefold() for t in re.findall(r'[^\W\d]\w{2,}',line)}
            score=len(tokens&terms)
            if score:scores.append((score,i))
        if scores:
            score,offset=max(scores,key=lambda x:(x[0],-x[1]));path_score=sum(t in path.casefold() for t in tokens)
            ranked.append((score+path_score,path,offset,lines,source))
    for score,path,offset,lines,source in sorted(ranked,key=lambda x:(-x[0],x[1])):
        if len(selected)>=6 or remaining<256:break
        start=max(0,offset-8);end=min(len(lines),start+60);text=''.join(lines[start:end])
        while len(text)>min(remaining,3000) and end>offset+1:end-=1;text=''.join(lines[start:end])
        while len(text)>min(remaining,3000) and start<offset:start+=1;text=''.join(lines[start:end])
        if len(text)>min(remaining,3000):continue
        selected.append(dict(path=path,start_line=start+1,end_line=end,total_lines=len(lines),sha256=source['sha256'],text=redact(text),complete_file=start==0 and end==len(lines),selection='literal_identifier_overlap',score=score));remaining-=len(text)
    unchanged(app,work,report['manifest'])
    return dict(run=run,manifest=report['manifest'],question=question,context=selected,skipped=skipped,characters=8000-remaining,coverage='Deterministic literal identifier ranking, not semantic retrieval or a completeness claim; quarantined and dependency bodies excluded')


def tests(app,run):
    work,report,parsed,skipped=sources(app,run);items=[];unsupported=[]
    for path,source in parsed.items():
        if not Path(path).stem.startswith('test'):continue
        parts=Path(path).with_suffix('').parts
        if not all(p.isidentifier() for p in parts):unsupported.append(dict(path=path,reason='not importable as a dotted unittest module'));continue
        module='.'.join(parts);names=python_analysis.aliases(source['tree'])
        for node in source['tree'].body:
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name.startswith('test'):
                unsupported.append(dict(path=path,line=node.lineno,reason='top-level test function; pytest execution is not enabled'))
            if not isinstance(node,ast.ClassDef):continue
            bases=[python_analysis.qualified(b,names) for b in node.bases]
            if not any(b in {'unittest.TestCase','unittest.IsolatedAsyncioTestCase'} for b in bases):continue
            for method in node.body:
                if not isinstance(method,(ast.FunctionDef,ast.AsyncFunctionDef)) or not method.name.startswith('test'):continue
                selector=module+'.'+node.name+'.'+method.name
                entry=dict(path=path,line=method.lineno,class_name=node.name,method=method.name,selector=selector,sha256=source['sha256'],argv=['python','-m','unittest',selector])
                items.append(dict(entry,id=hashlib.sha256(canonical(entry).encode()).hexdigest()))
                if len(items)>1000:raise Denied('TEST_LIMIT','At most 1000 unittest methods may be discovered')
    unchanged(app,work,report['manifest'])
    return dict(run=run,manifest=report['manifest'],tests=items,skipped=skipped,unsupported=unsupported,coverage='Static direct unittest.TestCase/IsolatedAsyncioTestCase subclasses; no imports, decorators, load_tests or inherited/dynamic test enumeration executed')


def test_plan(app,run,changed_paths,selectors=None):
    if not isinstance(changed_paths,list) or not 1<=len(changed_paths)<=32 or any(not isinstance(p,str) for p in changed_paths):raise Denied('TEST_PLAN','Supply 1–32 actual relative changed paths')
    policies.require(app,run,'execute');policies.require(app,run,'model');_,_,work=app._active(run)
    changed=sorted({safe_path(work,p).relative_to(work).as_posix() for p in changed_paths});discovery=tests(app,run);graph=app.import_graph(run)
    if graph['manifest']!=discovery['manifest']:raise Denied('WORKSPACE_CHANGED','Source changed while planning tests')
    affected=set(changed);missing_impact=[];known={n['path'] for n in graph['nodes']}
    for path in changed:
        if not path.endswith('.py') or path in known:continue
        parts=Path(path.removeprefix('.packages/')).with_suffix('').parts;module='.'.join(parts[:-1] if parts[-1]=='__init__' else parts)
        if not module:continue
        references=[dict(source=e['source'],module=e['module']) for e in graph['edges']]+[dict(source=e['source'],module=e['module']) for e in graph['unresolved']]
        for reference in references:
            if any(name==module or name.startswith(module+'.') for name in reference['module'].split(' | ')):
                affected.add(reference['source']);missing_impact.append(dict(changed_path=path,source=reference['source'],declared_module=reference['module'],reason='static import names an absent changed module or package initializer'))
    missing_impact=list({canonical(e):e for e in missing_impact}.values());frontier=list(affected)
    while frontier:
        target=frontier.pop()
        for edge in graph['edges']:
            if edge['target']==target and edge['source'] not in affected:affected.add(edge['source']);frontier.append(edge['source'])
    chosen=[t for t in discovery['tests'] if t['path'] in affected]
    if selectors is not None:
        if not isinstance(selectors,list) or not 1<=len(selectors)<=16 or any(not isinstance(s,str) for s in selectors) or len(selectors)!=len(set(selectors)):raise Denied('TEST_PLAN','Choose 1–16 distinct discovered test selectors')
        by_name={t['selector']:t for t in discovery['tests']}
        if any(s not in by_name for s in selectors):raise Denied('STALE_TEST','Selector is not a currently discovered unittest method')
        chosen=[by_name[s] for s in selectors]
    if len(chosen)>16:raise Denied('TEST_LIMIT','Impact selects more than 16 methods; choose explicit discovered selectors')
    commands=[['python','-m','unittest','-v',*[t['selector'] for t in chosen]]] if chosen else []
    for argv in commands:policies.require(app,run,'execute',guard.evaluate(work,argv))
    incomplete=bool(graph['errors'] or discovery['skipped'] or discovery['unsupported'])
    body=dict(format='coding-sandbox-test-plan-v1',run=run,manifest=checkpoints.fingerprint(checkpoints.manifest(work)),scanner_manifest=discovery['manifest'],policy_sha256=app.policy(run)['sha256'],changed_paths=changed,affected_paths=sorted(affected),missing_module_impact=missing_impact,selected_tests=chosen,explicit_selection=selectors is not None,commands=commands,coverage_incomplete=incomplete,graph_errors=graph['errors'],unresolved_imports=graph['unresolved'],skipped=discovery['skipped'],unsupported=discovery['unsupported'])
    contract=contracts.get(app,run)
    if contract['active']:body['contract_sha256']=contract['sha256']
    return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest(),coverage='Reverse static local import impact, not runtime coverage. External/dynamic imports, inherited tests and test-generation hooks may add dependencies. Empty selection is not a passing test result.')


def unittest_observation(result,expected):
    """Interpret the actual bounded standard unittest stream, never infer missing runs."""
    text=result.get('stderr','').replace('\r\n','\n');runs=list(re.finditer(r'(?m)^Ran (\d+) tests? in [^\r\n]+$',text))
    counts=dict(ran=None,skipped=None,expected_failures=None,unexpected_successes=None,failures=None,errors=None)
    observed=False
    if runs:
        last=runs[-1];tail=text[last.end():].strip();terminal=re.search(r'(?m)^(OK|FAILED)(?: \(([^\r\n]*)\))?\s*$',tail)
        if terminal:
            counts=dict(ran=int(last[1]),skipped=0,expected_failures=0,unexpected_successes=0,failures=0,errors=0);observed=True
            fields={'skipped':'skipped','expected failures':'expected_failures','unexpected successes':'unexpected_successes','failures':'failures','errors':'errors'}
            for name,count in re.findall(r'([A-Za-z ]+)=(\d+)',terminal[2] or ''):
                if name.strip() in fields:counts[fields[name.strip()]]=int(count)
            observed=terminal[1]=='OK' or result.get('exit_code')!=0
    available=observed and not result.get('timed_out') and not result.get('output_limited')
    exercised=available and counts['ran']==expected and counts['skipped']==0 and counts['expected_failures']==0
    passed=bool(exercised and result.get('executed') is True and result.get('exit_code')==0 and not counts['failures'] and not counts['errors'] and not counts['unexpected_successes'])
    return dict(observed=available,expected_methods=expected,counts=counts,all_selected_exercised=bool(exercised),passed=passed,coverage='Parsed actual redacted unittest stderr; process-controlled output is an observation, not an authenticated trace or a code-coverage proof')
