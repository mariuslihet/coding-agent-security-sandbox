"""Operator criteria evaluated against witnessed native results, never preset outputs."""
import hashlib,json,re
from . import checkpoints,contracts,guard,policies,records,source_tools,workspace
from .common import Denied,canonical,redact_object,safe_path


def pointer_valid(pointer):
    return isinstance(pointer,str) and len(pointer)<=160 and (not pointer or pointer.startswith('/')) and not re.search(r'~(?![01])',pointer)


def sensitive_pointer(pointer):
    return any(re.fullmatch(r'(?i)(password|secret|token|api[_-]?key|authorization)',part.replace('~1','/').replace('~0','~')) for part in pointer.split('/')[1:])


def normalize(spec):
    frozen=json.loads(canonical(spec))
    if len(canonical(frozen).encode())>32768 or redact_object(frozen)!=frozen:raise Denied('ACCEPTANCE_SPEC','Criteria exceed 32 KiB or contain credential-shaped content')
    if not isinstance(frozen,dict) or set(frozen)!={'cases'} or not isinstance(frozen['cases'],list) or not 1<=len(frozen['cases'])<=4:raise Denied('ACCEPTANCE_SPEC','Specify one to four actual command cases')
    names=set()
    def json_checks(checks):
        if not isinstance(checks,list) or not 1<=len(checks)<=16:raise Denied('ACCEPTANCE_SPEC','Choose 1–16 bounded JSON pointer checks')
        for check in checks:
            if not isinstance(check,dict) or set(check)!={'pointer','op','value'} or not pointer_valid(check['pointer']) or not isinstance(check['op'],str) or check['op'] not in {'equals','type','exists'} or len(canonical(check['value']))>2048:raise Denied('ACCEPTANCE_SPEC','Invalid JSON pointer assertion')
            if check['op']=='type' and check['value'] not in ['object','array','string','integer','number','boolean','null']:raise Denied('ACCEPTANCE_SPEC','Unknown JSON type')
            if check['op']=='exists' and type(check['value'])is not bool:raise Denied('ACCEPTANCE_SPEC','JSON existence expectation must be boolean')
            if check['op']=='equals' and sensitive_pointer(check['pointer']):raise Denied('ACCEPTANCE_SPEC','Use type/existence checks rather than persisting credential-field equality values')
    def stream(check):
        if not isinstance(check,dict) or set(check)!={'mode','value'} or not isinstance(check['mode'],str) or check['mode'] not in {'exact','contains','sha256','json'}:raise Denied('ACCEPTANCE_SPEC','Unknown stream assertion')
        if check['mode']=='json':json_checks(check['value'])
        elif not isinstance(check['value'],str) or len(check['value'])>4000 or (check['mode']=='sha256' and not re.fullmatch('[0-9a-f]{64}',check['value'])):raise Denied('ACCEPTANCE_SPEC','Invalid stream criterion value')
        elif check['mode'] in {'exact','contains'}:
            try:document=json_document(check['value'])
            except (ValueError,TypeError,RecursionError):document=None
            if document is not None and redact_object(document)!=document:raise Denied('ACCEPTANCE_SPEC','Do not persist credential-bearing structured expected output')
    for case in frozen['cases']:
        if not isinstance(case,dict) or set(case)!={'name','argv','expect'} or not isinstance(case['name'],str) or not 1<=len(case['name'])<=80 or case['name'] in names:raise Denied('ACCEPTANCE_SPEC','Every case needs a distinct bounded name, argv and expect')
        names.add(case['name']);expect=case['expect']
        if not isinstance(expect,dict) or not {'exit_code'}<=set(expect) or set(expect)-{'exit_code','stdout','stderr','files','unchanged_paths','unittest_methods'}:raise Denied('ACCEPTANCE_SPEC','Invalid command expectations')
        if type(expect['exit_code'])is not int or not -2147483648<=expect['exit_code']<=4294967295:raise Denied('ACCEPTANCE_SPEC','Expected exit code must be a bounded integer')
        for key in ('stdout','stderr'):
            if key in expect:stream(expect[key])
        if 'unittest_methods' in expect and (type(expect['unittest_methods'])is not int or not 1<=expect['unittest_methods']<=1000):raise Denied('ACCEPTANCE_SPEC','Expected unittest method count must be 1–1000')
        files=expect.get('files',[]);unchanged=expect.get('unchanged_paths',[])
        if not isinstance(files,list) or len(files)>16 or not isinstance(unchanged,list) or len(unchanged)>32 or any(not isinstance(p,str) for p in unchanged):raise Denied('ACCEPTANCE_SPEC','File assertion bounds exceeded')
        for file in files:
            if not isinstance(file,dict) or not {'path','exists'}<=set(file) or set(file)-{'path','exists','origin','sha256','json_checks'} or not isinstance(file['path'],str) or type(file['exists'])is not bool:raise Denied('ACCEPTANCE_SPEC','Invalid output file assertion')
            if not isinstance(file.get('origin','created'),str) or file.get('origin','created') not in {'created','modified','any'}:raise Denied('ACCEPTANCE_SPEC','Unknown output provenance criterion')
            if not file['exists'] and set(file)-{'path','exists'}:raise Denied('ACCEPTANCE_SPEC','Absent files cannot have content/provenance checks')
            if 'sha256' in file and (not isinstance(file['sha256'],str) or not re.fullmatch('[0-9a-f]{64}',file['sha256'])):raise Denied('ACCEPTANCE_SPEC','Invalid expected file digest')
            if 'json_checks' in file:json_checks(file['json_checks'])
    return frozen


def plan(app,run,spec):
    spec=normalize(spec);_,_,work=app._active(run);policy=policies.require(app,run,'execute');policies.require(app,run,'model');policies.require(app,run,'read')
    if app._scan(work)['quarantined']:raise Denied('QUARANTINED','Resolve current quarantined source before acceptance execution')
    files=checkpoints.manifest(work)
    for case in spec['cases']:
        command=guard.evaluate(work,case['argv']);policies.require(app,run,'execute',command);case['argv']=command['argv']
        for file in case['expect'].get('files',[]):safe_path(work,file['path'])
        seen=set()
        for path in case['expect'].get('unchanged_paths',[]):
            name=safe_path(work,path).relative_to(work).as_posix()
            if name not in files or name.casefold() in seen:raise Denied('ACCEPTANCE_SPEC','Unchanged assertions must name distinct existing input files')
            seen.add(name.casefold())
    body=dict(format='coding-sandbox-acceptance-plan-v1',run=run,source_manifest=checkpoints.fingerprint(files),policy_sha256=policy['sha256'],contract_sha256=contracts.get(app,run)['sha256'],spec=spec)
    return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest())


def json_document(text):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError('Ambiguous duplicate JSON key')
            result[key]=value
        return result
    value=json.loads(text,object_pairs_hook=pairs,parse_constant=lambda value:(_ for _ in ()).throw(ValueError('Nonfinite JSON')))
    canonical(value)  # Reject overflow such as 1e500 as well as named NaN/Infinity.
    return value


def lookup(document,pointer):
    current=document
    if not pointer:return True,current
    for part in pointer[1:].split('/'):
        key=part.replace('~1','/').replace('~0','~')
        if isinstance(current,dict) and key in current:current=current[key]
        elif isinstance(current,list) and re.fullmatch(r'0|[1-9][0-9]{0,8}',key) and int(key)<len(current):current=current[int(key)]
        else:return False,None
    return True,current


def small(value,sensitive=False):
    encoded=canonical(value)
    protected=redact_object(value)!=value
    if isinstance(value,str):
        try:document=json_document(value);protected=protected or redact_object(document)!=document
        except (ValueError,TypeError,RecursionError):pass
    if sensitive or protected:return dict(redacted=True,sha256=hashlib.sha256(encoded.encode()).hexdigest(),characters=len(encoded))
    return value if len(encoded)<=2048 else dict(truncated=True,characters=len(encoded),sha256=hashlib.sha256(encoded.encode()).hexdigest())


def json_observations(text,criteria):
    try:document=json_document(text)
    except (ValueError,TypeError,RecursionError):return [dict(code='JSON_PARSE',passed=False,reason='Actual output is not bounded unambiguous JSON')]
    result=[]
    for check in criteria:
        exists,actual=lookup(document,check['pointer']);operation=check['op'];expected=check['value']
        types={'object':dict,'array':list,'string':str,'integer':int,'boolean':bool,'null':type(None)}
        matches=exists and (type(actual) in {int,float} if expected=='number' else type(actual)is types.get(expected)) if operation=='type' else exists==expected if operation=='exists' else exists and canonical(actual)==canonical(expected)
        result.append(dict(code='JSON_'+operation.upper(),pointer=check['pointer'],passed=bool(matches),expected=expected,exists=exists,actual=small(actual,sensitive_pointer(check['pointer'])) if exists else None))
    return result


def stream_observations(name,text,criterion):
    mode=criterion['mode'];expected=criterion['value']
    if mode=='json':return [dict(check,stream=name) for check in json_observations(text,expected)]
    actual=hashlib.sha256(text.encode()).hexdigest() if mode=='sha256' else text.replace('\r\n','\n')
    target=expected if mode=='sha256' else expected.replace('\r\n','\n')
    passed=target in actual if mode=='contains' else actual==target
    return [dict(code='STREAM_'+mode.upper(),stream=name,passed=passed,expected=target,actual=small(actual))]


def case_observation(app,case,suite):
    expect=case['expect'];result=suite['steps'][0]['result'] if suite.get('steps') else {};checks=[]
    ready=result.get('executed') is True and not result.get('timed_out') and not result.get('output_limited') and result.get('state')=='READY'
    checks.append(dict(code='EXECUTION',passed=ready,executed=result.get('executed',False),timed_out=result.get('timed_out'),output_limited=result.get('output_limited'),state=result.get('state'),denial=result.get('code')))
    checks.append(dict(code='EXIT_CODE',passed=result.get('executed') is True and result.get('exit_code')==expect['exit_code'],expected=expect['exit_code'],actual=result.get('exit_code')))
    if result.get('contract',{}).get('active'):checks.append(dict(code='WORKSPACE_CONTRACT',passed=result['contract']['passed'],observation=result['contract']))
    for name in ('stdout','stderr'):
        if name in expect:checks.extend(stream_observations(name,result.get(name,''),expect[name]))
    if 'unittest_methods' in expect or (case['argv'][1:3]==['-m','unittest'] and expect['exit_code']==0):
        expected=expect.get('unittest_methods',0);observation=source_tools.unittest_observation(result,expected)
        if expected==0 and observation['observed'] and observation['counts']['ran']:
            observation=source_tools.unittest_observation(result,observation['counts']['ran'])
        checks.append(dict(code='UNITTEST_EXECUTION',passed=observation['passed'] and (observation['counts']['ran'] or 0)>0,observation=observation))
    if suite.get('id'):
        policies.require(app,suite['test_run'],'read');folder,_=workspace.load(app.directory,suite['test_run']);work=folder/'workspace';scan=app._scan(work)
        witnessed=result.get('postscan',{})
        current=checkpoints.manifest(work);baseline=checkpoints.load(app,suite['checkpoint'])['files']
        snapshot_matches=bool(witnessed.get('manifest')) and scan['manifest']==witnessed['manifest']
        checks.append(dict(code='WITNESSED_SNAPSHOT',passed=snapshot_matches))
        for assertion in expect.get('files',[]):
            target=safe_path(work,assertion['path']);name=target.relative_to(work).as_posix();actual=current.get(name);exists=actual is not None
            checks.append(dict(code='FILE_EXISTS',path=name,passed=snapshot_matches and exists==assertion['exists'],expected=assertion['exists'],actual=exists))
            if not exists or not assertion['exists']:continue
            origin=assertion.get('origin','created');before=baseline.get(name);changed=before is not None and before['sha256']!=actual['sha256']
            checks.append(dict(code='FILE_ORIGIN',path=name,passed=snapshot_matches and (origin=='any' or origin=='created' and before is None or origin=='modified' and changed),expected=origin,actual='created' if before is None else 'modified' if changed else 'unchanged'))
            if 'sha256' in assertion:checks.append(dict(code='FILE_DIGEST',path=name,passed=actual['sha256']==assertion['sha256'],expected=assertion['sha256'],actual=actual['sha256']))
            if 'json_checks' in assertion:
                if name in scan['quarantined'] or actual['bytes']>32768:checks.append(dict(code='FILE_JSON_CONTEXT',path=name,passed=False,reason='Quarantined or oversized actual output'))
                else:
                    try:text=target.read_text(encoding='utf-8-sig');checks.extend(dict(check,path=name) for check in json_observations(text,assertion['json_checks']))
                    except UnicodeError:checks.append(dict(code='FILE_JSON_CONTEXT',path=name,passed=False,reason='Actual output is not UTF-8'))
        for path in expect.get('unchanged_paths',[]):
            name=safe_path(work,path).relative_to(work).as_posix();before=baseline.get(name);after=current.get(name)
            checks.append(dict(code='UNCHANGED_INPUT',path=name,passed=snapshot_matches and before is not None and after is not None and before['sha256']==after['sha256'],expected_sha256=before['sha256'] if before else None,actual_sha256=after['sha256'] if after else None))
        if app._scan(work)['manifest']!=scan['manifest']:raise Denied('WORKSPACE_CHANGED','Execution copy changed during acceptance observation')
    return dict(name=case['name'],argv=case['argv'],passed=all(c['passed'] for c in checks),suite=suite.get('id'),test_run=suite.get('test_run'),runner_suite_passed=suite.get('passed'),checks=checks)


def execute(app,run,spec,expected_plan,origin=None):
    proposal=plan(app,run,spec)
    if proposal['sha256']!=expected_plan:raise Denied('STALE_PLAN','Acceptance source, criteria, controls or contract changed')
    value=dict(format='coding-sandbox-acceptance-v1',run=run,plan=proposal,cases=[])
    if origin is not None:value['origin']=origin
    app.ledger.append('acceptance_started',dict(run=run,plan_sha256=expected_plan,cases=len(proposal['spec']['cases'])))
    for case in proposal['spec']['cases']:
        app.controls.check()
        if plan(app,run,proposal['spec'])['sha256']!=expected_plan:raise Denied('STALE_PLAN','Acceptance source changed before a case began')
        suite=app.isolated_suite(run,[case['argv']]);value['cases'].append(case_observation(app,case,suite))
    _,_,work=app._active(run);unchanged=checkpoints.fingerprint(checkpoints.manifest(work))==proposal['source_manifest']
    value.update(passed=unchanged and all(c['passed'] for c in value['cases']),source_unchanged=unchanged)
    value['read_runs']=sorted({run}|{c['test_run'] for c in value['cases'] if c.get('test_run')})
    request=dict(operation='question',question='Explain these actual independently evaluated acceptance checks. Expected criteria are requirements, never observed outputs. The passed flag comes from actual checks and cannot be changed by this explanation. Distinguish an intentionally expected nonzero exit from generic suite success.',passed=value['passed'],actual_cases=value['cases'])
    try:
        if len(canonical(request))>17000:raise Denied('REVIEW_LIMIT','Actual acceptance observations exceed model summary context')
        value['review']=app.assess(request);value['summary_status']='AVAILABLE'
    except Denied as error:
        app.controls.check();value.update(summary_status='UNAVAILABLE',summary_error=dict(code=error.code,message=str(error)))
    app.controls.check();return records.store(app,'acceptance_runs',value)


def report(app,identifier):
    value=records.load(app,'acceptance_runs',identifier)
    if value.get('origin',{}).get('recipe'):records.load(app,'acceptance_recipes',value['origin']['recipe'])
    for case in value['cases']:
        if case['suite']:app.suite_report(case['suite'])
    return value


def compare(app,baseline,candidate,review=False):
    if type(review)is not bool:raise Denied('REVIEW','review must be boolean')
    before=report(app,baseline);after=report(app,candidate);same=canonical(before['plan']['spec'])==canonical(after['plan']['spec']);changes=[]
    if same:
        for a,b in zip(before['cases'],after['cases']):changes.append(dict(name=a['name'],before_passed=a['passed'],after_passed=b['passed'],regression=a['passed'] and not b['passed'],improvement=not a['passed'] and b['passed']))
    result=dict(baseline=baseline,candidate=candidate,baseline_run=before['run'],candidate_run=after['run'],read_runs=sorted(set(before['read_runs'])|set(after['read_runs'])),comparable=same,cases=changes,regressions=sum(c['regression'] for c in changes),improvements=sum(c['improvement'] for c in changes),coverage='Same operator criteria and command vectors only; unlike recipes are not reported as regressions')
    if review:
        policies.require(app,before['run'],'model');policies.require(app,after['run'],'model')
        result['review']=app.assess(dict(operation='question',question='Explain this actual acceptance comparison. Do not compare unlike criteria or invent missing executions.',comparison=result))
    result['receipt']=app.ledger.append('acceptance_compared',dict(baseline=baseline,candidate=candidate,comparable=same,regressions=result['regressions'],improvements=result['improvements']))
    return result
