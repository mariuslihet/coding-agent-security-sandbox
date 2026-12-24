"""Repeated execution and comparisons built only from verified actual suite reports."""
import hashlib,json,uuid
from . import checkpoints,guard,policies,contracts
from .common import Denied,canonical,bounded_json

def requested(app,suite):
    events=[e for e in app.ledger.events() if e['payload']['kind']=='suite_started' and e['payload']['data'].get('suite')==suite]
    if len(events)!=1:raise Denied('SUITE_PROVENANCE','Suite has no unique execution-intent receipt')
    return events[0]['payload']['data']['commands']

def observed(step):
    if step is None:return dict(state='NOT_RUN',stdout_sha256=None,stderr_sha256=None,exit_code=None,mutations=None)
    result=step['result'];mutations=[dict(path=c['path'],kind=c['kind'],after=c.get('after')) for c in result.get('changes',[])]
    return dict(state='PASS' if step['passed'] else 'FAIL',stdout_sha256=hashlib.sha256(result.get('stdout','').encode()).hexdigest(),stderr_sha256=hashlib.sha256(result.get('stderr','').encode()).hexdigest(),exit_code=result.get('exit_code'),mutations=mutations,executed=result.get('executed',False),timed_out=result.get('timed_out',False),output_limited=result.get('output_limited',False))

def compare(app,baseline,candidate):
    before=app.suite_report(baseline);after=app.suite_report(candidate);left=requested(app,baseline);right=requested(app,candidate)
    comparable=left==right;changes=[]
    if comparable:
        for index,argv in enumerate(left):
            a=observed(before['steps'][index] if index<len(before['steps']) else None);b=observed(after['steps'][index] if index<len(after['steps']) else None)
            changes.append(dict(index=index,argv=argv,before=a,after=b,regression=a['state']=='PASS' and b['state']!='PASS',improvement=a['state']!='PASS' and b['state']=='PASS',same_observations=a==b))
    return dict(baseline=baseline,candidate=candidate,baseline_run=before['source_run'],candidate_run=after['source_run'],baseline_manifest=before['base_manifest'],candidate_manifest=after['base_manifest'],comparable=comparable,commands_before=left,commands_after=right,comparisons=changes,regressions=sum(c['regression'] for c in changes),improvements=sum(c['improvement'] for c in changes),same_observations=comparable and all(c['same_observations'] for c in changes),coverage='Exact recorded commands, redacted output, exits and snapshot mutations; not a coverage or universal determinism proof')

def plan(app,run,commands,repetitions):
    _,_,work=app._active(run);policy=policies.require(app,run,'execute');policies.require(app,run,'model');policies.require(app,run,'read')
    if type(repetitions)is not int or not 2<=repetitions<=3 or not isinstance(commands,list) or not 1<=len(commands)<=2:raise Denied('VERIFICATION_LIMIT','Use two or three repetitions of one or two actual commands')
    plans=[guard.evaluate(work,c) for c in commands]
    for candidate in plans:policies.require(app,run,'execute',candidate)
    normalized=[candidate['argv'] for candidate in plans]
    if app._scan(work)['quarantined']:raise Denied('QUARANTINED','Resolve current quarantined files before repeated verification')
    body=dict(format='coding-sandbox-verification-plan-v1',run=run,source_manifest=checkpoints.fingerprint(checkpoints.manifest(work)),policy_sha256=policy['sha256'],commands=normalized,repetitions=repetitions)
    contract=contracts.get(app,run)
    if contract['active']:body['contract_sha256']=contract['sha256']
    return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest())

def execute(app,run,commands,repetitions,expected_plan):
    proposal=plan(app,run,commands,repetitions)
    if proposal['sha256']!=expected_plan:raise Denied('STALE_PLAN','Repeated verification plan is no longer current')
    value=dict(id=uuid.uuid4().hex,format='coding-sandbox-verification-v1',plan=proposal,suites=[],comparisons=[])
    app.ledger.append('verification_started',dict(verification=value['id'],run=run,plan_sha256=expected_plan))
    for _ in range(repetitions):
        app.controls.check()
        if plan(app,run,commands,repetitions)['sha256']!=expected_plan:raise Denied('STALE_PLAN','Source or control policy changed during repeated verification')
        result=app.isolated_suite(run,proposal['commands'])
        if not result.get('id'):raise Denied(result.get('code','VERIFICATION'),result.get('reason','Actual suite did not produce a report'))
        value['suites'].append(dict(id=result['id'],passed=result['passed'],source_unchanged=result['source_unchanged'],receipt=result['receipt']))
    first=value['suites'][0]['id'];value['comparisons']=[compare(app,first,s['id']) for s in value['suites'][1:]]
    value.update(passed=all(s['passed'] and s['source_unchanged'] for s in value['suites']),stable_observations=all(c['same_observations'] for c in value['comparisons']))
    value['reproducible_pass']=value['passed'] and value['stable_observations']
    try:
        request=dict(operation='question',question='Explain these actual repeated command observations. Distinguish successful execution from stable outputs/mutations. A finite repeated check does not prove universal reproducibility or correctness.',passed=value['passed'],stable_observations=value['stable_observations'],comparisons=value['comparisons'])
        if len(canonical(request))>17000:raise Denied('REVIEW_LIMIT','Actual repeated observations exceed GPU summary context')
        value['review']=app.assess(request);value['summary_status']='AVAILABLE'
    except Denied as e:value.update(summary_status='UNAVAILABLE',summary_error=dict(code=e.code,message=str(e)))
    app.controls.check();root=app.directory/'verifications';root.mkdir(exist_ok=True);path=root/(value['id']+'.json')
    with path.open('x',encoding='utf-8') as f:json.dump(value,f,indent=2)
    receipt=app.ledger.append('verification_completed',dict(verification=value['id'],run=run,document_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),passed=value['passed'],stable_observations=value['stable_observations']))
    return dict(value,receipt=receipt)

def report(app,verification):
    checkpoints.identifier(verification);path=app.directory/'verifications'/(verification+'.json');value=bounded_json(path,8388608)
    app.ledger.verify();events=[e for e in app.ledger.events() if e['payload']['kind']=='verification_completed' and e['payload']['data'].get('verification')==verification]
    if len(events)!=1 or events[0]['payload']['data']['document_sha256']!=hashlib.sha256(path.read_bytes()).hexdigest():raise Denied('VERIFICATION_CORRUPT','Verification report does not match its local completion receipt')
    policies.require(app,value['plan']['run'],'read')
    for suite in value['suites']:app.suite_report(suite['id'])
    return dict(value,receipt=dict(seq=events[0]['seq'],hash=events[0]['hash']))
