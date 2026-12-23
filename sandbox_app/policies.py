"""Operator controls sourced from the real local ledger, inherited by forks."""
import fnmatch,hashlib
from . import checkpoints,workspace
from .common import Denied,canonical

DEFAULT=dict(blocked=[],timeout_ms=10000,output_bytes=32768,agent_steps=8,scripts=['*'])
OPERATIONS={'read','write','execute','model'}

def validate(value):
    if not isinstance(value,dict) or set(value)!=set(DEFAULT):raise Denied('POLICY','Policy must contain exactly blocked, timeout_ms, output_bytes, agent_steps and scripts')
    if not isinstance(value['blocked'],list) or any(not isinstance(x,str) or x not in OPERATIONS for x in value['blocked']) or len(set(value['blocked']))!=len(value['blocked']):raise Denied('POLICY','Invalid blocked operation list')
    for key,lo,hi in [('timeout_ms',100,10000),('output_bytes',128,32768),('agent_steps',1,8)]:
        if type(value[key])is not int or not lo<=value[key]<=hi:raise Denied('POLICY','Policy '+key+' exceeds the fixed execution boundary')
    def valid_pattern(p):
        if not isinstance(p,str) or not p or len(p)>160:return False
        if p.startswith('module:'):return p in {'module:unittest','module:py_compile'}
        return '\\' not in p and ':' not in p and not p.startswith('/') and '..' not in p.split('/')
    if not isinstance(value['scripts'],list) or not 1<=len(value['scripts'])<=16 or not all(valid_pattern(p) for p in value['scripts']):raise Denied('POLICY','Use bounded relative script globs, or module:unittest/module:py_compile')
    return dict(blocked=sorted(value['blocked']),timeout_ms=value['timeout_ms'],output_bytes=value['output_bytes'],agent_steps=value['agent_steps'],scripts=sorted(set(value['scripts'])))

def lineage(app,run,events):
    result=[]
    for _ in range(128):
        if run in result:raise Denied('POLICY_LINEAGE','Run control ancestry is cyclic')
        result.append(run);_,meta=workspace.load(app.directory,run);p=meta.get('publication')
        if not p:return result
        if p['kind'] in {'patch','refresh'}:run=p['origin']
        elif p['kind']=='checkpoint':
            found=[e['payload']['data']['run'] for e in events if e['payload']['kind']=='checkpoint_created' and e['payload']['data'].get('checkpoint')==p['origin']]
            if len(found)!=1:raise Denied('POLICY_LINEAGE','Checkpoint ancestry has no unique local receipt')
            run=found[0]
        else:raise Denied('POLICY_LINEAGE','Unknown control ancestry')
    raise Denied('POLICY_LINEAGE','Run control ancestry exceeds 128 runs')

def get(app,run):
    app.ledger.verify();events=app.ledger.events();ancestors=lineage(app,run,events);settings={};revisions={}
    for e in events:
        if e['payload']['kind']!='policy_changed':continue
        data=e['payload']['data'];r=data['run']
        if r not in ancestors:continue
        if data['revision']!=revisions.get(r,0)+1:raise Denied('POLICY_LEDGER','Policy revision sequence is invalid')
        settings[r]=validate(data['policy']);revisions[r]=data['revision']
    effective=dict(blocked=[],timeout_ms=10000,output_bytes=32768,agent_steps=8,script_constraints=[])
    for r in ancestors:
        value=settings.get(r,validate(DEFAULT));effective['blocked']=sorted(set(effective['blocked'])|set(value['blocked']))
        for key in ('timeout_ms','output_bytes','agent_steps'):effective[key]=min(effective[key],value[key])
        effective['script_constraints'].append(dict(run=r,patterns=value['scripts']))
    body=dict(run=run,revision=revisions.get(run,0),own=settings.get(run,validate(DEFAULT)),effective=effective,ancestors=ancestors)
    return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest())

def set_policy(app,run,value,expected_revision):
    if type(expected_revision)is not int or expected_revision<0:raise Denied('POLICY_REVISION','An explicit nonnegative expected revision is required')
    current=get(app,run);value=validate(value)
    if current['revision']!=expected_revision:raise Denied('STALE_POLICY','Policy revision changed; inspect it again')
    receipt=app.ledger.append('policy_changed',dict(run=run,revision=expected_revision+1,policy=value))
    return dict(get(app,run),receipt=receipt)

def require(app,run,operation,plan=None):
    app.controls.check();value=get(app,run)
    blocked=value['effective']['blocked']
    if operation in blocked or ('read' in blocked and operation in {'write','execute','model'}) or ('write' in blocked and operation=='execute'):raise Denied('POLICY_HOLD','The '+operation+' operation is held by current run/ancestor controls; processes cannot bypass read/write holds')
    if plan is not None:
        target='module:'+plan['target'] if plan['entry']=='module' else plan['target'].replace('\\','/')
        for constraint in value['effective']['script_constraints']:
            if not any(fnmatch.fnmatchcase(target.casefold(),p.casefold()) for p in constraint['patterns']):raise Denied('SCRIPT_POLICY','Command target is outside the inherited script allowlist')
    return value
