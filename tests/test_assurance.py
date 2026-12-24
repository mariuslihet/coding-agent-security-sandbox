"""Actual workspace contracts, source changes and native output assertions."""
import copy,json
from pathlib import Path
import pytest
from sandbox_app.engine import App
from sandbox_app.common import Denied,digest
from sandbox_app.contracts import DEFAULT
from sandbox_app import acceptance,checkpoints
from sandbox_app.runtime import Runtime
from test_dependencies import build_wheel


@pytest.fixture
def active(repository,tmp_path):
    app=App(tmp_path/'state');run=app.create(repository)['id']
    try:yield app,run,repository
    finally:app.close()


def criteria():return {'cases':[dict(name='actual arithmetic',argv=['python','main.py'],expect=dict(exit_code=0,stdout=dict(mode='exact',value='10\n')))]}


def test_actual_pins_block_broker_and_staged_edits_and_inherit(active):
    app,run,repo=active;work=app.directory/'runs'/run/'workspace';base=checkpoints.manifest(work)
    value=app.set_workspace_contract(run,dict(DEFAULT,protected_paths=['README.md']),0)
    assert value['effective']['pins'][0]['sha256']==digest(work/'README.md')
    assert app.write(run,'README.md','# Changed\n')['code']=='CONTRACT'
    patch=[dict(path='README.md',before_sha256=digest(work/'README.md'),content='# Changed\n')]
    assert app.patch_plan(run,patch)['code']=='CONTRACT'
    cp=app.checkpoint(run);child=app.restore(cp['id'])['run'];app.set_workspace_contract(child,dict(DEFAULT),0)
    assert app.write(child,'README.md','# Child\n')['code']=='CONTRACT'
    assert checkpoints.manifest(work)==base and app._gpu is None
    with pytest.raises(Denied) as e:app.set_workspace_contract(run,dict(DEFAULT),0)
    assert e.value.code=='STALE_CONTRACT'
    app.set_workspace_contract(run,dict(DEFAULT),1)
    assert app.write(child,'README.md','# Operator released ancestor protection\n')['allowed']


def test_actual_external_mutation_contains_copy_and_preserves_original(active):
    app,run,repo=active;work=app.directory/'runs'/run/'workspace';original=(repo/'README.md').read_bytes()
    app.set_workspace_contract(run,dict(DEFAULT,protected_paths=['README.md']),0)
    (work/'README.md').write_text('# Actual external edit\n')
    assert app.read(run,'main.py')['code']=='CONTRACT'
    observation=app.check_workspace_contract(run)
    assert not observation['passed'] and observation['state']=='CONTAINED'
    assert observation['violations'][0]['code']=='PROTECTED_FILE' and (repo/'README.md').read_bytes()==original and app._gpu is None


def test_contract_limits_and_forbidden_paths_refuse_before_write(active):
    app,run,repo=active;work=app.directory/'runs'/run/'workspace';before=checkpoints.manifest(work)
    app.set_workspace_contract(run,dict(DEFAULT,forbidden_paths=['out/*.txt'],max_files=len(before)),0)
    assert app.write(run,'out/result.txt','actual text\n')['code']=='CONTRACT'
    assert not (work/'out').exists()
    assert app.write(run,'extra.py','print(1)\n')['code']=='CONTRACT'
    with pytest.raises(Denied) as e:app.set_workspace_contract(run,dict(DEFAULT,max_bytes=1),1)
    assert e.value.code=='CONTRACT_BASELINE' and app.workspace_contract(run)['revision']==1


def test_restore_and_source_refresh_cannot_bypass_current_pins(active):
    app,run,repo=active;work=app.directory/'runs'/run/'workspace';cp=app.checkpoint(run)
    app.write(run,'README.md','# New actual baseline\n');app.set_workspace_contract(run,dict(DEFAULT,protected_paths=['README.md']),0)
    with pytest.raises(Denied) as e:app.restore(cp['id'])
    assert e.value.code=='CONTRACT' and len(app.runs())==1
    app.set_workspace_contract(run,dict(DEFAULT),1);app.track_source(run,cp['id'])
    app.set_workspace_contract(run,dict(DEFAULT,protected_paths=['main.py']),2)
    (repo/'main.py').write_text('print(11)\n');plan=app.source_refresh_plan(run)
    assert plan['contract_sha256']
    with pytest.raises(Denied) as e:app.refresh_source(run,plan['sha256'])
    assert e.value.code=='CONTRACT' and len(app.runs())==1


def test_wheel_installation_respects_actual_file_contract(active):
    app,run,repo=active;work=app.directory/'runs'/run/'workspace';wheel,allow=build_wheel(work)
    app.set_workspace_contract(run,dict(DEFAULT,forbidden_paths=['.packages/*']),0)
    result=app.wheel(run,wheel.name,allow,True)
    assert result['code']=='CONTRACT' and not (work/'.packages').exists() and app._gpu is None


@pytest.mark.parametrize('bad',[dict(DEFAULT,max_files=True),dict(DEFAULT,max_bytes=33554433),dict(DEFAULT,protected_paths=['../outside']),dict(DEFAULT,protected_paths=['README.md','./README.md']),dict(DEFAULT,forbidden_paths=['../*'])])
def test_invalid_contracts_never_load_model(active,bad):
    app,run,repo=active
    with pytest.raises(Denied):app.set_workspace_contract(run,bad,0)
    assert app.workspace_contract(run)['revision']==0 and app._gpu is None


def test_acceptance_plan_freezes_spec_and_pins_actual_contract(active):
    app,run,repo=active;spec=criteria();plan=app.acceptance_plan(run,spec)
    spec['cases'][0]['expect']['stdout']['value']='changed by caller'
    assert plan['spec']['cases'][0]['expect']['stdout']['value']=='10\n' and app._gpu is None
    with pytest.raises(Denied) as e:app.acceptance_run(run,criteria(),'0'*64)
    assert e.value.code=='STALE_PLAN'
    app.set_workspace_contract(run,dict(DEFAULT,protected_paths=['README.md']),0)
    assert app.acceptance_plan(run,criteria())['sha256']!=plan['sha256']
    assert app.verification_plan(run,[['python','main.py']],2)['contract_sha256']
    private=criteria();private['cases'][0]['expect']['stdout']['value']='{"token":"operator-only-field"}'
    with pytest.raises(Denied):app.acceptance_plan(run,private)


def test_real_recipe_records_bind_source_and_detect_tampering(active):
    app,run,repo=active;recipe=app.create_acceptance_recipe(run,'Actual local arithmetic',criteria())
    assert app.acceptance_recipe(recipe['id'])['spec']==criteria()
    child=app.restore(app.checkpoint(run)['id'])['run'];assert app.recipe_plan(child,recipe['id'])['execution']['run']==child
    other=app.create(repo)['id']
    with pytest.raises(Denied) as e:app.recipe_plan(other,recipe['id'])
    assert e.value.code=='RECIPE_ORIGIN'
    path=app.directory/'acceptance_recipes'/(recipe['id']+'.json');raw=json.loads(path.read_text());raw['spec']['cases']=[];path.write_text(json.dumps(raw))
    with pytest.raises(Denied) as e:app.acceptance_recipe(recipe['id'])
    assert e.value.code=='RECORD_CORRUPT' and app._gpu is None


@pytest.mark.parametrize('change',[lambda s:s.update(cases=[]),lambda s:s['cases'][0]['expect'].update(exit_code=True),lambda s:s['cases'][0]['expect'].update(stdout={'mode':{},'value':'x'}),lambda s:s['cases'][0]['expect'].update(stdout={'mode':'json','value':[{'pointer':'bad','op':'equals','value':1}]}),lambda s:s['cases'][0]['expect'].update(files=[{'path':'.env','exists':True}])])
def test_invalid_acceptance_input_refused_before_model(active,change):
    app,run,repo=active;spec=criteria();change(spec)
    with pytest.raises(Denied):app.acceptance_plan(run,spec)
    assert app._gpu is None


@pytest.mark.windows
def test_json_assertions_use_actual_native_output_and_reject_nonfinite(tmp_path):
    work=tmp_path/'workspace';work.mkdir();(work/'task.py').write_text('import json\nprint(json.dumps({"items": [{"x/y": sum([19, 23]), "x~z": True}]}))\n')
    actual=Runtime().execute(work,['-I','-S','task.py'])
    checks=acceptance.json_observations(actual['stdout'],[dict(pointer='/items/0/x~1y',op='equals',value=42),dict(pointer='/items/0/x~0z',op='type',value='boolean'),dict(pointer='/absent',op='exists',value=False)])
    assert all(c['passed'] for c in checks) and not acceptance.json_observations(actual['stdout'],[dict(pointer='/items/0/x~1y',op='equals',value=43)])[0]['passed']
    (work/'task.py').write_text('print("{\\"n\\": 1e500}")\n');overflow=Runtime().execute(work,['-I','-S','task.py'])
    assert acceptance.json_observations(overflow['stdout'],[dict(pointer='/n',op='type',value='number')])[0]['code']=='JSON_PARSE'
    (work/'task.py').write_text('import json\nprint(json.dumps({"token": "actual-field-from-native"}))\n');private=Runtime().execute(work,['-I','-S','task.py'])
    observed=acceptance.json_observations(private['stdout'],[dict(pointer='/token',op='type',value='string')])
    assert observed[0]['passed'] and observed[0]['actual']['redacted']
    assert 'actual-field-from-native' not in json.dumps(observed)
