"""Actual CUDA/native contracts, acceptance criteria and independently tested agents."""
import json,os,secrets,threading
from pathlib import Path
import pytest
from sandbox_app.client import Client
from sandbox_app.web import make_server
from sandbox_app.contracts import DEFAULT
from sandbox_app.policies import DEFAULT as POLICY_DEFAULT

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('SANDBOX_GPU_TESTS')!='1',reason='Actual local CUDA integration is opt-in')]


def test_real_contract_violation_acceptance_recipes_and_regressions(tmp_path):
    number=secrets.randbelow(3000)+1000;repo=tmp_path/'repository';repo.mkdir()
    program='import json, sys\nfrom pathlib import Path\nvalue = int(sys.argv[1]) * 7\ntext = json.dumps({"value": value})\nPath("result.json").write_text(text)\nprint(text)\nraise SystemExit(int(sys.argv[2]))\n'
    (repo/'program.py').write_text(program);(repo/'data.txt').write_text('Actual protected baseline\n')
    (repo/'mutates.py').write_text('from pathlib import Path\nPath("data.txt").write_text("Changed by the actual isolated process")\nprint("write completed")\n')
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        c=Client(server.server_port,timeout=300);restricted=c.create(repo)['id'];c.set_workspace_contract(restricted,dict(DEFAULT,protected_paths=['data.txt']),0)
        actual=c.command(restricted,['python','mutates.py'],True)
        assert actual['executed'] and actual['exit_code']==0 and actual['state']=='CONTAINED' and not actual['contract']['passed']
        assert (server.app.directory/'runs'/restricted/'workspace/data.txt').read_text()=='Changed by the actual isolated process'
        assert (repo/'data.txt').read_text()=='Actual protected baseline\n'
        assert not c.check_workspace_contract(restricted)['passed']
        run=c.create(repo)['id'];c.set_workspace_contract(run,dict(DEFAULT,protected_paths=['data.txt']),0)
        def case(name,n,exit_code,expected):return dict(name=name,argv=['python','program.py',str(n),str(exit_code)],expect=dict(exit_code=exit_code,stdout=dict(mode='json',value=[dict(pointer='/value',op='equals',value=expected)]),files=[dict(path='result.json',exists=True,json_checks=[dict(pointer='/value',op='equals',value=n*7)])],unchanged_paths=['data.txt']))
        first=case('actual result',number,0,number*7);spec=dict(cases=[first,case('intentional exit three',number+1,3,(number+1)*7),case('incorrect expectation',number+2,0,(number+2)*7+1)])
        plan=c.acceptance_plan(run,spec);result=c.acceptance_run(run,spec,plan['sha256'])
        assert not result['passed'] and [r['passed'] for r in result['cases']]==[True,True,False]
        assert result['cases'][1]['runner_suite_passed'] is False and result['source_unchanged']
        assert c.acceptance_report(result['id'])['cases'][2]['checks']
        good=dict(cases=[first]);recipe=c.create_acceptance_recipe(run,'Actual arithmetic acceptance',good);planned=c.recipe_plan(run,recipe['id']);passing=c.run_recipe(run,recipe['id'],planned['sha256'])
        assert passing['passed'] and passing['origin']['recipe']==recipe['id']
        unlike=c.acceptance_compare(passing['id'],result['id']);assert not unlike['comparable'] and unlike['regressions']==0
        assert c.write(run,'program.py',program.replace('* 7','* 8'))['allowed']
        changed=c.acceptance_plan(run,good);failing=c.acceptance_run(run,good,changed['sha256']);assert not failing['passed']
        regression=c.acceptance_compare(passing['id'],failing['id'],review=True)
        assert regression['comparable'] and regression['regressions']==1 and regression['review']['response']
        child=passing['cases'][0]['test_run'];c.policy_set(child,dict(POLICY_DEFAULT,blocked=['read']),0)
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.acceptance_report(passing['id'])
        job=next(j for j in c.jobs() if j['operation']=='recipe-run')
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.job(job['id'])
        c.policy_set(child,dict(POLICY_DEFAULT),1)
        path=server.app.directory/'acceptance_runs'/(passing['id']+'.json');raw=path.read_bytes();altered=json.loads(raw);altered['passed']=False;path.write_text(json.dumps(altered))
        with pytest.raises(ValueError,match='RECORD_CORRUPT'):c.acceptance_report(passing['id'])
        path.write_bytes(raw)
        assert (repo/'program.py').read_text()==program and server.app.ledger.verify()['valid']
        (tmp_path/'assurance-gpu-evidence.json').write_text(json.dumps(dict(actual_input=number,contract_violation=actual,acceptance=result,recipe=recipe,passing=passing,failing=failing,comparison=regression),indent=2))
    finally:server.shutdown();server.server_close();server.app.close();thread.join()


def test_real_agent_experiment_uses_independent_unseen_inputs(tmp_path):
    a=secrets.randbelow(1000)+100;b=secrets.randbelow(1000)+200
    repo=tmp_path/'repository';repo.mkdir();(repo/'total.py').write_text('print(0)\n');(repo/'input.txt').write_text('Actual pinned operator input\n')
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        c=Client(server.server_port,timeout=300);run=c.create(repo)['id'];c.set_workspace_contract(run,dict(DEFAULT,protected_paths=['input.txt']),0)
        task=f'Update total.py to print the numeric sum of ALL integer command-line arguments, using sys.argv. Do not hardcode a result. Read total.py, write the complete implementation, run python total.py {a} {b}, then finish with the actual outcome. Do not list or search. Preserve input.txt.'
        spec=dict(cases=[dict(name='requested inputs',argv=['python','total.py',str(a),str(b)],expect=dict(exit_code=0,stdout=dict(mode='exact',value=str(a+b)+'\n'),unchanged_paths=['input.txt'])),dict(name='independent unseen inputs',argv=['python','total.py',str(a+3),str(b+9)],expect=dict(exit_code=0,stdout=dict(mode='exact',value=str(a+b+12)+'\n'),unchanged_paths=['input.txt']))])
        plan=c.agent_experiment_plan(run,task,spec,5);result=c.agent_experiment(run,task,spec,plan['sha256'],5)
        assert result['passed'] and result['source_unchanged'] and result['verification_status']=='EXECUTED'
        actual=c.acceptance_report(result['acceptance']);assert all(r['passed'] for r in actual['cases'])
        assert actual['plan']['spec']==spec and (repo/'total.py').read_text()=='print(0)\n'
        assert (server.app.directory/'runs'/run/'workspace/total.py').read_text()=='print(0)\n'
        assert c.agent_experiment_report(result['id'])['acceptance']==actual['id']
        assert server.app.gpu.meta['gpu_evidence']=='offloaded 29/29 layers to GPU'
        c.policy_set(result['agent_run'],dict(POLICY_DEFAULT,blocked=['read']),0)
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.agent_experiment_report(result['id'])
        job=next(j for j in c.jobs() if j['operation']=='agent-experiment')
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.job(job['id'])
        assert server.app.ledger.verify()['valid']
        (tmp_path/'agent-assurance-gpu-evidence.json').write_text(json.dumps(dict(actual_inputs=[a,b],plan=plan,result=result,independent_acceptance=actual),indent=2))
    finally:server.shutdown();server.server_close();server.app.close();thread.join()


def test_real_gpu_mutation_detection_and_api_review(tmp_path):
    n=secrets.randbelow(4000)+200;repo=tmp_path/'repository';repo.mkdir()
    library='def scale(value, factor=2):\n    return value * factor\n'
    (repo/'calc.py').write_text(library);(repo/'main.py').write_text('import sys\nfrom calc import scale\nprint(scale(int(sys.argv[1])))\n')
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        c=Client(server.server_port,timeout=300);run=c.create(repo)['id'];cp=c.checkpoint(run)
        spec=dict(cases=[dict(name='actual multiplication',argv=['python','main.py',str(n)],expect=dict(exit_code=0,stdout=dict(mode='exact',value=str(n*2)+'\n')))])
        objective='Make scale return value * factor + 1 instead of value * factor, keeping the existing function name, parameters and factor default. Only calc.py may change.'
        plan=c.mutation_plan(run,objective,['calc.py'],spec,1);actual=c.mutation_run(run,objective,['calc.py'],spec,plan['sha256'],1)
        assert actual['status']=='COMPLETE' and actual['counts']['DETECTED']==1 and actual['detected_fraction']==1 and actual['source_unchanged']
        assert c.mutation_report(actual['id'])['baseline']==actual['baseline'] and (repo/'calc.py').read_text()==library
        assert c.write(run,'calc.py','def scale(value, factor, *, extra):\n    return value * factor + extra\n')['allowed']
        delta=c.api_diff(run,cp['id'],paths=['calc.py'],review=True)
        assert delta['potential_breaking'] and delta['summary_status']=='AVAILABLE' and delta['review']['response']
        assert c.api_diff_report(delta['id'])['changed'] and delta['review']['meta']['gpu_evidence']=='offloaded 29/29 layers to GPU'
        c.policy_set(run,dict(POLICY_DEFAULT,blocked=['read']),0)
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.mutation_report(actual['id'])
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.api_diff_report(delta['id'])
        assert server.app.ledger.verify()['valid']
        (tmp_path/'mutation-api-gpu-evidence.json').write_text(json.dumps(dict(actual_input=n,plan=plan,campaign=actual,api_delta=delta),indent=2))
    finally:server.shutdown();server.server_close();server.app.close();thread.join()
