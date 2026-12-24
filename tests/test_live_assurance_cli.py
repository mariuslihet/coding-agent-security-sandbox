"""Real subprocess CLI calls through the authenticated local HTTP service."""
import json,subprocess,sys,threading
from pathlib import Path
from sandbox_app.web import make_server
from sandbox_app.client import Client
from sandbox_app.contracts import DEFAULT


def test_actual_live_cli_contracts_plans_and_failed_task_without_gpu(repository,tmp_path):
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();root=Path(__file__).resolve().parents[1]
    try:
        c=Client(server.server_port);run=c.create(repository)['id'];cp=c.checkpoint(run)
        rules=tmp_path/'rules.json';rules.write_text(json.dumps(dict(DEFAULT,protected_paths=['README.md'])))
        spec=tmp_path/'criteria.json';spec.write_text(json.dumps(dict(cases=[dict(name='actual source command',argv=['python','main.py'],expect=dict(exit_code=0))])))
        def cli(*args,code=0):
            result=subprocess.run([sys.executable,'launch.py',*args,'--port',str(server.server_port)],cwd=root,capture_output=True,text=True,timeout=20)
            assert result.returncode==code,(result.stdout,result.stderr)
            return json.loads(result.stdout)
        contract=cli('contract-set',run,str(rules),'--expected-revision','0');assert contract['active']
        assert cli('workspace-contract',run)['sha256']==contract['sha256']
        assert cli('contract-check',run)['passed']
        plan=cli('acceptance-plan',run,str(spec));assert plan['sha256']
        recipe=cli('recipe-create',run,str(spec),'--title','Actual live recipe')
        assert cli('recipe',recipe['id'])['id']==recipe['id'] and cli('recipes','--run',run)['recipes']
        assert cli('recipe-plan',run,recipe['id'])['execution']['sha256']==plan['sha256']
        delta=cli('api-diff',run,cp['id']);assert cli('api-diff-report',delta['id'])['id']==delta['id']
        failure=cli('acceptance-run',run,str(spec),'--expected-plan','0'*64,code=2)
        assert 'STALE_PLAN' in failure['error']
        assert c.jobs()[0]['status']=='FAILED' and server.app._gpu is None
        conflict=cli('--data',str(tmp_path/'state'),'workspace-contract',run,code=2)
        assert conflict['code']=='CLI_STATE'
    finally:server.shutdown();server.server_close();server.app.close();thread.join()
