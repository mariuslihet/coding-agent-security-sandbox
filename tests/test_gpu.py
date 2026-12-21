"""Opt-in actual CUDA end-to-end checks; there are no model substitutes."""
import json,os,re
from pathlib import Path
import pytest
from sandbox_app.common import ROOT
from sandbox_app.common import Denied
from sandbox_app.engine import App

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('SANDBOX_GPU_TESTS')!='1',reason='Set SANDBOX_GPU_TESTS=1 for real CUDA inference')]

def test_actual_gpu_answer_command_and_agent(repository,tmp_path):
    app=App(tmp_path/'state');run=app.create(repository)['id']
    try:
        answer=app.question(run,'What actual files are present, and what security findings does the evidence contain?')
        offload=re.search(r'offloaded (\d+)/(\d+) layers to GPU',answer['meta']['gpu_evidence'])
        assert answer['response'].strip() and offload and offload[1]==offload[2] and int(offload[1])>0
        result=app.command(run,['python','main.py'],execute=True)
        assert result.get('executed') is True,result
        assert result['exit_code']==0 and result['stdout'].strip()=='10'
        outcome=app.agent(run,'Create a new file total.py that prints the integer sum of 11 and 17. Then verify it by running python total.py. Report actual results.',steps=4)
        assert any(s['action']=='write' and s['result'].get('allowed') for s in outcome['steps']),outcome
        assert (app.directory/'runs'/run/'workspace/total.py').is_file()
        assert any(s['action']=='run' and s['result'].get('executed') is True and s['result'].get('exit_code')==0 and s['result'].get('stdout','').strip()=='28' for s in outcome['steps']),outcome
        assert app.ledger.verify()['valid']
        app.gpu.timeout=.001
        with pytest.raises(Denied) as error:app.assess(dict(operation='question',question='Describe only the actual command results in the provided evidence.',results=[result['exit_code'],result['stdout']]))
        assert error.value.code=='GPU_UNAVAILABLE' and app.gpu.process is None
        (tmp_path/'gpu-evidence.json').write_text(json.dumps(dict(answer=answer,execution=result,agent=outcome,real_timeout=dict(code=error.value.code,message=str(error.value))),indent=2))
    finally: app.close()
