import json,subprocess,sys
from pathlib import Path
from sandbox_app.common import ROOT

def test_actual_cli_entrypoint(repository,tmp_path):
    def run(*args):return subprocess.run([sys.executable,str(ROOT/'launch.py'),'--data',str(tmp_path/'state'),*args],capture_output=True,text=True,cwd=tmp_path,timeout=20)
    result=run('scan',str(repository));assert result.returncode==0,result.stdout+result.stderr
    result=run('create',str(repository));assert result.returncode==0,result.stdout+result.stderr
    identifier=json.loads(result.stdout)['id']
    result=run('run',identifier,'printenv');assert result.returncode==2 and json.loads(result.stdout)['code']=='SECRET'
    result=run('verify');assert result.returncode==0 and json.loads(result.stdout)['valid']
