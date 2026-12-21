"""Actual process exits at native filesystem publication boundaries."""
import json,subprocess,sys
from pathlib import Path
import pytest
from sandbox_app.engine import App
from sandbox_app.common import ROOT

@pytest.mark.parametrize('point',['before_workspace','before_activation'])
def test_real_process_publication_crash(repository,tmp_path,point):
    directory=tmp_path/'state';app=App(directory);run=app.create(repository)['id'];cp=app.checkpoint(run);app.close()
    program=r'''
import json,os,sys
from pathlib import Path
sys.path[:0]=[sys.argv[1],str(Path(sys.argv[1])/'vendor')]
from sandbox_app.engine import App
app=App(sys.argv[2]);checkpoint=sys.argv[3];point=sys.argv[4]
def fault(event,args):
    if event!='os.rename':return
    src,dest=args[:2];src=Path(src);dest=Path(dest)
    if point=='before_workspace' and src.name=='workspace' and dest.name=='workspace':os._exit(73)
    if point=='before_activation' and src.name=='run.tmp':
        value=json.loads(src.read_text())
        if value.get('state')=='READY' and 'publication' in value:os._exit(73)
sys.addaudithook(fault)
app.restore(checkpoint)
raise RuntimeError('Fault boundary not reached')
'''
    process=subprocess.run([sys.executable,'-c',program,str(ROOT),str(directory),cp['id'],point],capture_output=True,text=True,timeout=30)
    assert process.returncode==73,process.stderr
    app=App(directory)
    try:
        forks=[r for r in app.runs() if r['id']!=run];assert len(forks)==1 and forks[0]['state']=='PREPARED'
        result=app.recover(forks[0]['id'])
        if point=='before_activation':
            assert result['recovered'] and app.read(forks[0]['id'],'main.py')['text']
        else:assert result['code']=='RECOVERY'
        assert app.ledger.verify()['valid']
    finally:app.close()
