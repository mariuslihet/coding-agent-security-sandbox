"""Every generated answer below comes from actual verified CUDA inference."""
import json,os,secrets
from pathlib import Path
import pytest
from sandbox_app.engine import App
from sandbox_app.common import digest
from sandbox_app import checkpoints

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('SANDBOX_GPU_TESTS')!='1',reason='Actual local GPU integration is opt-in')]

def test_real_gpu_context_patch_changes_and_isolated_suites(repository,tmp_path):
    number=secrets.randbelow(8000)+10000
    (repository/'value.py').write_text(f'print({number})\n')
    app=App(tmp_path/'state');run=app.create(repository)['id'];work=app.directory/'runs'/run/'workspace';base=checkpoints.manifest(work)
    try:
        answer=app.question(run,'What exact integer literal does value.py print?',paths=['value.py'])
        assert str(number) in answer['response'] and answer['context'][0]['sha256']==digest(work/'value.py')
        cp=app.checkpoint(run,'before actual GPU-reviewed edits')
        changes=[dict(path='value.py',before_sha256=digest(work/'value.py'),content=f'from pathlib import Path\nPath("artifact.txt").write_text(str({number}+7))\nprint({number}+7)\n'),dict(path='fails.py',before_sha256=None,content='raise SystemExit(3)\n')]
        plan=app.patch_plan(run,changes);assert plan.get('sha256'),plan
        applied=app.patch_apply(run,changes,plan['sha256']);assert applied.get('allowed'),applied
        assert checkpoints.manifest(work)==base
        changed=app.change_report(applied['run'],cp['id'],review=True)
        assert len(changed['changes'])==2 and changed['review']['response']
        suite=app.isolated_suite(applied['run'],[['python','value.py']])
        assert suite['passed'] and suite['source_unchanged'] and suite['summary_status']=='AVAILABLE',suite
        assert suite['steps'][0]['result']['stdout'].strip()==str(number+7)
        assert (app.directory/'runs'/suite['test_run']/'workspace/artifact.txt').read_text()==str(number+7)
        assert not (app.directory/'runs'/applied['run']/'workspace/artifact.txt').exists()
        failed=app.isolated_suite(applied['run'],[['python','fails.py']])
        assert failed['passed'] is False and failed['steps'][0]['result']['exit_code']==3 and failed['source_unchanged'],failed
        assert failed['summary_status']=='AVAILABLE' and failed['review']['response']
        assert app.suite_report(suite['id'])['passed'] and not app.suite_report(failed['id'])['passed']
        fork=app.restore(cp['id']);assert app.change_report(fork['run'],cp['id'])['changes']==[]
        assert checkpoints.manifest(work)==base and app.ledger.verify()['valid']
        (tmp_path/'workflow-gpu-evidence.json').write_text(json.dumps(dict(actual_input_integer=number,answer=answer,patch=applied,change_review=changed,passing_suite=suite,failing_suite=failed,restored=fork),indent=2))
    finally:app.close()
