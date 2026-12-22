"""Repeated observations come from independent real LPAC runs and actual GPU reviews."""
import json,os,threading
from pathlib import Path
import pytest
from sandbox_app.client import Client
from sandbox_app.web import make_server
from sandbox_app import checkpoints
from sandbox_app.common import Denied

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('SANDBOX_GPU_TESTS')!='1',reason='Actual GPU integration is opt-in')]

def test_real_repeated_verification_and_regression(repository,tmp_path):
    (repository/'clock.py').write_text('import time\nprint(time.time_ns())\n')
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        c=Client(server.server_port,timeout=300);run=c.create(repository)['id'];work=server.app.directory/'runs'/run/'workspace';original=checkpoints.manifest(work)
        commands=[['python','main.py']];plan=c.verification_plan(run,commands,2)
        first=c.verification_run(run,commands,2,plan['sha256'])
        assert first['passed'] and first['stable_observations'] and first['reproducible_pass'],first
        assert first['summary_status']=='AVAILABLE' and first['review']['response']
        assert c.verification_report(first['id'])['reproducible_pass']
        nondeterministic=[['python','clock.py']];clock_plan=c.verification_plan(run,nondeterministic,2)
        second=c.verification_run(run,nondeterministic,2,clock_plan['sha256'])
        assert second['passed'] and not second['stable_observations'] and not second['reproducible_pass'],second
        before=first['suites'][0]['id'];assert c.write(run,'main.py','raise SystemExit(3)\n')['allowed']
        failed=c.suite(run,commands);assert failed['passed'] is False
        comparison=c.compare_suites(before,failed['id'],review=True)
        assert comparison['comparable'] and comparison['regressions']==1 and comparison['review']['response']
        unmatched=c.compare_suites(before,second['suites'][0]['id']);assert not unmatched['comparable'] and not unmatched['comparisons']
        assert first['plan']['source_manifest']==checkpoints.fingerprint(original)
        path=server.app.directory/'verifications'/(first['id']+'.json');path.write_text('{}')
        with pytest.raises(ValueError,match='VERIFICATION_CORRUPT'):c.verification_report(first['id'])
        (tmp_path/'verification-gpu-evidence.json').write_text(json.dumps(dict(stable=first,varying=second,regression=comparison,unmatched=unmatched),indent=2))
    finally:server.shutdown();server.server_close();server.app.close();thread.join()
