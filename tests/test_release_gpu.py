"""Actual HTTP, CUDA, LPAC and ZIP lifecycle; no generated result is replaced."""
import json,os,secrets,threading,zipfile
from pathlib import Path
import pytest
from sandbox_app.client import Client
from sandbox_app.web import make_server
from sandbox_app.common import Denied,digest
from sandbox_app import checkpoints
from test_dependencies import build_wheel

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('SANDBOX_GPU_TESTS')!='1',reason='Actual GPU integration is opt-in')]

def test_actual_gpu_release_lifecycle_over_http(repository,tmp_path):
    number=secrets.randbelow(8000)+20000
    (repository/'main.py').write_text('from helper import VALUE\nprint(VALUE)\n')
    (repository/'helper.py').write_text(f'VALUE={number}\n')
    (repository/'notes.txt').write_text('A temporary repository note.\n')
    (repository/'fail.py').write_text('raise SystemExit(3)\n')
    (repository/'mutates.py').write_text('from pathlib import Path\nPath("helper.py").write_text("VALUE=0\\n")\nprint("changed the test copy")\n')
    wheel,allowlist=build_wheel(repository)
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        client=Client(server.server_port,timeout=240);run=client.create(repository)['id'];work=server.app.directory/'runs'/run/'workspace'
        assert server.app.wheel(run,wheel.name,allowlist,install=True)['installed']
        original=checkpoints.manifest(work)
        graph=client.import_graph(run,'main.py');assert graph['reachable']==['helper.py','main.py']
        answer=client.ask_related(run,'main.py','What exact integer will main.py print using its local helper?')
        assert str(number) in answer['response'] and len(answer['context'])==2,answer
        cp=client.checkpoint(run)
        changes=[dict(path='helper.py',before_sha256=digest(work/'helper.py'),content=f'VALUE={number+1}\n'),dict(path='notes.txt',before_sha256=digest(work/'notes.txt'),content=None)]
        patch_plan=client.patch_plan(run,changes);patched=client.patch_apply(run,changes,patch_plan['sha256']);assert patched.get('allowed'),patched
        active=patched['run'];suite=client.suite(active,[['python','main.py']]);assert suite['passed'],suite
        assert client.dependencies(active)['consistent']
        assert suite['steps'][0]['result']['stdout'].strip()==str(number+1)
        release_plan=client.release_plan(active,cp['id'],suite['id']);assert release_plan.get('sha256'),release_plan
        assessments=sum(e['payload']['kind']=='gpu_assessment' for e in server.app.ledger.events())
        assert client.release_create(active,cp['id'],suite['id'],'0'*64)['code']=='STALE_PLAN'
        assert assessments==sum(e['payload']['kind']=='gpu_assessment' for e in server.app.ledger.events())
        release=client.release_create(active,cp['id'],suite['id'],release_plan['sha256']);assert release.get('id'),release
        verified=client.release_check(release['id']);assert verified['valid'] and verified['authenticated'] is None
        exported=tmp_path/'actual-release.zip';client.release_export(release['id'],exported)
        assert server.app.release_check(release['id'],exported)['valid']
        with zipfile.ZipFile(exported) as archive:
            assert set(archive.namelist())=={'manifest.json','files/helper.py'}
            assert archive.read('files/helper.py').decode()==f'VALUE={number+1}\n'
            assert json.loads(archive.read('manifest.json'))['plan']['removed'][0]['path']=='notes.txt'
        with pytest.raises(FileExistsError):client.release_export(release['id'],exported)
        exported.write_bytes(exported.read_bytes()+b'actual changed archive bytes')
        with pytest.raises(Denied) as e:server.app.release_check(release['id'],exported)
        assert e.value.code=='RELEASE_CORRUPT'
        assert client.write(active,'README.md','# Actual later documentation change\n')['allowed']
        assert client.release_create(active,cp['id'],suite['id'],release_plan['sha256'])['code']=='STALE_SUITE'
        assert client.release_check(release['id'])['valid'] # Historical artifact remains the same actual bytes.
        failure=client.suite(active,[['python','fail.py']]);assert failure['passed'] is False and failure['steps'][0]['result']['exit_code']==3
        assert client.release_plan(active,cp['id'],failure['id'])['code']=='FAILED_SUITE'
        mutating=client.suite(active,[['python','mutates.py']]);assert mutating['passed']
        assert client.release_plan(active,cp['id'],mutating['id'])['code']=='MUTATING_SUITE'
        assert client.write(active,'.packages/local_arithmetic/__init__.py','def total(values):\n return 0\n')['allowed']
        inventory=client.dependencies(active)
        assert not inventory['consistent'] and any(i['code']=='MODIFIED' for i in inventory['issues'])
        passing_with_drift=client.suite(active,[['python','main.py']]);assert passing_with_drift['passed']
        assert client.release_plan(active,cp['id'],passing_with_drift['id'])['code']=='DEPENDENCY_DRIFT'
        assert checkpoints.manifest(work)==original and server.app.ledger.verify()['valid']
        (tmp_path/'release-gpu-evidence.json').write_text(json.dumps(dict(actual_source_integer=number,answer=answer,graph=graph,patch=patched,passing_suite=suite,release=release,verification=verified,failed_suite=failure,mutating_suite=mutating,dependency_drift=inventory,passing_with_drift=passing_with_drift),indent=2))
    finally:server.shutdown();server.server_close();server.app.close();thread.join()
