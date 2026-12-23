"""Genuine CUDA proposals and actual LPAC unittest execution over fresh source."""
import json,os,secrets,threading,hashlib,struct,zlib
from pathlib import Path
import pytest
from sandbox_app.client import Client
from sandbox_app.web import make_server
from sandbox_app.common import digest
from sandbox_app.policies import DEFAULT

pytestmark=[pytest.mark.gpu,pytest.mark.skipif(os.environ.get('SANDBOX_GPU_TESTS')!='1',reason='Actual local GPU integration is opt-in')]


def test_real_gpu_source_context_proposal_and_experiment(tmp_path):
    number=secrets.randbelow(7000)+11000
    repo=tmp_path/'repository';repo.mkdir()
    (repo/'config.py').write_text(f'OFFSET = {number}\n')
    (repo/'maths.py').write_text('from config import OFFSET\n\ndef adjust(value):\n    return value\n')
    (repo/'test_maths.py').write_text('import unittest\nfrom maths import adjust\nfrom config import OFFSET\nclass AdjustTests(unittest.TestCase):\n    def test_adjust(self):\n        self.assertEqual(adjust(9), 9 + OFFSET)\n')
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        c=Client(server.server_port,timeout=300);run=c.create(repo)['id'];work=server.app.directory/'runs'/run/'workspace';original=digest(work/'maths.py')
        answer=c.ask_focused(run,'Which exact integer literal is assigned to OFFSET in config.py?')
        assert str(number) in answer['response'] and answer['context']
        assert answer['meta']['gpu_evidence']=='offloaded 29/29 layers to GPU'
        plan=c.test_plan(run,['maths.py']);assert plan['selected_tests'][0]['method']=='test_adjust'
        proposal=c.propose_change(run,'Fix adjust(value) to return value + OFFSET using the existing config import. Preserve the function name and argument. Add a short real docstring explaining the behavior. Change only maths.py. Do not modify config.py or tests. Do not claim tests ran.',['maths.py'])
        assert proposal['changes'] and proposal['model']['response'] and proposal['model']['meta']['gpu_evidence']=='offloaded 29/29 layers to GPU'
        assert c.proposal(proposal['id'])['plan']['sha256']==proposal['plan']['sha256']
        assert digest(work/'maths.py')==original and not list((server.app.directory/'runs').glob('*/workspace/__pycache__'))
        experiment=c.change_experiment(run,proposal['id'],proposal['plan']['sha256'],plan['commands'])
        assert experiment['passed'] and experiment['source_unchanged']
        suite=c.suite_report(experiment['suite'])
        assert suite['steps'][0]['result']['executed'] and suite['steps'][0]['result']['exit_code']==0
        assert 'Ran 1 test' in suite['steps'][0]['result']['stderr'] and c.experiment(experiment['id'])['passed']
        assert digest(work/'maths.py')==original and (repo/'maths.py').read_text()=='from config import OFFSET\n\ndef adjust(value):\n    return value\n'
        changed=experiment['proposed_run'];target_plan=c.test_plan(changed,['maths.py'])
        targeted=c.test_run(changed,['maths.py'],target_plan['sha256'])
        assert targeted['passed'] and c.test_report(targeted['id'])['suite']==targeted['suite']
        created=c.propose_change(run,'Create report.py as a complete runnable Python script that imports OFFSET from config and prints the actual sum(range(OFFSET)). Do not hardcode the computed answer. Change only report.py; do not modify config or tests.',['report.py'],paths=['config.py'])
        assert created['changes'][0]['before_sha256'] is None
        new_file_experiment=c.change_experiment(run,created['id'],created['plan']['sha256'],[['python','report.py']])
        actual_new_suite=c.suite_report(new_file_experiment['suite'])
        assert new_file_experiment['passed'] and actual_new_suite['steps'][0]['result']['stdout'].strip()==str(sum(range(number)))
        assert not (work/'report.py').exists() and not (repo/'report.py').exists()
        c.policy_set(run,dict(DEFAULT,output_bytes=4096),0)
        with pytest.raises(RuntimeError,match='STALE_POLICY'):c.apply_proposal(run,proposal['id'],proposal['plan']['sha256'])
        c.policy_set(run,dict(DEFAULT,blocked=['read']),1)
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.proposal(proposal['id'])
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.experiment(experiment['id'])
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.test_report(targeted['id'])
        c.policy_set(run,dict(DEFAULT),2)
        record_path=server.app.directory/'proposals'/(proposal['id']+'.json');raw=record_path.read_bytes();value=json.loads(raw);value['changes'][0]['content']='print(0)\n';record_path.write_text(json.dumps(value))
        with pytest.raises(ValueError,match='RECORD_CORRUPT'):c.proposal(proposal['id'])
        record_path.write_bytes(raw)
        assert server.app.ledger.verify()['valid']
        (tmp_path/'coding-gpu-evidence.json').write_text(json.dumps(dict(actual_offset=number,answer=answer,proposal=proposal,experiment=experiment,targeted=targeted,actual_suite=suite,new_file_proposal=created,new_file_experiment=new_file_experiment,new_file_suite=actual_new_suite),indent=2))
    finally:server.shutdown();server.server_close();server.app.close();thread.join()


def test_real_failed_execution_drives_gpu_repair_proposal(tmp_path):
    number=secrets.randbelow(4000)+17000
    repo=tmp_path/'repository';repo.mkdir()
    (repo/'maths.py').write_text(f'OFFSET = {number}\ndef adjust(value):\n    return value\n')
    (repo/'test_maths.py').write_text('import unittest\nfrom maths import adjust, OFFSET\nclass AdjustTests(unittest.TestCase):\n    def test_adjust(self):\n        self.assertEqual(adjust(7), 7 + OFFSET)\n')
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        c=Client(server.server_port,timeout=300);run=c.create(repo)['id'];original=(repo/'maths.py').read_bytes()
        # A real behavior-preserving refactor leaves a real pre-existing failing test.
        first=c.propose_change(run,'Add a concise docstring to adjust(value), describing its CURRENT behavior of returning value unchanged. Preserve all code behavior exactly, including the OFFSET assignment. Do not fix behavior or change tests.',['maths.py'])
        plan=c.test_plan(run,['maths.py']);failed=c.change_experiment(run,first['id'],first['plan']['sha256'],plan['commands'])
        assert not failed['passed'] and failed['suite']
        actual=c.suite_report(failed['suite'])
        assert actual['steps'][0]['result']['executed'] and actual['steps'][0]['result']['exit_code']!=0
        repair=c.repair_proposal(failed['id'],'Fix adjust(value) to satisfy the actual failed unittest: return value + OFFSET. Preserve the actual OFFSET integer and function interface. Change maths.py only; do not modify any tests.')
        assert repair['failure_evidence']['suite']==failed['suite'] and repair['run']==failed['proposed_run']
        repaired=c.change_experiment(repair['run'],repair['id'],repair['plan']['sha256'],plan['commands'])
        assert repaired['passed'] and repaired['source_unchanged']
        with pytest.raises(RuntimeError,match='NO_FAILURE_EVIDENCE'):c.repair_proposal(repaired['id'],'Explain the actual passing result')
        assert (repo/'maths.py').read_bytes()==original and server.app.ledger.verify()['valid']
        (tmp_path/'repair-gpu-evidence.json').write_text(json.dumps(dict(actual_offset=number,initial=first,failed=failed,actual_failure=actual,repair=repair,repaired=repaired),indent=2))
    finally:server.shutdown();server.server_close();server.app.close();thread.join()


def test_actual_failed_run_artifacts_capture_export_and_gpu_explanation(tmp_path):
    number=secrets.randbelow(4000)+7000;total=sum(range(number))
    repo=tmp_path/'repository';repo.mkdir()
    def chunk(kind,data):return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data)&0xffffffff)
    png=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(bytes([0,total%256,number%256,127])))+chunk(b'IEND',b'')
    (repo/'input.png').write_bytes(png)
    (repo/'produce.py').write_text(f'import json\nfrom pathlib import Path\nresult = sum(range({number}))\nPath("result.json").write_text(json.dumps({{"sum": result}}))\nPath("output.png").write_bytes(Path("input.png").read_bytes())\nprint(result)\nraise SystemExit(2)\n')
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        c=Client(server.server_port,timeout=300);run=c.create(repo)['id'];suite=c.suite(run,[['python','produce.py']])
        assert not suite['passed'] and suite['steps'][0]['result']['exit_code']==2
        inventory=c.suite_artifacts(suite['id']);assert {f['path'] for f in inventory['files']}=={'result.json','output.png'}
        capture=c.capture_artifacts(suite['id'],['result.json','output.png'],inventory['sha256'])
        assert capture['bytes']>len(png) and c.artifact_report(capture['id'])['suite']==suite['id']
        destination=tmp_path/'exported.png';exported=c.artifact_export(capture['id'],'output.png',destination)
        assert destination.read_bytes()==png and exported['sha256']==hashlib.sha256(png).hexdigest()
        with pytest.raises(FileExistsError):c.artifact_export(capture['id'],'output.png',destination)
        answer=c.explain_artifacts(capture['id'],'Which exact integer is stored under sum in the captured result.json?',['result.json'])
        assert str(total) in answer['response'] and answer['meta']['gpu_evidence']=='offloaded 29/29 layers to GPU'
        with pytest.raises(RuntimeError,match='ARTIFACT_CONTEXT'):c.explain_artifacts(capture['id'],'Describe this image',['output.png'])
        work=server.app.directory/'runs'/suite['test_run']/'workspace';(work/'result.json').write_text('{"changed_after_execution": true}')
        with pytest.raises(ValueError,match='ARTIFACT_STALE'):c.suite_artifacts(suite['id'])
        assert c.artifact_report(capture['id'])['suite']==suite['id']
        c.policy_set(suite['test_run'],dict(DEFAULT,blocked=['read']),0)
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.artifact_report(capture['id'])
        capture_job=next(j for j in c.jobs() if j['operation']=='artifact-capture')
        with pytest.raises(ValueError,match='POLICY_HOLD'):c.job(capture_job['id'])
        c.policy_set(suite['test_run'],dict(DEFAULT),1)
        blob=server.app.directory/'artifact_blobs'/exported['sha256'];original=blob.read_bytes();blob.write_bytes(original+b'changed')
        with pytest.raises(ValueError,match='ARTIFACT_CORRUPT'):c.artifact_report(capture['id'])
        blob.write_bytes(original)
        assert c.artifact_report(capture['id']) and server.app.ledger.verify()['valid']
        (tmp_path/'artifact-gpu-evidence.json').write_text(json.dumps(dict(actual_range=number,actual_sum=total,failed_suite=suite,inventory=inventory,capture=capture,answer=answer,export=exported),indent=2))
    finally:server.shutdown();server.server_close();server.app.close();thread.join()
