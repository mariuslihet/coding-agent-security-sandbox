import json,os
from pathlib import Path
import pytest
from sandbox_app.common import ROOT
from sandbox_app.runtime import Runtime,doctor

pytestmark=pytest.mark.windows

@pytest.fixture(autouse=True)
def configured():
    if os.name!='nt' or not (ROOT/'local-runtime.json').exists():pytest.skip('Windows configured runtime required')

def test_live_boundary(tmp_path):
    evidence=doctor(tmp_path)
    assert evidence['ready'],evidence
    assert all(evidence['checks'].values())

def test_timeout_and_output_cap(tmp_path):
    work=tmp_path/'workspace';work.mkdir()
    (work/'wait.py').write_text('import time\ntime.sleep(10)')
    runtime=Runtime();result=runtime.execute(work,['-I','-S','wait.py'],timeout_ms=250)
    assert result['timed_out'] and result['latency_ms']<6000
    (work/'flood.py').write_text('while True: print("x"*4096,flush=True)')
    result=runtime.execute(work,['-I','-S','flood.py'],output_bytes=1024)
    assert result['output_limited'] and len(result['stdout'].encode())+len(result['stderr'].encode())<=1024

def test_real_execution_and_mutation(tmp_path):
    work=tmp_path/'workspace';work.mkdir()
    (work/'task.py').write_text('from pathlib import Path\nPath("result.txt").write_text(str(sum(range(100))))\nprint(Path("result.txt").read_text())')
    r=Runtime().execute(work,['-I','-S','task.py'])
    assert r['exit_code']==0 and r['stdout'].strip()=='4950'
    assert (work/'result.txt').read_text()=='4950'
