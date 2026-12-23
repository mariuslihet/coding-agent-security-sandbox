import json,os,sqlite3,subprocess,sys,threading,time
from pathlib import Path
import pytest
from sandbox_app.engine import App
from sandbox_app.common import ROOT,Denied
from sandbox_app.tasks import TaskManager
from sandbox_app.policies import DEFAULT
from sandbox_app.runtime import Runtime
from sandbox_app.control import Cancelled

def wait(manager,job):
    end=time.monotonic()+20
    while time.monotonic()<end:
        value=manager.get(job)
        if value['status'] in {'DONE','FAILED','CANCELLED','INTERRUPTED'}:return value
        time.sleep(.025)
    raise AssertionError('Actual task did not finish')

@pytest.fixture
def active(repository,tmp_path):
    app=App(tmp_path/'state');run=app.create(repository)['id'];manager=TaskManager(app);app.tasks=manager
    try:yield app,run,manager
    finally:app.close()

def test_actual_job_idempotency_effects_and_tamper(active):
    app,run,m=active;data=dict(operation='check',run=run,argv=['printenv'],request_id='one-check')
    job=m.submit(data);result=wait(m,job['id'])
    assert result['status']=='DONE' and result['result']['code']=='SECRET' and app._gpu is None
    assert m.submit(data)['id']==job['id'] and len(m.listing())==1
    assert 'denied' in {e['kind'] for e in result['effects']['events']}
    with pytest.raises(Denied) as e:m.submit(dict(data,argv=['env']))
    assert e.value.code=='REQUEST_REUSE'
    with m.store.connect() as c:c.execute('UPDATE jobs SET result=? WHERE id=?',('{"allowed":true}',job['id']))
    with pytest.raises(Denied) as e:m.get(job['id'])
    assert e.value.code=='TASK_JOURNAL'

@pytest.mark.parametrize('field,value',[
 ('operation','run'),('payload_sha256','0'*64),('request_key','changed-id'),
 ('summary','{"run":"different"}'),('parent','0'*32),('created_ns',1),
 ('error','{"code":"altered"}'),('status','QUEUED'),
 ])
def test_actual_job_header_and_terminal_tamper_is_refused(active,field,value):
    app,run,m=active;job=m.submit(dict(operation='check',run=run,argv=['printenv']))
    assert wait(m,job['id'])['status']=='DONE'
    with m.store.connect() as c:c.execute('UPDATE jobs SET '+field+'=? WHERE id=?',(value,job['id']))
    with pytest.raises(Denied) as e:m.get(job['id'])
    assert e.value.code=='TASK_JOURNAL' and app._gpu is None

def test_real_queued_cancellation_and_stale_task(active):
    app,run,m=active
    with app.lock:
        first=m.submit(dict(operation='check',run=run,argv=['printenv']))
        second=m.submit(dict(operation='ask',run=run,question='Read actual source.'))
        cancelled=m.cancel(second['id'])
        assert cancelled['status']=='CANCELLED' and not cancelled['effects']['events']
    assert wait(m,first['id'])['result']['allowed'] is False
    job=m.submit(dict(operation='check',run=run,argv=['printenv'],expected_manifest='0'*64))
    result=wait(m,job['id']);assert result['status']=='FAILED' and result['error']['code']=='STALE_TASK'
    assert app._gpu is None

def test_queued_input_is_frozen_to_its_actual_digest(active):
    app,run,m=active;argv=['printenv']
    with app.lock:
        job=m.submit(dict(operation='check',run=run,argv=argv))
        argv.append('changed-after-submission')
    assert wait(m,job['id'])['result']['code']=='SECRET'
    events=[e for e in app.ledger.events() if e['payload'].get('task')==job['id'] and e['payload']['kind']=='denied']
    assert events[0]['payload']['data']['details']['argv']==['printenv']

def test_retry_requires_exact_resupplied_read_only_input(active):
    app,run,m=active
    with app.lock:
        job=m.submit(dict(operation='check',run=run,argv=['printenv']))
        m.cancel(job['id'])
    with pytest.raises(Denied) as e:m.retry(job['id'],dict(operation='check',run=run,argv=['env']))
    assert e.value.code=='RETRY_INPUT'
    retry=m.retry(job['id'],dict(operation='check',run=run,argv=['printenv']))
    assert retry['parent']==job['id'] and wait(m,retry['id'])['status']=='DONE'


def test_worker_waiting_for_engine_lock_remains_queued_and_cancels_immediately(active):
    app,run,m=active
    with app.lock:
        job=m.submit(dict(operation='check',run=run,argv=['printenv']))
        end=time.monotonic()+3
        while not m.queue.empty() and time.monotonic()<end:time.sleep(.01)
        assert m.queue.empty() and m.get(job['id'])['status']=='QUEUED'
        cancelled=m.cancel(job['id'])
        assert cancelled['status']=='CANCELLED' and not cancelled['effects']['events']
        assert job['id'] not in m.pending and job['id'] not in m.controls
    assert m.get(job['id'])['status']=='CANCELLED' and app._gpu is None


def test_repeated_queued_cancellation_does_not_accumulate_waiting_entries(active):
    app,run,m=active
    with app.lock:
        for _ in range(20):
            job=m.submit(dict(operation='check',run=run,argv=['printenv']))
            assert m.cancel(job['id'])['status']=='CANCELLED'
            assert m.queue.empty() and not m.pending
    assert m.health()['pending']==0 and app._gpu is None


def test_read_holds_cover_denied_results_and_failed_messages_but_not_status(active):
    app,run,m=active
    denied=m.submit(dict(operation='check',run=run,argv=['printenv']));assert wait(m,denied['id'])['result']['allowed'] is False
    failed=m.submit(dict(operation='ask',run=run,question=17));assert wait(m,failed['id'])['status']=='FAILED'
    app.policy_set(run,dict(DEFAULT,blocked=['read']),0)
    for identifier in (denied['id'],failed['id']):
        with pytest.raises(Denied) as e:m.get(identifier)
        assert e.value.code=='POLICY_HOLD'
    metadata=m.listing();error=next(r for r in metadata if r['id']==failed['id'])['error']
    assert error=={'code':'QUESTION'} and all('result' not in row for row in metadata)
    with app.lock:
        pending=m.submit(dict(operation='ask',run=run,question='Actual held source question'))
        assert m.cancel(pending['id'])['status']=='CANCELLED'
    assert app._gpu is None

def test_controls_inherit_and_cannot_be_weakened_by_fork(active):
    app,run,m=active;cp=app.checkpoint(run);fork=app.restore(cp['id'])['run']
    held=dict(DEFAULT,blocked=['write'],timeout_ms=250,output_bytes=512,agent_steps=1,scripts=['main.py'])
    app.policy_set(run,held,0)
    assert app.write(fork,'new.py','print(1)')['code']=='POLICY_HOLD'
    assert app.command(fork,['python','main.py'],execute=True)['code']=='POLICY_HOLD' and app._gpu is None
    app.policy_set(fork,dict(DEFAULT),0)
    assert app.policy(fork)['effective']['timeout_ms']==250 and app.write(fork,'new.py','print(1)')['code']=='POLICY_HOLD'
    with pytest.raises(Denied) as e:app.policy_set(run,dict(DEFAULT),0)
    assert e.value.code=='STALE_POLICY'
    with pytest.raises(Denied) as e:app.agent(fork,'Inspect actual source.',steps=2)
    assert e.value.code=='POLICY_LIMIT' and app._gpu is None
    app.policy_set(run,dict(DEFAULT),1)
    assert app.write(fork,'new.py','print(1)')['allowed']

def test_model_hold_and_script_constraints_precede_gpu(active):
    app,run,m=active;app.policy_set(run,dict(DEFAULT,blocked=['model']),0)
    with pytest.raises(Denied) as e:app.question(run,'What actual files exist?')
    assert e.value.code=='POLICY_HOLD'
    assert app.command(run,['python','main.py'])['code']=='POLICY_HOLD' and app._gpu is None
    app.policy_set(run,dict(DEFAULT,scripts=['tests/*.py','module:unittest']),1)
    assert app.command(run,['python','main.py'])['code']=='SCRIPT_POLICY' and app._gpu is None
    assert app.isolated_suite(run,[['python','main.py']])['code']=='SCRIPT_POLICY'
    assert app.verification_plan(run,[['python','main.py']],2)['code']=='SCRIPT_POLICY'
    assert not app.checkpoint_list()

def test_nonfinite_task_input_is_rejected_before_enqueue(active):
    app,run,m=active
    with pytest.raises(ValueError):m.submit(dict(operation='check',run=run,argv=['printenv'],extra=float('nan')))
    assert not m.listing() and app._gpu is None

@pytest.mark.parametrize('field',['run','checkpoint','suite','baseline','candidate'])
def test_malformed_task_identifiers_rejected_before_journaling(active,field):
    app,run,m=active
    with pytest.raises(Denied) as e:m.submit(dict(operation='gpu-start',**{field:{'invalid':'nested input'}}))
    assert e.value.code=='TASK_TARGET'
    assert not m.listing() and app._gpu is None

def test_real_whole_task_wall_budget(active):
    app,run,m=active
    job=m.submit(dict(operation='doctor',budget_seconds=1));result=wait(m,job['id'])
    assert result['status']=='CANCELLED' and result['error']['code']=='DEADLINE_EXCEEDED'
    assert result['result'] is None and app._gpu is None

def test_verification_plan_pins_source_controls_and_never_uses_model(active):
    app,run,m=active;commands=[['python','main.py']];plan=app.verification_plan(run,commands,2)
    assert plan['sha256'] and app._gpu is None
    assert app.verification_run(run,commands,2,'0'*64)['code']=='STALE_PLAN'
    app.policy_set(run,dict(DEFAULT,output_bytes=512),0)
    assert app.verification_plan(run,commands,2)['sha256']!=plan['sha256']
    assert app.verification_run(run,commands,2,plan['sha256'])['code']=='STALE_PLAN'
    assert app.verification_plan(run,commands,4)['code']=='VERIFICATION_LIMIT' and app._gpu is None

@pytest.mark.parametrize('bad',[dict(DEFAULT,timeout_ms=10001),dict(DEFAULT,output_bytes=True),dict(DEFAULT,blocked=[{}]),dict(DEFAULT,scripts=['../outside']),dict(DEFAULT,agent_steps=9)])
def test_invalid_controls_rejected(active,bad):
    app,run,m=active
    with pytest.raises(Denied):app.policy_set(run,bad,0)
    assert app.policy(run)['revision']==0

def test_actual_process_restart_marks_pending_tasks_interrupted(tmp_path):
    directory=tmp_path/'state';program=r'''
import json,os,sys,time
from pathlib import Path
sys.path[:0]=[sys.argv[1],str(Path(sys.argv[1])/'vendor')]
from sandbox_app.engine import App
from sandbox_app.tasks import TaskManager
app=App(sys.argv[2]);m=TaskManager(app);app.tasks=m
def crash(event,args):
    if event=='open' and str(args[0]).endswith('outside-canary.txt'):os._exit(73)
with app.lock:
    first=m.submit({'operation':'doctor'})
    second=m.submit({'operation':'run','run':'0'*32,'argv':['python','main.py']})
    Path(sys.argv[3]).write_text(json.dumps([first['id'],second['id']]))
    sys.addaudithook(crash)
while True:time.sleep(.1)
'''
    ids=tmp_path/'ids.json';p=subprocess.run([sys.executable,'-c',program,str(ROOT),str(directory),str(ids)],capture_output=True,text=True,timeout=30)
    assert p.returncode==73,p.stderr
    app=App(directory);m=TaskManager(app);app.tasks=m
    try:
        first,second=json.loads(ids.read_text())
        assert m.get(first)['status']==m.get(second)['status']=='INTERRUPTED'
        with pytest.raises(Denied) as e:m.retry(second,dict(operation='run',run='0'*32,argv=['python','main.py']))
        assert e.value.code=='RETRY_UNSAFE'
        retry=m.retry(first,dict(operation='doctor'))
        result=wait(m,retry['id']);assert result['status']=='DONE' and result['result']['ready']
        assert 'isolation_probe' in {e['kind'] for e in result['effects']['events']}
        assert app._gpu is None and app.ledger.verify()['valid']
    finally:app.close()

@pytest.mark.windows
def test_actual_native_cancellation_stops_process_and_writes(tmp_path):
    if os.name!='nt':pytest.skip('Windows native process cancellation')
    work=tmp_path/'workspace';work.mkdir();(work/'task.py').write_text('import time\nfrom pathlib import Path\nfor n in range(100):\n Path("counter.txt").write_text(str(n))\n time.sleep(.05)\nPath("late.txt").write_text("finished")\n')
    cancel=threading.Event();errors=[]
    def run():
        try:Runtime().execute(work,['-I','-S','task.py'],cancel_event=cancel)
        except Exception as e:errors.append(e)
    thread=threading.Thread(target=run);thread.start();end=time.monotonic()+10
    while not (work/'counter.txt').exists() and time.monotonic()<end:time.sleep(.025)
    cancel.set();thread.join(timeout=10)
    assert errors and isinstance(errors[0],Cancelled) and not thread.is_alive()
    time.sleep(.15);value=(work/'counter.txt').read_bytes();time.sleep(.25)
    assert value==(work/'counter.txt').read_bytes() and not (work/'late.txt').exists()
