import hashlib,json,zipfile
import pytest
from sandbox_app.dependencies import wheel_plan,inspect_requirements
from sandbox_app.common import Denied
from sandbox_app.engine import App

def build_wheel(root,extra=None):
    wheel=root/'local_arithmetic-1.0.0-py3-none-any.whl'
    with zipfile.ZipFile(wheel,'w') as z:
        z.writestr('local_arithmetic/__init__.py','def total(values):\n    return sum(values)\n')
        z.writestr('local_arithmetic-1.0.0.dist-info/METADATA','Metadata-Version: 2.1\nName: local-arithmetic\nVersion: 1.0.0\n')
        z.writestr('local_arithmetic-1.0.0.dist-info/WHEEL','Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n')
        if extra:z.writestr(*extra)
    allow=root.parent/'wheel-allowlist.json';allow.write_text(json.dumps({wheel.name:dict(name='local-arithmetic',version='1.0.0',sha256=hashlib.sha256(wheel.read_bytes()).hexdigest())}))
    return wheel,allow

def test_actual_pure_python_wheel_gate(repository,tmp_path):
    wheel,allow=build_wheel(repository);plan=wheel_plan(repository,wheel.name,allow)
    assert plan['name']=='local-arithmetic'
    app=App(tmp_path/'state');run=app.create(repository)['id'];result=app.wheel(run,wheel.name,allow,install=True)
    assert result['installed']
    assert (app.directory/'runs'/run/'workspace/.packages/local_arithmetic/__init__.py').is_file()
    assert app.wheel(run,wheel.name,allow,install=True)['code']=='DEPENDENCY_COLLISION'
    assert app.ledger.verify()['valid']

@pytest.mark.parametrize('name',['../outside.py','startup.pth','package/native.pyd','pkg.data/scripts/hook.py'])
def test_unsafe_wheel_members_are_rejected(tmp_path,name):
    root=tmp_path/'repo';root.mkdir();wheel,allow=build_wheel(root,(name,'print(1)'))
    with pytest.raises(Denied):wheel_plan(root,wheel.name,allow)

def test_actual_changed_wheel_refused(tmp_path):
    root=tmp_path/'repo';root.mkdir();wheel,allow=build_wheel(root);wheel.write_bytes(wheel.read_bytes()+b'changed')
    with pytest.raises(Denied) as e:wheel_plan(root,wheel.name,allow)
    assert e.value.code=='DEPENDENCY_HASH'

def test_requirements_pins():
    assert inspect_requirements('local-arithmetic==1.0.0 --hash=sha256:'+'1'*64)==[]
    assert inspect_requirements('local-arithmetic>=1.0.0')
