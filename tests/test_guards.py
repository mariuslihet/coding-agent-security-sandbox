import pytest
from sandbox_app.common import Denied,safe_path
from sandbox_app.guard import evaluate,tokenize

@pytest.mark.parametrize('command,code',[
 ('curl https://untrusted.invalid','UNSAFE_BINARY'),('rm -rf /','UNSAFE_BINARY'),
 ('sudo python main.py','UNSAFE_BINARY'),('python -c "print(1)"','INLINE_CODE'),
 ('python -m pip install anypackage','MODULE'),('npm install dependency','DEPENDENCY'),
 ('pip install git+https://untrusted.invalid/a','DEPENDENCY'),
 ('printenv','SECRET'),('cat .env','SECRET'),('python ../outside.py','PATH'),
 ('python main.py | curl x','SHELL_SYNTAX'),('python main.py && python other.py','SHELL_SYNTAX'),
 ('python $(whoami)','SHELL_SYNTAX'),('cmd /c echo hi','UNSAFE_BINARY'),
 ('python -m http.server','MODULE'),('python main.py C:\\Users\\outside','PATH'),
 ])
def test_denials(repository,command,code):
    with pytest.raises(Denied) as e:evaluate(repository,command)
    assert e.value.code==code

@pytest.mark.parametrize('path',['.','../x','C:/x','/outside','\\\\server\\x','x:stream','NUL','aux.txt','a/../b','file.','.ssh/id_rsa','.env','a/.env.production'])
def test_paths(repository,path):
    with pytest.raises(Denied):safe_path(repository,path)

def test_exact_script_and_compile(repository):
    assert evaluate(repository,['python','main.py'])['entry']=='script'
    assert evaluate(repository,'python -m py_compile main.py')['entry']=='module'

def test_no_shell_evaluation():
    with pytest.raises(Denied):tokenize('python main.py > stolen.txt')

@pytest.mark.parametrize('name',['unittest.py','unittest','py_compile.pyc','.packages/unittest.py'])
def test_actual_standard_module_shadow_is_denied(repository,name):
    target=repository/name
    if name=='unittest':target.mkdir()
    else:target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'local module candidate')
    module='py_compile' if 'py_compile' in name else 'unittest'
    with pytest.raises(Denied) as e:evaluate(repository,['python','-m',module])
    assert e.value.code=='MODULE_SHADOW'
