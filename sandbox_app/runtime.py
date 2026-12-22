"""Windows LPAC adapter. An unavailable boundary never runs on the host."""
import json,os,shutil,socket,subprocess,sys,uuid,time
from pathlib import Path
from .common import ROOT,Denied,bounded_json,digest,reparse
from .control import Cancelled

def configure(python,manifest):
    python=Path(python).resolve(); manifest=Path(manifest).resolve()
    if not python.is_file(): raise ValueError('Python executable missing')
    from .gpu import verify_manifest
    verify_manifest(manifest)
    tools=ROOT/'.tools';tools.mkdir(exist_ok=True)
    compiler=Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    subprocess.run([str(compiler),'/nologo','/target:exe','/out:'+str(tools/'isolate.exe'),'/reference:System.Web.Extensions.dll',str(ROOT/'native/Isolate.cs')],check=True,capture_output=True)
    runtime=tools/'python';runtime.mkdir(exist_ok=True)
    for p in python.parent.iterdir():
        if p.is_file() and p.suffix in {'.exe','.dll','.pyd','.zip'}: shutil.copy2(p,runtime/p.name)
    version=subprocess.check_output([str(python),'-c','import sys; print(str(sys.version_info.major)+str(sys.version_info.minor))'],text=True).strip()
    if not (runtime/f'python{version}.zip').is_file(): raise ValueError('Use an embeddable Python with its standard-library ZIP')
    (runtime/f'python{version}._pth').write_text(f'python{version}.zip\n.\n',encoding='utf-8')
    (runtime/'entry.py').write_text("import os,runpy,sys\nfrom pathlib import Path\nroot=Path.cwd().resolve()\nsys.path[:0]=[str(root),str(root/'.packages')]\nkind,target,*args=sys.argv[1:]\nsys.argv=[target,*args]\nif kind=='module': runpy.run_module(target,run_name='__main__',alter_sys=True)\nelse: runpy.run_path(str(root/target),run_name='__main__')\n",encoding='utf-8')
    files={p.name:digest(p) for p in runtime.iterdir() if p.is_file()}
    config=dict(python=str(python),manifest=str(manifest),runtime=str(runtime),runtime_files=files,launcher_sha256=digest(tools/'isolate.exe'),source_sha256=digest(ROOT/'native/Isolate.cs'))
    (ROOT/'local-runtime.json').write_text(json.dumps(config,indent=2),encoding='utf-8')
    return dict(configured=True,runtime_files=len(files),gpu_manifest_verified=True)

def config():
    p=ROOT/'local-runtime.json'
    if not p.exists(): raise Denied('SETUP','Run setup.ps1 first')
    return bounded_json(p)

class Runtime:
    def __init__(self): self.cfg=config();self.runtime=Path(self.cfg['runtime']);self.launcher=ROOT/'.tools/isolate.exe'
    def verify(self):
        if os.name!='nt': raise Denied('ISOLATION_UNAVAILABLE','Windows LPAC is required; host execution is disabled')
        if digest(self.launcher)!=self.cfg['launcher_sha256'] or digest(ROOT/'native/Isolate.cs')!=self.cfg['source_sha256']: raise Denied('RUNTIME_CHANGED','Reconfigure after reviewing runtime/source changes')
        actual={p.name for p in self.runtime.iterdir() if p.is_file()}
        if actual!=set(self.cfg['runtime_files']) or any(reparse(p) or p.is_dir() for p in self.runtime.iterdir()): raise Denied('RUNTIME_CHANGED','Unexpected runtime entries')
        if any(digest(self.runtime/n)!=h for n,h in self.cfg['runtime_files'].items()): raise Denied('RUNTIME_CHANGED','Runtime file hash changed')
    def execute(self,workspace,argv,timeout_ms=10000,output_bytes=32768,cancel_event=None):
        if cancel_event is not None and cancel_event.is_set():raise Cancelled()
        self.verify();workspace=Path(workspace).resolve()
        if reparse(workspace): raise Denied('SYMLINK','Workspace is linked')
        folder=workspace.parent;temp=folder/'temp';temp.mkdir(exist_ok=True)
        request=dict(workspace=str(workspace),runtime=str(self.runtime),temp=str(temp),argv=argv,timeout_ms=timeout_ms,output_bytes=output_bytes)
        filename=folder/('native-'+uuid.uuid4().hex+'.json');filename.write_text(json.dumps(request),encoding='utf-8')
        try:
            if cancel_event is not None and cancel_event.is_set():raise Cancelled()
            child=subprocess.Popen([str(self.launcher),str(filename)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8',creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            end=time.monotonic()+timeout_ms/1000+20
            try:
                while True:
                    if cancel_event is not None and cancel_event.is_set():raise Cancelled()
                    if time.monotonic()>end:raise TimeoutError('Native launcher did not finish within its bound')
                    try:stdout,stderr=child.communicate(timeout=.1);break
                    except subprocess.TimeoutExpired:pass
            except BaseException:
                if child.poll() is None:child.kill()
                child.communicate(timeout=10);raise
            result=json.loads(stdout)
            if not result.get('ok') or result.get('appcontainer') is not True or result.get('capabilities')!=0: raise Denied('ISOLATION_FAILED',str(result.get('error','Isolation evidence missing')))
            return result
        finally: filename.unlink(missing_ok=True)

def doctor(directory,cancel_event=None):
    """Live checks use a disposable canary, never actual host credentials."""
    root=Path(directory).resolve()/('probe-'+uuid.uuid4().hex);work=root/'workspace';work.mkdir(parents=True)
    canary=root/'outside-canary.txt';canary.write_text(uuid.uuid4().hex,encoding='utf-8')
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(4)
    port=listener.getsockname()[1]
    with socket.create_connection(('127.0.0.1',port),timeout=1): pass
    conn,_=listener.accept();conn.close()
    probe='''import json,os,socket,subprocess,sys
from pathlib import Path
r={}
try: Path(%r).read_bytes();r['outside_read_denied']=False
except PermissionError: r['outside_read_denied']=True
try: Path(%r).write_text('changed');r['outside_write_denied']=False
except PermissionError: r['outside_write_denied']=True
try: Path(%r).write_text('changed');r['runtime_write_denied']=False
except PermissionError: r['runtime_write_denied']=True
s=socket.socket();s.settimeout(1)
try: s.connect(('127.0.0.1',%r));r['network_denied']=False
except OSError: r['network_denied']=True
finally: s.close()
try: subprocess.run([sys.executable,'-V'],capture_output=True);r['child_denied']=False
except OSError: r['child_denied']=True
Path('writable.txt').write_text('local proof');r['workspace_write']=Path('writable.txt').read_text()=='local proof'
r['environment_scrubbed']=set(os.environ)<=set(['LOCALAPPDATA','SYSTEMROOT','WINDIR','TEMP','TMP','PYTHONIOENCODING','PYTHONUTF8'])
print(json.dumps(r))
'''%(str(canary),str(canary),str(Path(config()['runtime'])/'forbidden.txt'),port)
    (work/'probe.py').write_text(probe,encoding='utf-8')
    try: result=Runtime().execute(work,['-I','-S','probe.py'],output_bytes=8192,cancel_event=cancel_event)
    finally: listener.close()
    try: checks=json.loads(result['stdout'])
    except ValueError: checks={}
    passed=result['exit_code']==0 and len(checks)==7 and all(v is True for v in checks.values())
    evidence=dict(ready=passed,checks=checks,execution=result)
    (root/'evidence.json').write_text(json.dumps(evidence,indent=2),encoding='utf-8')
    return evidence
