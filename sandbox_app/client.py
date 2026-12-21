"""Standard-library client. All AI answers and decisions come from the server GPU."""
import json,time,urllib.request

class Client:
    def __init__(self,port=8790,timeout=180):
        if type(port)is not int or not 1<=port<=65535:raise ValueError('Invalid local port')
        self.base=f'http://127.0.0.1:{port}';self.timeout=timeout;self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));self.token=''
        self.token=self.request('/api/session')['token']
    def request(self,path,data=None):
        if not path.startswith('/api/') or '\r' in path or '\n' in path:raise ValueError('Only local API paths are supported')
        request=urllib.request.Request(self.base+path,data=json.dumps(data).encode() if data is not None else None,headers={'Content-Type':'application/json','X-Sandbox-Token':self.token})
        with self.opener.open(request,timeout=self.timeout) as response:return json.load(response)
    def task(self,operation,**data):
        task=self.request('/api/task',dict(operation=operation,**data));end=time.monotonic()+self.timeout
        while time.monotonic()<end:
            state=self.request('/api/job?id='+task['id'])
            if state['status']=='FAILED':raise RuntimeError(state.get('code','ERROR')+': '+state['error'])
            if state['status']=='DONE':return state['result']
            time.sleep(.2)
        raise TimeoutError('Client wait expired; inspect the actual job '+task['id']+' before submitting it again')
    def create(self,repository):return self.request('/api/create',dict(repository=str(repository)))
    def status(self):return self.request('/api/status')
    def files(self,run):
        from urllib.parse import urlencode
        return self.request('/api/files?'+urlencode(dict(run=run)))
    def read(self,run,path):return self.request('/api/read',dict(run=run,path=path))
    def write(self,run,path,content):return self.request('/api/write',dict(run=run,path=path,content=content))
    def command(self,run,argv,execute=False):
        if type(execute)is not bool:raise ValueError('execute must be boolean')
        return self.task('run' if execute else 'check',run=run,argv=argv)
    def checkpoint(self,run,label=''):return self.request('/api/checkpoint',dict(run=run,label=label))
    def checkpoints(self):return self.request('/api/checkpoints')['checkpoints']
    def restore(self,checkpoint):return self.request('/api/restore',dict(checkpoint=checkpoint))
    def recover(self,run):return self.request('/api/recover',dict(run=run))
    def patch_plan(self,run,changes):return self.request('/api/patch-plan',dict(run=run,changes=changes))
    def patch_apply(self,run,changes,expected_plan):return self.task('patch-apply',run=run,changes=changes,expected_plan=expected_plan)
    def changes(self,run,checkpoint,review=False):
        from urllib.parse import urlencode
        if type(review)is not bool:raise ValueError('review must be boolean')
        return self.task('change-review',run=run,checkpoint=checkpoint) if review else self.request('/api/changes?'+urlencode(dict(run=run,checkpoint=checkpoint)))
    def suite(self,run,commands):return self.task('suite',run=run,commands=commands)
    def suite_report(self,suite):
        from urllib.parse import urlencode
        return self.request('/api/suite?'+urlencode(dict(id=suite)))
    def ask(self,run,question,paths=None):return self.task('ask',run=run,question=question,paths=paths or [])
    def import_graph(self,run,entry=None):
        from urllib.parse import urlencode
        return self.request('/api/import-graph?'+urlencode(dict(run=run,**({'entry':entry} if entry is not None else {}))))
    def ask_related(self,run,entry,question):return self.task('ask-related',run=run,entry=entry,question=question)
    def dependencies(self,run):
        from urllib.parse import urlencode
        return self.request('/api/dependencies?'+urlencode(dict(run=run)))
    def release_plan(self,run,checkpoint,suite):return self.request('/api/release-plan',dict(run=run,checkpoint=checkpoint,suite=suite))
    def release_create(self,run,checkpoint,suite,expected_plan):return self.task('release-create',run=run,checkpoint=checkpoint,suite=suite,expected_plan=expected_plan)
    def release_check(self,release):
        from urllib.parse import urlencode
        return self.request('/api/release?'+urlencode(dict(id=release)))
    def release_export(self,release,destination):
        import hashlib
        from pathlib import Path,PureWindowsPath
        from urllib.parse import urlencode
        target=Path(destination)
        if ':' in target.name or target.name.endswith((' ','.')) or PureWindowsPath(target.name).is_reserved():raise ValueError('Ambiguous or reserved export filename')
        report=self.release_check(release)
        request=urllib.request.Request(self.base+'/api/release-file?'+urlencode(dict(id=release)),headers={'X-Sandbox-Token':self.token})
        with self.opener.open(request,timeout=self.timeout) as response:data=response.read(40*1024*1024+1)
        if len(data)>40*1024*1024 or hashlib.sha256(data).hexdigest()!=report['archive_sha256']:raise ValueError('Downloaded archive digest mismatch')
        with target.open('xb') as f:f.write(data)
        return dict(id=release,bytes=len(data),sha256=report['archive_sha256'])
