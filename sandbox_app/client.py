"""Standard-library client. All AI answers and decisions come from the server GPU."""
import json,time,urllib.request,urllib.error

class Client:
    def __init__(self,port=8790,timeout=180):
        if type(port)is not int or not 1<=port<=65535:raise ValueError('Invalid local port')
        self.base=f'http://127.0.0.1:{port}';self.timeout=timeout;self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));self.token=''
        self.token=self.request('/api/session')['token']
    def request(self,path,data=None):
        if not path.startswith('/api/') or '\r' in path or '\n' in path:raise ValueError('Only local API paths are supported')
        request=urllib.request.Request(self.base+path,data=json.dumps(data).encode() if data is not None else None,headers={'Content-Type':'application/json','X-Sandbox-Token':self.token})
        try:
            with self.opener.open(request,timeout=self.timeout) as response:return json.load(response)
        except urllib.error.HTTPError as error:
            try:body=json.loads(error.read(65536))
            except ValueError:raise
            raise ValueError(body.get('code','HTTP_'+str(error.code))+': '+body.get('error','Local API request failed')) from error
    def submit(self,operation,**data):return self.request('/api/task',dict(operation=operation,**data))
    def job(self,job):
        from urllib.parse import urlencode
        return self.request('/api/job-detail?'+urlencode(dict(id=job)))
    def jobs(self,status=None,limit=100):
        from urllib.parse import urlencode
        return self.request('/api/jobs?'+urlencode(dict(limit=limit,**({'status':status} if status else {}))))['jobs']
    def cancel(self,job):return self.request('/api/job-cancel',dict(id=job))
    def retry(self,job,data):return self.request('/api/job-retry',dict(id=job,input=data))
    def wait(self,job):
        end=time.monotonic()+self.timeout
        while time.monotonic()<end:
            state=self.job(job)
            if state['status'] in {'FAILED','CANCELLED','INTERRUPTED'}:
                error=state.get('error') or {};raise RuntimeError(error.get('code',state['status'])+': '+error.get('message','Task has no successful result'))
            if state['status']=='DONE':return state['result']
            time.sleep(.2)
        raise TimeoutError('Client wait expired; inspect the actual job '+job+' before submitting it again')
    def task(self,operation,**data):return self.wait(self.submit(operation,**data)['id'])
    def policy(self,run):
        from urllib.parse import urlencode
        return self.request('/api/policy?'+urlencode(dict(run=run)))
    def policy_set(self,run,value,expected_revision):return self.request('/api/policy',dict(run=run,policy=value,expected_revision=expected_revision))
    def findings(self,run):
        from urllib.parse import urlencode
        return self.request('/api/findings?'+urlencode(dict(run=run)))
    def sarif(self,run):
        from urllib.parse import urlencode
        return self.request('/api/sarif?'+urlencode(dict(run=run)))
    def scan_delta(self,run,checkpoint,review=False):
        from urllib.parse import urlencode
        return self.task('scan-delta-review',run=run,checkpoint=checkpoint) if review else self.request('/api/scan-delta?'+urlencode(dict(run=run,checkpoint=checkpoint)))
    def explain_finding(self,run,finding):return self.task('explain-finding',run=run,finding=finding)
    def search(self,run,query,patterns=None,case_sensitive=True,limit=100):return self.request('/api/search',dict(run=run,query=query,patterns=patterns,case_sensitive=case_sensitive,limit=limit))
    def compare_suites(self,baseline,candidate,review=False):
        from urllib.parse import urlencode
        return self.task('suite-compare-review',baseline=baseline,candidate=candidate) if review else self.request('/api/suite-compare?'+urlencode(dict(baseline=baseline,candidate=candidate)))
    def verification_plan(self,run,commands,repetitions=2):return self.request('/api/verification-plan',dict(run=run,commands=commands,repetitions=repetitions))
    def verification_run(self,run,commands,repetitions,expected_plan):return self.task('verification-run',run=run,commands=commands,repetitions=repetitions,expected_plan=expected_plan)
    def verification_report(self,verification):
        from urllib.parse import urlencode
        return self.request('/api/verification?'+urlencode(dict(id=verification)))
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
