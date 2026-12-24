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
    def api_diff(self,run,checkpoint,paths=None,include_private=False,review=False):return self.task('api-review',run=run,checkpoint=checkpoint,paths=paths,include_private=include_private) if review else self.request('/api/api-diff',dict(run=run,checkpoint=checkpoint,paths=paths,include_private=include_private))
    def api_diff_report(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/api-diff-report?'+urlencode(dict(id=identifier)))
    def mutation_plan(self,run,question,targets,spec,mutants=1):return self.request('/api/mutation-plan',dict(run=run,question=question,targets=targets,spec=spec,mutants=mutants))
    def mutation_run(self,run,question,targets,spec,expected_plan,mutants=1):return self.task('mutation-run',run=run,question=question,targets=targets,spec=spec,expected_plan=expected_plan,mutants=mutants)
    def mutation_report(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/mutation-report?'+urlencode(dict(id=identifier)))
    def workspace_contract(self,run):
        from urllib.parse import urlencode
        return self.request('/api/workspace-contract?'+urlencode(dict(run=run)))
    def set_workspace_contract(self,run,rules,expected_revision):return self.request('/api/contract-set',dict(run=run,rules=rules,expected_revision=expected_revision))
    def check_workspace_contract(self,run):
        from urllib.parse import urlencode
        return self.request('/api/contract-check?'+urlencode(dict(run=run)))
    def acceptance_plan(self,run,spec):return self.request('/api/acceptance-plan',dict(run=run,spec=spec))
    def acceptance_run(self,run,spec,expected_plan):return self.task('acceptance-run',run=run,spec=spec,expected_plan=expected_plan)
    def acceptance_report(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/acceptance?'+urlencode(dict(id=identifier)))
    def acceptance_compare(self,baseline,candidate,review=False):
        from urllib.parse import urlencode
        return self.task('acceptance-compare-review',baseline=baseline,candidate=candidate) if review else self.request('/api/acceptance-compare?'+urlencode(dict(baseline=baseline,candidate=candidate)))
    def create_acceptance_recipe(self,run,title,spec):return self.request('/api/recipe-create',dict(run=run,title=title,spec=spec))
    def acceptance_recipe(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/acceptance-recipe?'+urlencode(dict(id=identifier)))
    def acceptance_recipes(self,run=None):
        from urllib.parse import urlencode
        return self.request('/api/acceptance-recipes'+('?'+urlencode(dict(run=run)) if run else ''))['recipes']
    def recipe_plan(self,run,recipe):return self.request('/api/recipe-plan',dict(run=run,recipe=recipe))
    def run_recipe(self,run,recipe,expected_plan):return self.task('recipe-run',run=run,recipe=recipe,expected_plan=expected_plan)
    def agent_experiment_plan(self,run,question,spec,steps=4):return self.request('/api/agent-experiment-plan',dict(run=run,question=question,spec=spec,steps=steps))
    def agent_experiment(self,run,question,spec,expected_plan,steps=4):return self.task('agent-experiment',run=run,question=question,spec=spec,expected_plan=expected_plan,steps=steps)
    def agent_experiment_report(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/agent-experiment?'+urlencode(dict(id=identifier)))
    def symbols(self,run):
        from urllib.parse import urlencode
        return self.request('/api/symbols?'+urlencode(dict(run=run)))
    def symbol(self,run,identifier):
        from urllib.parse import urlencode
        return self.request('/api/symbol?'+urlencode(dict(run=run,id=identifier)))
    def read_range(self,run,path,start=1,end=None,expected_sha256=None):return self.request('/api/read-range',dict(run=run,path=path,start=start,end=end,expected_sha256=expected_sha256))
    def select_context(self,run,question,paths=None):return self.request('/api/context',dict(run=run,question=question,paths=paths))
    def ask_focused(self,run,question,paths=None):return self.task('ask-focused',run=run,question=question,paths=paths)
    def discover_tests(self,run):
        from urllib.parse import urlencode
        return self.request('/api/tests?'+urlencode(dict(run=run)))
    def test_plan(self,run,changed_paths,selectors=None):return self.request('/api/test-plan',dict(run=run,changed_paths=changed_paths,selectors=selectors))
    def test_impact(self,run,checkpoint,selectors=None):return self.request('/api/test-impact',dict(run=run,checkpoint=checkpoint,selectors=selectors))
    def test_run(self,run,changed_paths,expected_plan,selectors=None):return self.task('test-run',run=run,changed_paths=changed_paths,expected_plan=expected_plan,selectors=selectors)
    def test_report(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/test-report?'+urlencode(dict(id=identifier)))
    def propose_change(self,run,question,targets,paths=None,allow_deletions=False):return self.task('propose-change',run=run,question=question,targets=targets,paths=paths,allow_deletions=allow_deletions)
    def proposal(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/proposal?'+urlencode(dict(id=identifier)))
    def proposals(self,run=None):
        from urllib.parse import urlencode
        return self.request('/api/proposals'+('?'+urlencode(dict(run=run)) if run else ''))['proposals']
    def apply_proposal(self,run,proposal,expected_plan):return self.task('proposal-apply',run=run,proposal=proposal,expected_plan=expected_plan)
    def change_experiment(self,run,proposal,expected_plan,commands):return self.task('change-experiment',run=run,proposal=proposal,expected_plan=expected_plan,commands=commands)
    def experiment(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/experiment?'+urlencode(dict(id=identifier)))
    def repair_proposal(self,experiment,question,targets=None):return self.task('repair-proposal',experiment=experiment,question=question,targets=targets)
    def track_source(self,run,checkpoint=None):return self.request('/api/source-track',dict(run=run,checkpoint=checkpoint))
    def source_refresh_plan(self,run):
        from urllib.parse import urlencode
        return self.request('/api/source-refresh-plan?'+urlencode(dict(run=run)))
    def refresh_source(self,run,expected_plan):return self.task('source-refresh',run=run,expected_plan=expected_plan)
    def source_refresh_report(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/source-refresh-report?'+urlencode(dict(id=identifier)))
    def suite_artifacts(self,suite):
        from urllib.parse import urlencode
        return self.request('/api/suite-artifacts?'+urlencode(dict(id=suite)))
    def capture_artifacts(self,suite,paths,expected_inventory):return self.task('artifact-capture',suite=suite,paths=paths,expected_inventory=expected_inventory)
    def artifact_report(self,identifier):
        from urllib.parse import urlencode
        return self.request('/api/artifact-report?'+urlencode(dict(id=identifier)))
    def explain_artifacts(self,capture,question,paths):return self.task('artifact-ask',capture=capture,question=question,paths=paths)
    def artifact_export(self,capture,path,destination):
        import hashlib
        from pathlib import Path,PureWindowsPath
        from urllib.parse import urlencode
        target=Path(destination)
        if ':' in target.name or target.name.endswith((' ','.')) or PureWindowsPath(target.name).is_reserved():raise ValueError('Ambiguous or reserved export filename')
        report=self.artifact_report(capture);file=next((f for f in report['files'] if f['path']==path),None)
        if file is None:raise ValueError('Path is not a captured artifact')
        req=urllib.request.Request(self.base+'/api/artifact-file?'+urlencode(dict(id=capture,path=path)),headers={'X-Sandbox-Token':self.token})
        with self.opener.open(req,timeout=self.timeout) as response:raw=response.read(8*1024*1024+1)
        if len(raw)!=file['bytes'] or hashlib.sha256(raw).hexdigest()!=file['sha256']:raise ValueError('Actual artifact response differs from its capture receipt')
        with target.open('xb') as stream:stream.write(raw)
        return dict(capture=capture,path=path,output=str(target.resolve()),sha256=file['sha256'],bytes=len(raw))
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
