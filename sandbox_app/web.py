"""Loopback-only local service. All data is read from the real engine."""
import hmac,json,secrets,threading,uuid,socket
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse,parse_qs
from .common import ROOT,Denied,redact
from .engine import App
from .tasks import TaskManager

class LocalServer(ThreadingHTTPServer):
    allow_reuse_address=False
    def server_bind(self):
        if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()

def make_server(directory,port=8790):
    app=App(directory);token=secrets.token_urlsafe(32)
    try:manager=TaskManager(app);app.tasks=manager
    except BaseException:app.close();raise
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def valid_host(self):
            allowed={f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}
            return self.headers.get('Host') in allowed and (not self.headers.get('Origin') or self.headers['Origin'] in {'http://'+a for a in allowed}) and self.headers.get('Sec-Fetch-Site') not in {'cross-site'}
        def send(self,value,status=200,content='application/json'):
            raw=json.dumps(value,ensure_ascii=True).encode() if content=='application/json' else value
            self.send_response(status);self.send_header('Content-Type',content+'; charset=utf-8');self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");self.end_headers()
            try: self.wfile.write(raw)
            except (BrokenPipeError,ConnectionResetError): pass
        def do_GET(self):
            if not self.valid_host(): return self.send(dict(error='Invalid local origin'),403)
            parsed=urlparse(self.path);q=parse_qs(parsed.query);path=parsed.path
            if path in {'/','/style.css','/app.js'}:
                name={'/':'index.html','/style.css':'style.css','/app.js':'app.js'}[path];ctype={'/':'text/html','/style.css':'text/css','/app.js':'application/javascript'}[path];return self.send((ROOT/'sandbox_app/static'/name).read_bytes(),content=ctype)
            if path=='/api/session': return self.send(dict(token=token))
            if not hmac.compare_digest(self.headers.get('X-Sandbox-Token',''),token): return self.send(dict(error='Token required'),403)
            try:
                if path=='/api/status': result=app.status()
                elif path=='/api/events': result=app.ledger.events()[-500:]
                elif path=='/api/files': result=app.files(q.get('run',[''])[0])
                elif path=='/api/checkpoints':result=dict(checkpoints=app.checkpoint_list())
                elif path=='/api/changes':result=app.change_report(q.get('run',[''])[0],q.get('checkpoint',[''])[0])
                elif path=='/api/suite':result=app.suite_report(q.get('id',[''])[0])
                elif path=='/api/import-graph':result=app.import_graph(q.get('run',[''])[0],q.get('entry',[None])[0])
                elif path=='/api/dependencies':result=app.dependency_inventory(q.get('run',[''])[0])
                elif path=='/api/release':result=app.release_check(q.get('id',[''])[0])
                elif path=='/api/release-file':return self.send(app.release_bytes(q.get('id',[''])[0]),content='application/zip')
                elif path=='/api/jobs':result=dict(jobs=manager.listing(q.get('status',[None])[0],int(q.get('limit',['100'])[0])))
                elif path=='/api/job-detail':result=manager.get(q.get('id',[''])[0])
                elif path=='/api/policy':result=app.policy(q.get('run',[''])[0])
                elif path=='/api/findings':result=app.findings(q.get('run',[''])[0])
                elif path=='/api/sarif':result=app.sarif(q.get('run',[''])[0])
                elif path=='/api/scan-delta':result=app.scan_delta(q.get('run',[''])[0],q.get('checkpoint',[''])[0])
                elif path=='/api/suite-compare':result=app.compare_suites(q.get('baseline',[''])[0],q.get('candidate',[''])[0])
                elif path=='/api/verification':result=app.verification_report(q.get('id',[''])[0])
                elif path=='/api/symbols':result=app.symbols(q.get('run',[''])[0])
                elif path=='/api/symbol':result=app.symbol(q.get('run',[''])[0],q.get('id',[''])[0])
                elif path=='/api/tests':result=app.discover_tests(q.get('run',[''])[0])
                elif path=='/api/proposal':result=app.proposal(q.get('id',[''])[0])
                elif path=='/api/proposals':result=dict(proposals=app.proposals(q.get('run',[None])[0]))
                elif path=='/api/experiment':result=app.experiment(q.get('id',[''])[0])
                elif path=='/api/test-report':result=app.test_report(q.get('id',[''])[0])
                elif path=='/api/source-refresh-plan':result=app.source_refresh_plan(q.get('run',[''])[0])
                elif path=='/api/source-refresh-report':result=app.source_refresh_report(q.get('id',[''])[0])
                elif path=='/api/suite-artifacts':result=app.suite_artifacts(q.get('id',[''])[0])
                elif path=='/api/artifact-report':result=app.artifact_report(q.get('id',[''])[0])
                elif path=='/api/artifact-file':return self.send(app.artifact_bytes(q.get('id',[''])[0],q.get('path',[''])[0]),content='application/octet-stream')
                elif path=='/api/workspace-contract':result=app.workspace_contract(q.get('run',[''])[0])
                elif path=='/api/contract-check':result=app.check_workspace_contract(q.get('run',[''])[0])
                elif path=='/api/acceptance':result=app.acceptance_report(q.get('id',[''])[0])
                elif path=='/api/acceptance-compare':result=app.acceptance_compare(q.get('baseline',[''])[0],q.get('candidate',[''])[0])
                elif path=='/api/acceptance-recipe':result=app.acceptance_recipe(q.get('id',[''])[0])
                elif path=='/api/acceptance-recipes':result=dict(recipes=app.acceptance_recipes(q.get('run',[None])[0]))
                elif path=='/api/agent-experiment':result=app.agent_experiment_report(q.get('id',[''])[0])
                elif path=='/api/api-diff-report':result=app.api_diff_report(q.get('id',[''])[0])
                elif path=='/api/mutation-report':result=app.mutation_report(q.get('id',[''])[0])
                elif path=='/api/job':
                    result=manager.get(q.get('id',[''])[0])
                    if result['status'] in {'CANCELLED','INTERRUPTED'}:result=dict(result,terminal_status=result['status'],status='FAILED',code=result['status'],error=result['error']['message'] if result['error'] else result['status'])
                    elif result['status']=='FAILED':result=dict(result,code=result['error']['code'],error=result['error']['message'])
                else: return self.send(dict(error='Route not found'),404)
                self.send(result)
            except (ValueError,KeyError,OSError) as e: self.send(dict(error=redact(str(e)),code=getattr(e,'code','ERROR')),400)
        def do_POST(self):
            if not self.valid_host() or not hmac.compare_digest(self.headers.get('X-Sandbox-Token',''),token): return self.send(dict(error='Invalid local origin or token'),403)
            try:
                length=int(self.headers.get('Content-Length','0'))
                if self.headers.get('Content-Type','').split(';')[0]!='application/json' or not 1<=length<=131072: raise ValueError('Bounded JSON body required')
                data=json.loads(self.rfile.read(length));route=self.path
                if not isinstance(data,dict): raise ValueError('A JSON object is required')
                if route=='/api/create': return self.send(app.create(data['repository']))
                if route=='/api/read': return self.send(app.read(data['run'],data['path']))
                if route=='/api/write': return self.send(app.write(data['run'],data['path'],data['content']))
                if route=='/api/checkpoint':return self.send(app.checkpoint(data['run'],data.get('label','')))
                if route=='/api/restore':return self.send(app.restore(data['checkpoint']))
                if route=='/api/recover':return self.send(app.recover(data['run']))
                if route=='/api/patch-plan':return self.send(app.patch_plan(data['run'],data['changes']))
                if route=='/api/release-plan':return self.send(app.release_plan(data['run'],data['checkpoint'],data['suite']))
                if route=='/api/policy':return self.send(app.policy_set(data['run'],data['policy'],data['expected_revision']))
                if route=='/api/search':return self.send(app.search(data['run'],data['query'],data.get('patterns'),data.get('case_sensitive',True),data.get('limit',100)))
                if route=='/api/verification-plan':return self.send(app.verification_plan(data['run'],data['commands'],data.get('repetitions',2)))
                if route=='/api/read-range':return self.send(app.read_range(data['run'],data['path'],data.get('start',1),data.get('end'),data.get('expected_sha256')))
                if route=='/api/context':return self.send(app.select_context(data['run'],data['question'],data.get('paths')))
                if route=='/api/test-plan':return self.send(app.test_plan(data['run'],data['changed_paths'],data.get('selectors')))
                if route=='/api/test-impact':return self.send(app.test_impact(data['run'],data['checkpoint'],data.get('selectors')))
                if route=='/api/source-track':return self.send(app.track_source(data['run'],data.get('checkpoint')))
                if route=='/api/contract-set':return self.send(app.set_workspace_contract(data['run'],data['rules'],data['expected_revision']))
                if route=='/api/acceptance-plan':return self.send(app.acceptance_plan(data['run'],data['spec']))
                if route=='/api/recipe-create':return self.send(app.create_acceptance_recipe(data['run'],data['title'],data['spec']))
                if route=='/api/recipe-plan':return self.send(app.recipe_plan(data['run'],data['recipe']))
                if route=='/api/agent-experiment-plan':return self.send(app.agent_experiment_plan(data['run'],data['question'],data['spec'],data.get('steps',4)))
                if route=='/api/api-diff':return self.send(app.api_diff(data['run'],data['checkpoint'],data.get('paths'),data.get('include_private',False)))
                if route=='/api/mutation-plan':return self.send(app.mutation_plan(data['run'],data['question'],data['targets'],data['spec'],data.get('mutants',1)))
                if route=='/api/job-cancel':return self.send(manager.cancel(data['id']))
                if route=='/api/job-retry':return self.send(manager.retry(data['id'],data['input']),202)
                if route!='/api/task':return self.send(dict(error='Route not found'),404)
                created=manager.submit(data)
                return self.send(dict(id=created['id'],status=created['status'],reused=created.get('reused',False)),202)
            except (ValueError,KeyError,TypeError,OSError) as e: self.send(dict(error=redact(str(e)),code=getattr(e,'code','ERROR')),400)
    try:server=LocalServer(('127.0.0.1',port),Handler)
    except BaseException:app.close();raise
    server.app=app;server.jobs=manager;return server

def serve(directory,port=8790):
    server=make_server(directory,port);print(f'Coding Agent Security Sandbox: http://127.0.0.1:{server.server_port}',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close();server.app.close()
