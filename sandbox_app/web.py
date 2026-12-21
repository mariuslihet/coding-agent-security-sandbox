"""Loopback-only local service. All data is read from the real engine."""
import hmac,json,secrets,threading,uuid
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse,parse_qs
from .common import ROOT,Denied,redact
from .engine import App

def make_server(directory,port=8790):
    app=App(directory);token=secrets.token_urlsafe(32);jobs={};joblock=threading.RLock()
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
                elif path=='/api/job':
                    with joblock: result=dict(jobs[q.get('id',[''])[0]])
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
                if route!='/api/task': return self.send(dict(error='Route not found'),404)
                operation=data.get('operation')
                if operation not in {'ask','agent','check','run','doctor','gpu-start','patch-apply','change-review','suite','ask-related','release-create'}: raise ValueError('Unknown task')
                with joblock:
                    if any(j['status'] in {'QUEUED','RUNNING'} for j in jobs.values()): return self.send(dict(error='Another task is running'),409)
                    if len(jobs)>=100: jobs.pop(next(iter(jobs)))
                    jid=uuid.uuid4().hex;jobs[jid]=dict(id=jid,status='QUEUED',operation=operation)
                def worker():
                    with joblock: jobs[jid]['status']='RUNNING'
                    try:
                        if operation=='ask': result=app.question(data['run'],data['question'],data.get('paths'))
                        elif operation=='agent': result=app.agent(data['run'],data['question'],data.get('steps',4))
                        elif operation in {'check','run'}: result=app.command(data['run'],data['argv'],operation=='run')
                        elif operation=='patch-apply':result=app.patch_apply(data['run'],data['changes'],data['expected_plan'])
                        elif operation=='change-review':result=app.change_report(data['run'],data['checkpoint'],True)
                        elif operation=='suite':result=app.isolated_suite(data['run'],data['commands'])
                        elif operation=='ask-related':result=app.related_question(data['run'],data['entry'],data['question'])
                        elif operation=='release-create':result=app.release_create(data['run'],data['checkpoint'],data['suite'],data['expected_plan'])
                        elif operation=='doctor':
                            from .runtime import doctor
                            with app.lock: app._isolation=doctor(app.directory/'isolation');app.ledger.append('isolation_probe',app._isolation);result=app._isolation
                        else:
                            with app.lock: app.gpu.start();result=dict(app.gpu.meta);app.ledger.append('gpu_started',result)
                        with joblock: jobs[jid].update(status='DONE',result=result)
                    except Exception as e:
                        with joblock: jobs[jid].update(status='FAILED',error=redact(str(e)),code=getattr(e,'code','ERROR'))
                threading.Thread(target=worker,daemon=True).start();self.send(dict(id=jid,status='QUEUED'),202)
            except (ValueError,KeyError,TypeError,OSError) as e: self.send(dict(error=redact(str(e)),code=getattr(e,'code','ERROR')),400)
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler);server.app=app;server.jobs=jobs;return server

def serve(directory,port=8790):
    server=make_server(directory,port);print(f'Coding Agent Security Sandbox: http://127.0.0.1:{server.server_port}',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close();server.app.close()
