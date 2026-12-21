import json,threading,urllib.request,urllib.error
import pytest
from sandbox_app.web import make_server

def test_actual_local_routes(repository,tmp_path):
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();base=f'http://127.0.0.1:{server.server_port}'
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def request(path,data=None,token=''):
        req=urllib.request.Request(base+path,data=json.dumps(data).encode() if data is not None else None,headers={'Content-Type':'application/json','X-Sandbox-Token':token})
        with opener.open(req,timeout=10) as r:return r.read(),r.headers
    try:
        body,headers=request('/');assert b'Coding Agent Security Sandbox' in body and "frame-ancestors 'none'" in headers['Content-Security-Policy']
        with pytest.raises(urllib.error.HTTPError) as e:request('/api/status')
        assert e.value.code==403
        token=json.loads(request('/api/session')[0])['token']
        run=json.loads(request('/api/create',{'repository':str(repository)},token)[0])['id']
        files=json.loads(request('/api/files?run='+run,token=token)[0]);assert len(files['files'])==2
        r=json.loads(request('/api/read',{'run':run,'path':'main.py'},token)[0]);assert 'sum' in r['text']
        with pytest.raises(urllib.error.HTTPError) as e:
            opener.open(urllib.request.Request(base+'/api/session',headers={'Host':'evil.invalid'}))
        assert e.value.code==403
    finally:server.shutdown();server.server_close();server.app.close();thread.join()
