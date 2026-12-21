"""Real headless Chrome interactions, using only the local test service."""
import base64,json,os,socket,struct,subprocess,threading,time,urllib.request
from pathlib import Path
import pytest
from sandbox_app.web import make_server

pytestmark=pytest.mark.skipif(os.environ.get('SANDBOX_BROWSER_TESTS')!='1',reason='Opt in to actual installed Chrome integration')

class CDP:
    def __init__(self,url):
        from urllib.parse import urlparse
        u=urlparse(url);self.sock=socket.create_connection((u.hostname,u.port),timeout=15);self.seq=0
        key=base64.b64encode(os.urandom(16)).decode();self.sock.sendall(f'GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        response=b''
        while b'\r\n\r\n' not in response:response+=self.sock.recv(4096)
        assert response.split(b' ',2)[1]==b'101',response
    def read(self,n):
        raw=b''
        while len(raw)<n:
            part=self.sock.recv(n-len(raw))
            if not part:raise EOFError('Chrome debugging connection closed')
            raw+=part
        return raw
    def call(self,method,params=None):
        self.seq+=1;raw=json.dumps(dict(id=self.seq,method=method,params=params or {})).encode();mask=os.urandom(4);n=len(raw)
        header=bytes([0x81,0x80|n]) if n<126 else bytes([0x81,0xfe])+struct.pack('!H',n) if n<65536 else bytes([0x81,0xff])+struct.pack('!Q',n)
        self.sock.sendall(header+mask+bytes(v^mask[i%4] for i,v in enumerate(raw)))
        while True:
            a,b=self.read(2);length=b&127
            if length==126:length=struct.unpack('!H',self.read(2))[0]
            elif length==127:length=struct.unpack('!Q',self.read(8))[0]
            assert length<10000000
            packet=json.loads(self.read(length))
            if packet.get('id')==self.seq:
                assert 'error' not in packet,packet
                return packet.get('result',{})
    def js(self,expression):
        result=self.call('Runtime.evaluate',dict(expression=expression,returnByValue=True,awaitPromise=True))
        assert 'exceptionDetails' not in result,result
        return result['result'].get('value')
    def wait(self,expression):
        end=time.monotonic()+15
        while time.monotonic()<end:
            if self.js(expression):return
            time.sleep(.1)
        raise AssertionError('Browser condition timed out: '+expression)

def test_real_browser_workflow(repository,tmp_path):
    chrome=Path(os.environ.get('PROGRAMFILES','C:/Program Files'))/'Google/Chrome/Application/chrome.exe'
    if not chrome.exists():pytest.skip('Chrome is not installed')
    server=make_server(tmp_path/'state',0);thread=threading.Thread(target=server.serve_forever);thread.start();profile=tmp_path/'chrome'
    process=subprocess.Popen([str(chrome),'--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--user-data-dir='+str(profile),'about:blank'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    client=None
    try:
        portfile=profile/'DevToolsActivePort';end=time.monotonic()+20
        while not portfile.exists() and time.monotonic()<end:time.sleep(.1)
        port=int(portfile.read_text().splitlines()[0]);opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        tabs=json.loads(opener.open(f'http://127.0.0.1:{port}/json/list').read());tab=next(t for t in tabs if t['type']=='page');client=CDP(tab['webSocketDebuggerUrl'])
        client.call('Page.navigate',dict(url=f'http://127.0.0.1:{server.server_port}'))
        client.wait("document.getElementById('audit-status')?.textContent.includes('chain verified')")
        client.js("document.getElementById('repository').value="+json.dumps(str(repository))+";document.getElementById('create').click()")
        client.wait("document.getElementById('notice').textContent.includes('Created isolated copy')")
        client.wait("document.getElementById('files').textContent.includes('main.py')")
        client.js("[...document.querySelectorAll('#files button')].find(b=>b.textContent==='main.py').click()")
        client.wait("document.getElementById('editor').value.includes('sum')")
        client.js("document.getElementById('edit-path').value='browser-proof.py';document.getElementById('editor').value='print(6 * 7)\\n';document.getElementById('save').click()")
        client.wait("document.getElementById('notice').textContent.includes('edit saved')")
        client.js("document.getElementById('command').value='printenv';document.getElementById('check').click()")
        client.wait("document.getElementById('command-result').textContent.includes('SECRET')")
        client.js("document.querySelector('[data-view=audit]').click()")
        client.wait("document.getElementById('events').textContent.includes('denied')")
        client.js("document.querySelector('[data-view=workbench]').click()")
        for width,height,name in [(1440,1080,'desktop'),(390,844,'mobile')]:
            client.call('Emulation.setDeviceMetricsOverride',dict(width=width,height=height,deviceScaleFactor=1,mobile=width<500))
            time.sleep(.2)
            assert client.js('document.documentElement.scrollWidth <= window.innerWidth'),name
            screenshot=client.call('Page.captureScreenshot',dict(format='png'))
            (tmp_path/(name+'.png')).write_bytes(base64.b64decode(screenshot['data']))
        assert server.app._gpu is None # Deterministic denials never invent a model answer.
        assert server.app.ledger.verify()['valid']
    finally:
        if client:
            try:client.call('Browser.close')
            except (OSError,EOFError):pass
            client.sock.close()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:process.terminate();process.wait(timeout=5)
        server.shutdown();server.server_close();server.app.close();thread.join()
