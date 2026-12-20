"""Entorno efímero. Bitcoin Core 31.3, solo regtest con interfaz local."""
import base64, fcntl, hashlib, http.client, json, os, socket, struct, subprocess, time
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from struct import pack

HERE = Path(__file__).resolve().parent
def need(ok, what):
    if not ok:
        raise RuntimeError(what)

def h(b):
    return hashlib.sha256(b).digest()

def dh(b):
    return h(h(b))

def display(b):
    return b[::-1].hex()

def money(x):
    y = Decimal(x) * 100000000
    need(y == int(y), 'fracción de satoshi')
    return int(y)

def local_only():
    # El lanzador entra primero en un espacio de red nuevo, sin interfaces externas.
    need(set(line.split(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]) == {'lo'}, 'se requiere un espacio de red aislado')
    with socket.socket() as x:
        flags = fcntl.ioctl(x, 0x8913, struct.pack('16sH22x', b'lo', 0))
        mask = struct.unpack_from('H', flags, 16)[0]
        if not (mask & 1):
            fcntl.ioctl(x, 0x8914, struct.pack('16sH22x', b'lo', mask | 1))

class RPC:
    def __init__(self, base, port):
        self.port = port
        self.injected = 0
        self.base = base
        self.submitted = 0

    def __call__(self, method, *params):
        auth = (self.base / 'regtest' / '.cookie').read_bytes().strip()
        headers = {'Authorization': 'Basic ' + base64.b64encode(auth).decode(),
                   'Content-Type': 'application/json', 'Connection': 'close'}
        payload = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params))
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        try:
            c.request('POST', '/', payload, headers)
            r = c.getresponse()
            data = json.loads(r.read(), parse_float=Decimal)
            need(not data.get('error'), (method, data.get('error')))
            if method == 'submitblock':
                self.submitted += 1
            if method == 'sendrawtransaction':
                self.injected += 1
            return data['result']
        finally:
            c.close()

@contextmanager
def node(exe, base, index, height=0):
    local_only()
    base.mkdir(exist_ok=True)
    port=19481+index
    control=19581+index
    env={'HOME':str(base),'LANG':'C'}
    version=subprocess.check_output([str(exe),'-version','-datadir='+str(base)],env=env,timeout=10)
    need(b'v31.3.0 [PQ154-regtest]' in version,'binario incorrecto')
    cmd=[str(exe),'-regtest','-datadir='+str(base),'-server=1','-disablewallet=1',
         '-onlynet=ipv4','-networkactive=1','-listen=1','-port='+str(port),'-bind=127.0.0.1:'+str(port),
         '-listenonion=0','-natpmp=0','-dns=0','-dnsseed=0','-fixedseeds=0','-discover=0',
         '-connect=0','-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1','-rpcport='+str(control),
         '-persistmempool=0','-par=1','-printtoconsole=0','-acceptnonstdtxn=0','-assumevalid=0',
         '-dbcache=32','-logtimemicros=1']
    log=base/'start.log'
    with log.open('wb') as f:
        proc=subprocess.Popen(cmd,cwd=base,stdout=f,stderr=f,env=env)
        rpc=RPC(base,control)
        try:
            for i in range(250):
                if proc.poll() is not None: raise RuntimeError(log.read_text()[-900:])
                try:
                    info=rpc('getblockchaininfo')
                    break
                except (OSError,RuntimeError,http.client.HTTPException):
                    time.sleep(.04)
            else: raise RuntimeError('No se pudo iniciar el nodo')
            need(info['chain']=='regtest' and info["blocks"]==height and not rpc('getpeerinfo'),'altura de arranque')
            need(rpc('getnetworkinfo')['version']==310300,'versión')
            yield rpc
        except BaseException:
            debug=base/'regtest/debug.log'
            if debug.exists():print(base.name,debug.read_text(errors='replace')[-1000:])
            raise
        finally:
            if proc.poll() is None:
                try:rpc('stop')
                except Exception:proc.terminate()
            try:code=proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            if code!=0: raise RuntimeError((code,log.read_text()[-1200:]))
