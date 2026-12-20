"""PQ-157 | Replay archived blocks and check the five final conventional spends with stock Core."""
import base64, fcntl, hashlib, http.client, json, socket, struct, subprocess, time
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path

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
    def __init__(self, base):
        self.base = base
        self.submitted = 0

    def __call__(self, method, *params):
        auth = (self.base / 'regtest' / '.cookie').read_bytes().strip()
        headers = {'Authorization': 'Basic ' + base64.b64encode(auth).decode(),
                   'Content-Type': 'application/json', 'Connection': 'close'}
        payload = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params))
        c = http.client.HTTPConnection('127.0.0.1', 18443, timeout=30)
        try:
            c.request('POST', '/', payload, headers)
            r = c.getresponse()
            data = json.loads(r.read(), parse_float=Decimal)
            need(not data.get('error'), (method, data.get('error')))
            if method == 'submitblock':
                self.submitted += 1
            return data['result']
        finally:
            c.close()

    def isolated(self):
        net = self('getnetworkinfo')
        need(net['version'] == 310300 and not net['networkactive'] and
             net['connections'] == 0 and not self('getpeerinfo'), 'aislamiento P2P')
        need(self('getblockchaininfo')['chain'] == 'regtest', 'cadena')
        need(not self('getrawmempool'), 'mempool inesperada')
        return net['subversion']

@contextmanager
def core(node, base):
    local_only()
    version = subprocess.check_output([str(node), '-version', '-datadir='+str(base)], env={"HOME":str(base),"LANG":"C"}, timeout=8)
    marker=b'v31.3.0 bitcoind'
    need(marker in version, 'binario incorrecto')
    cmd = [str(node), '-regtest', '-datadir=' + str(base), '-server=1', '-disablewallet=1',
           '-dns=0', '-dnsseed=0', '-discover=0', '-listen=0', '-listenonion=0', '-natpmp=0',
           '-connect=0', '-networkactive=0', '-rpcbind=127.0.0.1', '-rpcallowip=127.0.0.1',
           '-rpcport=18443', '-persistmempool=0', '-par=1', '-printtoconsole=0',
           '-acceptnonstdtxn=0', '-checkblocks=0', '-checklevel=4', '-assumevalid=0', '-dbcache=32']
    logfile = base/'lanzamiento.log'
    with logfile.open('wb') as log:
        proc = subprocess.Popen(cmd, cwd=base, stdout=log, stderr=log, env={'HOME':str(base),'LANG':'C'})
        rpc = RPC(base)
        try:
            for i in range(500):
                if proc.poll() is not None:
                    raise RuntimeError(logfile.read_text()[-1200:])
                try:
                    height = rpc('getblockcount')
                    if height == 0:
                        break
                except (OSError, RuntimeError, http.client.HTTPException):
                    pass
                time.sleep(.035)
            else:
                raise RuntimeError('Core no terminó el arranque')
            rpc.isolated()
            yield rpc
        finally:
            if proc.poll() is None:
                try:
                    rpc('stop')
                except Exception:
                    proc.terminate()
            try:
                code = proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            if code != 0:
                raise RuntimeError((code, logfile.read_text()[-1000:]))

def replay(exe, base, v, rec):
    need(len(v['setup']) == 100 and len(rec['blocks']) == 4, 'bloques esperados')
    expected = [[v['alta']],v['pagos'],v['retornos'],v['gastos']]
    need(list(map(len,expected)) == [1,4,5,5], 'operaciones esperadas')
    with core(exe, base) as rpc:
        def block(raw, txs):
            ident = display(dh(bytes.fromhex(raw)[:80]))
            need(rpc('submitblock', raw) is None, 'bloque no aceptado')
            need(rpc('getbestblockhash') == ident and rpc('getblockcount') == rpc.submitted, 'punta')
            need(rpc('getblock', ident, 0) == raw, 'bytes del bloque')
            if txs is not None:
                ids = rpc('getblock', ident)['tx'][1:]
                actual = [rpc('getrawtransaction', txid, False, ident) for txid in ids]
                need(sorted(actual)==sorted(txs), 'transacciones del bloque')
            return ident

        for raw in v['setup']:
            block(raw, [])
        if rec.get('prep_empty'):
            block(rec['prep_empty'], [])
        tips=[]
        for i in range(3):
            tips.append(block(rec['blocks'][i]['block'], expected[i]))
            need(all(rec['blocks'][i][r]['block']==tips[-1] for r in ('A','B')), 'cabecera distinta')
        t=rpc('gettxoutsetinfo','muhash')
        need(t['txouts']==5 and money(t['total_amount'])==978000, 'saldo tras retornos')
        rpc.isolated()
        rows=[]
        for i,raw in enumerate(v['gastos']):
            tx=rpc('decoderawtransaction', raw)
            ret=rpc('decoderawtransaction', v['retornos'][i])
            need(len(tx['vin'])==len(tx['vout'])==len(ret['vout'])==1,'forma del gasto')
            ref=tx['vin'][0]
            need(ref['txid']==ret['txid'] and ref['vout']==0, 'origen del gasto')
            prev=rpc('gettxout', ret['txid'], 0, False)
            need(prev and prev['scriptPubKey']['hex']==ret['vout'][0]['scriptPubKey']['hex'], 'moneda de retorno')
            fmt,tag=('P2TR','witness_v1_taproot') if i%2 else ('P2WPKH','witness_v0_keyhash')
            out=tx['vout'][0]
            need(prev['scriptPubKey']['type']==out['scriptPubKey']['type']==tag, 'formato de la rama')
            need(prev['scriptPubKey']['hex']!=out['scriptPubKey']['hex'], 'clave distinta')
            amt=money(out['value'])
            need(money(prev['value'])==amt+1000, 'comisión de gasto')
            allowed=rpc('testmempoolaccept',[raw])[0]
            need(allowed['allowed'] and money(allowed['fees']['base'])==1000, 'admisión')
            ident=rpc('sendrawtransaction',raw)
            meta=rpc('getmempoolentry',ident)
            need(ident==tx['txid']==allowed['txid'] and meta['wtxid']==tx['hash'], 'identidad')
            need(tx['weight']==meta['weight'] and tx['vsize']==meta['vsize']==allowed['vsize'], 'peso')
            need(rpc('getrawtransaction',ident)==raw, 'bytes de mempool')
            rows.append(dict(input_type=fmt,prev_txid=ref['txid'],txid=ident,allowed=True,weight=meta['weight'],
                             vsize=meta['vsize'],fee_sat=1000,output_sat=amt))
        need(set(rpc('getrawmempool'))=={row['txid'] for row in rows}, 'las cinco operaciones')
        tips.append(block(rec['blocks'][-1]['block'], expected[-1]))
        for row in rows:
            coin=rpc('gettxout',row['txid'],0,False)
            need(coin and coin['bestblock']==tips[-1] and money(coin['value'])==row['output_sat'], 'salida final')
            need(rpc('gettxout',row['prev_txid'],0,False) is None, 'retorno consumido')
        t=rpc('gettxoutsetinfo','muhash')
        need(t['txouts']==5 and money(t['total_amount'])==973000 and t['bestblock']==tips[-1], 'saldo final')
        for r in ('A','B'):
            state=rec['blocks'][-1][r]
            need(state['block']==tips[-1] and state['height']==rpc.submitted and state['sats']==973000
                 and state['muhash']==t['muhash'], 'estado final distinto de '+r)
        need(rpc('verifychain',4,0),'verifychain')
        return dict(version=rpc.isolated(),bitcoind_sha256=h(exe.read_bytes()).hex(),network='regtest',
                    wallet=False,p2p=False,acceptnonstdtxn=False,sqisign_enforced=False,
                    blocks_submitted=rpc.submitted,stage_tips=tips,final_spends=rows,
                    confirmed_spends=5,final_outputs=t['txouts'],final_sat=money(t['total_amount']),
                    final_tip=t['bestblock'],final_muhash=t['muhash'],matches_A_and_B=True,verifychain_4_0=True)

if __name__=='__main__':
    import sys,tempfile
    need(len(sys.argv)==4,'unshare -Urn python3 -I -B stock.py bitcoind vectores.json registro.json')
    exe,vectors,record=(Path(x).resolve() for x in sys.argv[1:])
    need(h(exe.read_bytes()).hex()=='02e4491d63427e7a92a6b52e0686d5cb2ae530f403465027f97568d414fdb6db',
         'Bitcoin Core 31.3 oficial x86_64-linux-gnu requerido')
    with tempfile.TemporaryDirectory(prefix='pq157-btc-') as name:
        result=replay(exe,Path(name),json.loads(vectors.read_text()),json.loads(record.read_text()))
    print(json.dumps(result,indent=2,sort_keys=True))
