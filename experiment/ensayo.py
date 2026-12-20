"""PQ-157. Alta, cuatro pagos, cinco retornos y cinco gastos convencionales. Regtest aislado."""
import json,sys,tempfile,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from core import HERE,node,h,dh,display,money,need


def bid(raw):return display(dh(bytes.fromhex(raw)[:80]))
def wtxid(raw):return display(dh(bytes.fromhex(raw)))
def until(fn,name,timeout=60):
    stop=time.monotonic()+timeout
    while time.monotonic()<stop:
        if fn():return
        time.sleep(.08)
    raise RuntimeError('Tiempo agotado en '+name)
def peer(r):
    ps=r('getpeerinfo')
    if not ps:return {}
    need(len(ps)==1 and ps[0]['addr'].startswith('127.0.0.1:'),'par no local')
    return ps[0]
def ready(r):
    p=peer(r)
    return p.get('relaytxes') and p.get('version') and p.get('minfeefilter',0)<0.00001000
def peer_stats(r):
    p=peer(r)
    return {k:p.get(k) for k in ('connection_type','inbound','relaytxes','permissions','transport_protocol_type','version')}
def received(r,kind):
    return peer(r)['bytesrecv_per_msg'].get(kind,0)
def state(r,ident):
    s=r('gettxoutsetinfo','muhash')
    c=r('gettxout',ident,0,False)
    need(c and s['txouts']==1 and c['bestblock']==s['bestblock'] and money(c['value'])==money(s['total_amount']),'estado UTXO')
    return dict(block=s['bestblock'],height=s['height'],sats=money(s['total_amount']),muhash=s['muhash'],
                txid=ident,script=c['scriptPubKey']['hex'],tail=c.get('pq149tail'))
def setup(a,b,v,rec):
    need(a('getblockcount')==b('getblockcount')==0,'inicio')
    for raw in v['setup']:
        need(a('submitblock',raw) is None,'origen de prueba')
    need(a('getblockcount')==100 and b('getblockcount')==0 and a('getbestblockhash')==bid(v['setup'][-1]),'preparación de A')
    if a('getblockchaininfo')['initialblockdownload']:
        fresh=a('generatetodescriptor',1,'raw(6a)')[0]
        need(len(a('getblock',fresh)['tx'])==1,'actualización de fecha sin pagos')
        rec['prep_empty']=a('getblock',fresh,0)
    top=a('getbestblockhash')
    a('addnode','127.0.0.1:19482','onetry')
    until(lambda: b('getbestblockhash')==top and not b('getblockchaininfo')['initialblockdownload'],'sincronización de B',25)
    until(lambda:ready(a) and ready(b),'conexión P2P')
    need(not peer(a)['inbound'] and peer(b)['inbound'],'sentido del enlace')
    rec['connection']={'A':peer_stats(a),'B':peer_stats(b)}
    start=display(bytes.fromhex(v['alta'])[7:39])
    prev=state(a,start)
    need(prev==state(b,start) and prev['sats']==1004000 and not prev['tail'],'saldo inicial')
    rec['initial']=prev
    rec['initial_sync_B']=dict(submitblock=b.submitted,received_block_bytes=received(b,'block'))
    print('Sincronización P2P desde cero.',prev['height'],'bloques. Sin inyección en B.',flush=True)
    return prev


def snapshot(r, utxos, pending=False):
    entries=[]
    for (ident,n),(amt,script,key) in utxos.items():
        c=r('gettxout',ident,n,pending)
        need(c and money(c['value'])==amt,('moneda',ident,n))
        s=c['scriptPubKey']['hex']
        need(s==script,'script')
        tail=c.get('pq149tail')
        if key:
            need(tail and ('' if s.startswith('5810') else s[4:])+tail==key and len(key)==258,'clave auxiliar')
        else:
            need(tail is None and s[:4] in ['0014','5120'],'salida convencional')
        entries.append(dict(txid=ident,n=n,sats=amt,script=s,tail=tail))
    if pending:return entries
    t=r('gettxoutsetinfo','muhash')
    need(t['txouts']==len(entries) and money(t['total_amount'])==sum(x['sats'] for x in entries),'conservación')
    return dict(block=t['bestblock'],height=t['height'],muhash=t['muhash'],sats=money(t['total_amount']),outputs=entries)

V=json.loads((HERE/'vectores.json').read_text())
PAGOS=['pago'+str(i) for i in range(1,5)]
RETORNOS=['retorno'+str(i) for i in range(1,6)]
GASTOS=['gasto'+str(i) for i in range(1,6)]
steps=['alta']+PAGOS+RETORNOS+GASTOS
raws=dict(zip(steps,[V['alta']]+V['pagos']+V['retornos']+V['gastos'],strict=True))
def decode(s):
    raw=bytes.fromhex(raws[s])
    pos=49
    outs=[]
    for i in range(raw[48]):
        n=raw[pos+8]
        outs.append((int.from_bytes(raw[pos:pos+8],'little'),raw[pos+9:pos+9+n]))
        pos+=9+n
    base=raw[:4]+raw[6:pos]+raw[-4:]
    weight=3*len(base)+len(raw)
    keys=[None]
    if s=='alta':
        keys=[(outs[0][1][2:]+outs[1][1][3:]).hex()]
    elif s in PAGOS:
        keys=[raw[pos+2:pos+131].hex(),raw[pos+132:pos+261].hex()]
    new=[(v,script.hex(),keys[i]) for i,(v,script) in enumerate(outs) if v]
    expected=231 if s=='alta' else 248 if s in PAGOS else (160 if outs[0][1][0]==0 else 172) if s in RETORNOS else (110 if outs[0][1][0]==0 else 111)
    need((weight+3)//4==expected,'tamaño '+s)
    return dict(txid=display(dh(base)),wtxid=wtxid(raws[s]),size=len(raw),weight=weight,vsize=expected,new=new)
metrics={s:decode(s) for s in steps}
need(len({k for m in metrics.values() for _,_,k in m['new'] if k})==9,'rotación global en el vector')
def pool(r,seq):
    proof={}
    need(set(r('getrawmempool'))=={metrics[s]['txid'] for s in seq},'contenido mempool')
    for s in seq:
        m=metrics[s]
        meta=r('getmempoolentry',m['txid'])
        need(r('getrawtransaction',m['txid'])==raws[s],'bytes mempool')
        need(all(m[k]==meta[k] for k in ('wtxid','weight','vsize')),'medidas mempool')
        fee=money(meta['fees']['base'])
        need(fee==(4000 if s=='alta' else 3000 if s in PAGOS else 2000 if s in RETORNOS else 1000),'comisión')
        proof[s]=dict(txid=m['txid'],wtxid=meta['wtxid'],vsize=meta['vsize'],weight=meta['weight'],fee=fee,
                      ancestors=meta['ancestorcount'],depends=sorted(meta['depends']))
    return proof

def group(a,b,seq,rec,live,side):
    src,dst=(a,b) if side=='A' else (b,a)
    prev=src('getbestblockhash')
    need(prev==dst('getbestblockhash') and not a('getrawmempool') and not b('getrawmempool'),'inicio de la serie')
    old=received(dst,'tx')
    spent=[]
    for s in seq:
        m=metrics[s]
        data=bytes.fromhex(raws[s])
        ref=(display(data[7:39]),int.from_bytes(data[39:43],'little'))
        spent.append(ref)
        if s!='alta':live.pop(ref)
        need(src('sendrawtransaction',raws[s])==m['txid'],'envío')
        for n,t in enumerate(m['new']):live[m['txid'],n]=t
    source=pool(src,seq)
    until(lambda:len(dst('getrawmempool'))==len(seq),'recepción de las operaciones',75)
    dest=pool(dst,seq)
    delta=received(dst,'tx')-old
    need(source==dest and delta>=sum(metrics[s]['size'] for s in seq),'transmisión íntegra')
    need(prev==dst('getbestblockhash')==src('getbestblockhash'),'se minó antes de tiempo')
    if seq==PAGOS:
        for i,s in enumerate(seq):
            need(source[s]['ancestors']==i+1 and source[s]['depends']==([metrics[seq[i-1]]['txid']] if i else []),'dependencias')
    else:need(all(x['ancestors']==1 for x in source.values()),'dependencia imprevista')
    pending=snapshot(a,live,True)
    need(pending==snapshot(b,live,True),'monedas provisionales')
    for r in (a,b):
        for ref in spent:need(r('gettxout',*ref,True) is None,'moneda ya consumida')
    tip=dst('generatetodescriptor',1,'raw(6a)')[0]
    ids=dst('getblock',tip)['tx'][1:]
    need(sorted(ids)==sorted(m['txid'] for m in source.values()),'selección del minero')
    if seq==PAGOS:need(ids==[metrics[s]['txid'] for s in seq],'orden')
    until(lambda:src('getbestblockhash')==tip,'vuelta del bloque')
    block=dst('getblock',tip,0)
    need(src('getblock',tip,0)==block and bid(block)==tip,'mismo bloque')
    for r in (a,b):
        for s in seq:
            m=metrics[s]
            t=r('getrawtransaction',m['txid'],1,tip)
            need(t['in_active_chain'] and t['hex']==raws[s] and t['hash']==m['wtxid']
                 and all(t[k]==m[k] for k in ['txid','size','weight','vsize']),'peso en bloque')
        need(not r('getrawmempool'),'mempool vacía')
        for ref in spent:need(r('gettxout',*ref,False) is None,'consumo en cadena')
    aa,bb=snapshot(a,live),snapshot(b,live)
    need(aa==bb and aa['outputs']==pending and aa['block']==tip,'estado compartido')
    rec['blocks'].append(dict(steps=seq,sent_by=side,received_bytes=delta,block=block,prior_tip=prev,
                              source_pool=source,target_pool=dest,pending=pending,A=aa,B=bb,order=ids))
    print('PQ-157',seq,aa['sats'],'sat',len(live),'salidas',tip[:12],flush=True)

def reconnect(a,b,rec,live):
    before=rec['blocks'][-1]['A']
    aa,bb=snapshot(a,live),snapshot(b,live)
    need(before==aa==bb,'recuperación del estado')
    rec['restart']={'A':aa,'B':bb}
    for side,r in [('A',a),('B',b)]:
        result={}
        for s in RETORNOS:
            d=r('testmempoolaccept',[raws[s]])[0]
            need(d['allowed'] and d['vsize']==metrics[s]['vsize'] and d['txid']==metrics[s]['txid'] and not r('getrawmempool'),'gasto separado')
            result[s]=dict(allowed=d['allowed'],vsize=d['vsize'],txid=d['txid'])
        rec['independent'][side]=result
    a('addnode','127.0.0.1:19482','onetry')
    until(lambda:ready(a) and ready(b),'reconexión')


def run():
    ea,eb,out=[Path(x).resolve() for x in sys.argv[1:4]]
    need(not out.exists(),'use una ruta de salida nueva')
    hashes=[h(p.read_bytes()).hex() for p in (ea,eb)]
    need(hashes[0]!=hashes[1],'dos compilaciones')
    rec=dict(project='PQ-157',hashes=hashes,network='regtest',interfaces=['lo'],wallet=False,
             blocks=[],independent={},patch_sha256=h((HERE/'core-31.3.patch').read_bytes()).hex())
    need(rec['patch_sha256']=='4438b2f62b766535481bb047ce039f221c30ec5ea2827f20c04dedba78bbf97e','parche')
    live={}
    with tempfile.TemporaryDirectory(prefix='pq157-') as name:
        work=Path(name)
        with node(ea,work/'A',0) as a,node(eb,work/'B',1) as b:
            setup(a,b,V,rec)
            group(a,b,['alta'],rec,live,'A')
            group(a,b,PAGOS,rec,live,'A')
            before=rec['blocks'][-1]['A']
            need(before['sats']==988000 and len(live)==5,'saldo tras pagos')
            rec['rpc_before']=[a.submitted,b.submitted,a.injected,b.injected]
            need(rec['rpc_before']==[100,0,5,0],'contador previo')
        with node(ea,work/'A',0,before['height']) as a,node(eb,work/'B',1,before['height']) as b:
            reconnect(a,b,rec,live)
            group(a,b,RETORNOS,rec,live,'B')
            need(rec['blocks'][-1]['A']['sats']==978000 and len(live)==5,'saldo de retorno')
            need(all(v[2] is None for v in live.values()),'conversión')
            group(a,b,GASTOS,rec,live,'A')
            need(rec['blocks'][-1]['A']['sats']==973000 and len(live)==5,'saldo final')
            need(a('verifychain',4,0) and b('verifychain',4,0),'verifychain')
            rec['verifychain']=[True,True]
            rec['rpc_after']=[a.submitted,b.submitted,a.injected,b.injected]
            need(rec['rpc_after']==[0,0,5,5],'contador final')
            for role,r in [('A',a),('B',b)]:
                lines=(r.base/'regtest/debug.log').read_text(errors='replace').splitlines()
                traces=[line[line.index('PQ154 '):] for line in lines if 'PQ154 Mempool ' in line or 'PQ154 ConnectBlock ' in line]
                for item in rec['blocks'][1:3]:
                    for ident in item['order']:
                        tip=item['A']['block']
                        need(any('Mempool SQIsign-III tx='+ident in s for s in traces),'mempool '+role)
                        need(any('block='+tip+' tx='+ident+' result=ok' in s for s in traces),'bloque '+role)
                rec[role+'_log']=traces
    with out.open('x') as f:json.dump(rec,f,sort_keys=True,indent=2);f.write(chr(10))
    print('PQ-157 | 15 transactions | A + B | verifychain 4 0 OK',flush=True)
if __name__=='__main__':run()
