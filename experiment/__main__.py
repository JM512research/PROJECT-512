"""Read the PQ-157 dataset with the Python standard library only.
Checks records, amounts, txids, wtxids, sizes, links and both Merkle commitments.
For actual signature verification run verify.py. No node or network is used here.
"""
import hashlib,json,sys,zipfile
from pathlib import Path
def check(ok,label):
    if not ok:raise ValueError(label)
def H(b):return hashlib.sha256(b).digest()
def D(b):return H(H(b))
def disp(b):return b[::-1].hex()
def merkle(v):
    while len(v)>1:
        if len(v)%2:v.append(v[-1])
        v=[D(v[i]+v[i+1]) for i in range(0,len(v),2)]
    return v[0]

def load():
    src=Path(sys.argv[0]).resolve()
    if src.is_file() and zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as z:
            check(len(set(z.namelist()))==len(z.namelist()),'duplicate names')
            files={p:z.read(p) for p in z.namelist() if not p.endswith('/')}
    else:
        directory=src if src.is_dir() else src.parent
        hashes=(directory/'SHA256SUMS').read_bytes()
        files={'SHA256SUMS':hashes}
        for line in hashes.decode().splitlines():
            p=line[66:]
            check(not Path(p).is_absolute() and '..' not in Path(p).parts,'relative path')
            files[p]=(directory/p).read_bytes()
    lines=files.pop('SHA256SUMS').decode().splitlines()
    check(len(lines)==len(files) and {line[66:]:line[:64] for line in lines}==
          {name:H(data).hex() for name,data in files.items()},'file manifest')
    return [json.loads(files[p+'.json']) for p in ('vectores','firmas','registro','stock')]

def parse_tx(raw):
    pos=0
    def take(n):
        nonlocal pos
        check(pos+n<=len(raw),'end of transaction')
        pos+=n
        return raw[pos-n:pos]
    def varint():
        x=take(1)[0]
        if x<253:return x
        check(x==253,'compact length out of scope')
        y=int.from_bytes(take(2),'little')
        check(y>=253,'nonminimal length')
        return y
    ver=take(4)
    wit=raw[pos]==0
    if wit:check(take(2)==b'\0\x01','marker')
    start=pos
    check(varint()==1,'one input')
    prev=disp(take(32)),int.from_bytes(take(4),'little')
    take(varint());take(4)
    outs=[(int.from_bytes(take(8),'little'),take(varint())) for _ in range(varint())]
    body=raw[start:pos]
    stack=[take(varint()) for _ in range(varint())] if wit else []
    base=ver+body+take(4)
    return dict(raw=raw[:pos],tx=D(base),wt=D(raw[:pos]),weight=3*len(base)+pos,
                ref=prev,outs=outs,w=stack)
def block(hexstr,prior):
    raw=bytes.fromhex(hexstr)
    check(raw[4:36]==prior and 0<raw[80]<253,'header link')
    pos=81
    txs=[]
    for i in range(raw[80]):
        t=parse_tx(raw[pos:])
        pos+=len(t['raw'])
        txs.append(t)
    check(pos==len(raw) and merkle([t['tx'] for t in txs])==raw[36:68],'merkle')
    cb,*items=txs
    check(cb['ref']==('0'*64,4294967295),'coinbase')
    if items:
        tree=merkle([bytes(32)]+[t['wt'] for t in items])
        script=[s for _,s in cb['outs'] if s.startswith(bytes.fromhex('6a24aa21a9ed'))][-1]
        check(list(map(len,cb['w']))==[32] and D(tree+cb['w'][0])==script[6:38],'witness commitment')
    return D(raw[:80]),cb,items

def main():
    v,f,r,c=load()
    check(r['project']=='PQ-157' and len(r['blocks'])==4 and len(v['setup'])==100,'run')
    tip=bytes.fromhex('06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f')
    setup=v['setup']+([r['prep_empty']] if 'prep_empty' in r else [])
    for i,h in enumerate(setup):
        tip,cb,other=block(h,tip)
        check(not other,'setup')
        if i==0:
            live={(disp(cb['tx']),0):cb['outs'][0][0]}
            check(sum(live.values())==1004000,'initial balance')
    check(disp(tip)==r['initial']['block'],'initial tip')
    rows={a['txid']:a for a in f['registros']}
    check(len(rows)==15,'15 txids')
    keys=set()
    fees,weight,vbytes=0,0,0
    stages=[[v['alta']],v['pagos'],v['retornos'],v['gastos']]
    for i,(record,group,total) in enumerate(zip(r['blocks'],stages,[1000000,988000,978000,973000])):
        tip,cb,txs=block(record['block'],tip)
        check(record['A']==record['B'] and record['source_pool']==record['target_pool'],'node agreement')
        check(disp(tip)==record['A']['block']==c['stage_tips'][i],'stage tip')
        check(sorted(x['raw'].hex() for x in txs)==sorted(group),'block data')
        check(record['order']==[disp(x['tx']) for x in txs],'block order')
        if i==1:check(group==[x['raw'].hex() for x in txs],'payment order')
        for t in txs:
            txid=disp(t['tx'])
            meta=rows.pop(txid)
            parent_value=live.pop(t['ref'])
            out=[v for v,_ in t['outs']]
            fee=parent_value-sum(out)
            n=(t['weight']+3)//4
            check(t['weight']==meta['peso'] and n==meta['vB'] and meta['wtxid']==disp(t['wt']),'size')
            check(out==meta['salidas_sat'] and fee==meta['comision_sat']==[4000,3000,2000,1000][i],'values')
            check(t['ref']==(meta['padre'],meta['indice']),'outpoint')
            p=record['source_pool'][meta['paso']]
            check((p['txid'],p['wtxid'],p['weight'],p['vsize'],p['fee'])==
                  (txid,meta['wtxid'],t['weight'],n,fee),'recorded mempool')
            if i==0:keys.add(t['outs'][0][1][2:]+t['outs'][1][1][3:])
            if i==1:
                check(n==248 and list(map(len,t['w']))==[129,129,306],'payment witness')
                y,z,_=t['w']
                digest=H(b'PQ154KEY'+y+z)
                check([s for _,s in t['outs']]==[b'\x58\x10'+digest[:16],b'\x58\x10'+digest[16:]],'ordered keys')
                keys.update([y,z])
            fees+=fee
            weight+=t['weight']
            vbytes+=n
            for j,value in enumerate(out):
                if value:live[txid,j]=value
        check(live=={(e['txid'],e['n']):e['sats'] for e in record['A']['outputs']},'unspent outputs')
        check(sum(live.values())==total==record['A']['sats'],'balance')
    check(r['restart']['A']==r['restart']['B']==r['blocks'][1]['A'],'restart')
    check(all(len(x)==129 for x in keys) and len(keys)==9 and not rows,'fresh keys')
    check(r['verifychain']==[True,True] and c['verifychain_4_0'] and not c['sqisign_enforced'],'scope')
    check(c['final_muhash']==r['blocks'][-1]['A']['muhash'] and c['final_tip']==disp(tip),'final state')
    check(c['final_sat']==sum(live.values()) and all(x['allowed'] for x in c['final_spends'])
          and {x['txid'] for x in c['final_spends']}=={k[0] for k in live},'standard spends')
    check((fees,weight,vbytes)==(31000,10386,2599),'totals')
    print('PQ-157 | 15 transactions | 4 x 248 vB | 5 direct exits | 5 conventional spends')
    print('104 archived blocks | matching tip and final MuHash | 1,004,000 - 31,000 = 973,000 test sat')
    print('Offline archive checks only. Run verify.py to recheck signatures and stock.py to replay in stock Core.')
if __name__=='__main__':main()
