"""Generate fresh public PQ-157 regtest fixtures, using ephemeral keys in RAM only.
No wallet, real-chain identifiers, key import, arguments for amounts, or network access.
"""
from pathlib import Path
import hashlib, json, os, resource, sys, time, subprocess
from struct import pack
from coincurve import PrivateKey

def check(ok):
    if not ok: raise ValueError('inconsistent fixture')
def H(x):return hashlib.sha256(x).digest()
def D(x):return H(H(x))
def p32(x):return pack('<I',x)
def p64(x):return pack('<Q',x)
def count(n):return bytes([n]) if n<253 else b'\xfd'+pack('<H',n)
def blob(x):return count(len(x))+x
def outputs(d):return b''.join(p64(v)+blob(s) for v,s in d)
def key_program(k,tr):
    if tr:return bytes.fromhex('5120')+k.public_key_xonly.format()
    return bytes.fromhex('0014')+hashlib.new('ripemd160',H(k.public_key.format())).digest()

VERSION=p32(2)
SEQ=p32(0xffffffff)
LOCK=p32(0)
GENESIS=bytes.fromhex('06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f')
def fund(k):
    # A single regtest coin of 1,004,000 sat in block 1. The next 99 blocks mature it.
    prev=GENESIS
    start=int(time.time())-7200
    blocks=[]
    for i in range(1,101):
        height=bytes([0x50+i,0]) if i<=16 else bytes([1,i])
        coin=(1004000,key_program(k,False)) if i==1 else (0,b'\x6a')
        coinbase=VERSION+b'\x01'+bytes(32)+SEQ+blob(height)+SEQ+b'\x01'+outputs([coin])+LOCK
        if i==1:first=(D(coinbase)+p32(0),coin[0],coin[1])
        header=p32(0x20000000)+prev+D(coinbase)+p32(start+i)+p32(0x207fffff)
        for nonce in range(65536):
            raw=header+p32(nonce)
            if int.from_bytes(D(raw),'little')<=(0x7fffff<<232):break
        else:raise ValueError('regtest header')
        blocks.append((raw+b'\x01'+coinbase).hex())
        prev=D(raw)
    return blocks,first

def base(ref,outs):
    return VERSION+b'\x01'+ref+b'\0'+SEQ+count(len(outs))+outputs(outs)+LOCK
def complete(tx,w,outs):
    raw=tx[:4]+b'\0\x01'+tx[4:-4]+count(len(w))+b''.join(map(blob,w))+LOCK
    return raw.hex(),[(D(tx)+p32(i),amount,spk) for i,(amount,spk) in enumerate(outs)]
def conventional(k,prev,outs):
    ref,v,script=prev
    check(script==key_program(k,script[0]==81))
    tx=base(ref,outs)
    if script[0]==0:
        scriptcode=bytes.fromhex('1976a914')+script[2:]+bytes.fromhex('88ac')
        m=D(VERSION+D(ref)+D(SEQ)+ref+scriptcode+p64(v)+SEQ+D(outputs(outs))+LOCK+p32(1))
        w=[k.sign(m,hasher=None)+b'\x01',k.public_key.format()]
    else:
        tag=H(b'TapSighash')
        m=H(tag+tag+bytes(2)+VERSION+LOCK+H(ref)+H(p64(v))+H(blob(script))+H(SEQ)
            +H(outputs(outs))+bytes(5))
        w=[k.sign_schnorr(m)]
    return complete(tx,w,outs)

def fixtures(proc):
    keys=[proc.stdout.read(129) for _ in range(9)]
    check(all(len(x)==129 for x in keys) and len(set(keys))==9)
    def sign(i,coin,outs,pair=False):
        ref,v,_=coin
        tx=base(ref,outs)
        if pair:
            tail=keys[i+1:i+3]
            tag,domain=b'PQ154JT1',bytes([0,1,5,4])
        else:
            tail=[]
            tag,domain=b'PQ151EX1',bytes([0,1,5,1])
        m=tag+b'\x42'*32+domain+keys[i]+p64(v)+tx+b''.join(tail)
        check(len(m)==(544 if pair else 263 if outs[0][1][0]==0 else 275))
        proc.stdin.write(m)
        proc.stdin.flush()
        sig=proc.stdout.read(306)
        check(len(sig)==306)
        return complete(tx,tail+[sig],outs)
    origin=PrivateKey()
    blocks,coin=fund(origin)
    x=keys[0]
    entry,oset=conventional(origin,coin,[(1000000,b'\x57\x20'+x[:32]),(0,b'\x6a\x4c\x61'+x[32:])])
    prev=oset[0]
    pays,remaining=[],[]
    for i,value in enumerate([100000,150000,200000,250000]):
        k=i*2
        d=H(b'PQ154KEY'+keys[k+1]+keys[k+2])
        tx,outs=sign(k,prev,[(value,b'\x58\x10'+d[:16]),(prev[1]-value-3000,b'\x58\x10'+d[16:])],True)
        pays.append(tx)
        remaining.append((k+1,outs[0]))
        prev=outs[1]
    check(prev[1]==288000)
    remaining.append((8,prev))
    returns,spends=[],[]
    for j,(k,prev) in enumerate(remaining):
        tr=bool(j%2)
        receiver=PrivateKey()
        dest=key_program(receiver,tr)
        tx,outs=sign(k,prev,[(prev[1]-2000,dest)])
        returns.append(tx)
        tx,_=conventional(receiver,outs[0],[(outs[0][1]-1000,key_program(PrivateKey(),tr))])
        spends.append(tx)
    return dict(setup=blocks,alta=entry,pagos=pays,retornos=returns,gastos=spends)

if __name__=='__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    check({s.split(':')[0].strip() for s in Path('/proc/net/dev').read_text().splitlines()[2:]}=={'lo'})
    with subprocess.Popen([str(Path(sys.argv[1]).resolve())],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            v=fixtures(p)
            p.stdin.close()
            check(p.wait(timeout=20)==0)
        finally:
            if p.poll() is None:p.kill()
    with Path(sys.argv[2]).open('x') as out:
        json.dump(v,out,indent=2)
        out.write('\n')
    print('15 public test transactions generated')
