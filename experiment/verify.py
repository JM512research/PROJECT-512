"""PQ-157 | Offline checks for this public, synthetic regtest fixture.

Run python3 -B verify.py vectores.json path/to/verificar156
Requires Python 3.10+ (hashlib with RIPEMD-160), coincurve 21.0.0 and
the verification-only SQIsign III executable from PQ-156. No node, network
or signing key is needed. This is a fixed-fixture checker, not a consensus
implementation. It does not check proof of work or block acceptance.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from typing import NamedTuple

from coincurve import PublicKey, PublicKeyXOnly


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).digest()


def double_sha(data):
    return sha(sha(data))


def le32(n):
    return struct.pack('<I', n)


def le64(n):
    return struct.pack('<Q', n)


def field(data):
    require(len(data) < 253, 'oversize field')
    return bytes([len(data)]) + data


def kind(script):
    return {
        (b'\x00\x14', 22): 'P2WPKH',
        (b'\x51\x20', 34): 'P2TR',
        (b'\x57\x20', 34): 'v7/32',
        (b'\x58\x10', 18): 'v8/16'
    }.get((script[:2], len(script)))


class Coin(NamedTuple):
    txhash: bytes
    index: int
    value: int
    script: bytes
    key: bytes = b''

    def outpoint(self):
        return self.txhash + le32(self.index)


def preparation(blocks):
    # The setup data consist of 100 single-coinbase blocks.
    require(len(blocks) == 100, 'setup length')
    tip = bytes.fromhex('06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f')
    for height, encoded in enumerate(blocks, 1):
        block = bytes.fromhex(encoded)
        raw = block[81:]
        require(len(raw) >= 62 and block[80] == 1 and block[4:36] == tip
                and double_sha(raw) == block[36:68], f'setup link/merkle {height}')
        require(raw[4:41] == b'\x01' + bytes(32) + b'\xff'*4, f'coinbase {height}')
        offset = 42 + raw[41] + 4
        require(raw[offset] == 1 and raw[offset+9] < 253
                and len(raw) == offset+14+raw[offset+9], 'coinbase output')
        if height == 1:
            origin = Coin(double_sha(raw), 0, int.from_bytes(raw[offset+1:offset+9], 'little'),
                          raw[offset+10:-4])
            require(kind(origin.script) == 'P2WPKH' and origin.value == 1_004_000, 'origin')
        tip = double_sha(block[:80])
    return origin


def parse(encoded):
    raw = bytes.fromhex(encoded)
    pos = 0

    def take(n):
        nonlocal pos
        require(0 <= n <= len(raw)-pos, 'truncated transaction')
        pos += n
        return raw[pos-n:pos]

    def count():
        n = take(1)[0]
        if n < 253:
            return n
        require(n == 253, 'oversize CompactSize')
        n = int.from_bytes(take(2), 'little')
        require(n >= 253, 'nonminimal CompactSize')
        return n

    require(take(7) == bytes.fromhex('02000000000101'), 'version, marker or input count')
    ref = take(36)
    require(take(1) == b'\0', 'scriptSig')
    seq = take(4)
    require(seq == b'\xff'*4, 'sequence')
    n = count()
    require(n in (1, 2), 'output count')
    outs = [(int.from_bytes(take(8), 'little'), take(count())) for _ in range(n)]
    end = pos
    m = count()
    require(m in (1, 2, 3), 'witness count')
    stack = [take(count()) for _ in range(m)]
    lock = take(4)
    require(lock == bytes(4) and pos == len(raw), 'locktime or trailing bytes')
    outputs = b''.join(le64(v) + field(s) for v, s in outs)
    base = le32(2) + b'\x01' + ref + b'\x00' + seq + bytes([n]) + outputs + lock
    require(base == raw[:4] + raw[6:end] + lock, 'stripped transaction')
    return raw, base, ref, seq, outputs, outs, stack


def conventional(prev, ref, seq, outputs, stack):
    # Single-input BIP 143 ALL and BIP 341 key-path DEFAULT without annex.
    if kind(prev.script) == 'P2WPKH':
        require(len(stack) == 2 and len(stack[1]) == 33 and stack[1][0] in (2, 3)
                and stack[0][-1:] == b'\x01', 'P2WPKH witness')
        require(hashlib.new('ripemd160', sha(stack[1])).digest() == prev.script[2:],
                'P2WPKH key hash')
        code = field(bytes.fromhex('76a914') + prev.script[2:] + bytes.fromhex('88ac'))
        msg = double_sha(le32(2) + double_sha(ref) + double_sha(seq) + ref + code
                         + le64(prev.value) + seq + double_sha(outputs) + le32(0) + le32(1))
        require(PublicKey(stack[1]).verify(stack[0][:-1], msg, hasher=None), 'ECDSA')
        return 'ECDSA', msg
    require(kind(prev.script) == 'P2TR' and list(map(len, stack)) == [64], 'P2TR witness')
    tag = sha(b'TapSighash')
    msg = sha(tag + tag + b'\0\0' + le32(2) + le32(0) + sha(ref) + sha(le64(prev.value))
              + sha(field(prev.script)) + sha(seq) + sha(outputs) + b'\0' + le32(0))
    require(PublicKeyXOnly(prev.script[2:]).verify(stack[0], msg), 'Schnorr')
    return 'Schnorr', msg


def verify(data, exe):
    origin = preparation(data['setup'])
    require(tuple(len(data[k]) for k in ('pagos', 'retornos', 'gastos')) == (4, 5, 5),
            'number of transactions')
    rows = []
    pq_keys = set()
    conventional_scripts = {origin.script}
    utxo = {origin.outpoint(): origin}
    txids = set()

    def apply(label, stage, encoded, prev, values, destination=None):
        raw, base, ref, seq, outputs, outs, w = parse(encoded)
        require(ref == prev.outpoint() and utxo.pop(ref, None) == prev, 'outpoint ' + label)
        require([v for v, _ in outs] == values and min(values) >= 0 and prev.value > sum(values),
                'values ' + label)
        scripts = [s for _, s in outs]
        fee = prev.value - sum(values)
        keys = []
        weight = 3*len(base) + len(raw)
        vsize = (weight + 3)//4
        if stage == 'alta':
            require(kind(scripts[0]) == 'v7/32' and len(scripts[1]) == 100
                    and scripts[1][:3] == bytes.fromhex('6a4c61'), 'entry scripts')
            keys = [scripts[0][2:] + scripts[1][3:]]
        elif stage == 'pagos':
            require(list(map(len, w)) == [129, 129, 306] and len({prev.key, *w[:2]}) == 3,
                    'joint witness')
            keys = w[:2]
            digest = sha(b'PQ154KEY' + keys[0] + keys[1])
            require(scripts == [b'\x58\x10' + digest[:16], b'\x58\x10' + digest[16:]],
                    'joint programs')
            require((len(base), len(raw), weight, vsize) == (105, 677, 992, 248), 'payment size')
        else:
            require(kind(scripts[0]) == destination and scripts[0] not in conventional_scripts,
                    'destination ' + label)
            conventional_scripts.add(scripts[0])
        if stage in ('pagos', 'retornos'):
            require(len(prev.key) == 129, 'source SQIsign key')
            if stage == 'pagos':
                tag, domain, extra, size = b'PQ154JT1', bytes.fromhex('00010504'), b''.join(keys), 544
            else:
                require(list(map(len, w)) == [306] and kind(prev.script) == 'v8/16',
                        'direct exit witness')
                tag, domain, extra = b'PQ151EX1', bytes.fromhex('00010501'), b''
                size, expected_wu = (263, 640) if destination == 'P2WPKH' else (275, 688)
                require(weight == expected_wu, 'exit size')
            msg = tag + b'\x42'*32 + domain + prev.key + le64(prev.value) + base + extra
            require(len(msg) == size, 'SQIsign message size')
            subprocess.run([exe], input=prev.key + w[-1] + msg, check=True, stdout=subprocess.DEVNULL)
            sig = 'SQIsign III'
        else:
            sig, msg = conventional(prev, ref, seq, outputs, w)
        for key in keys:
            require(len(key) == 129 and key not in pq_keys, 'key rotation ' + label)
            pq_keys.add(key)
        txhash = double_sha(base)
        require(txhash not in txids, 'reused txid')
        txids.add(txhash)
        created = []
        for i, (value, script) in enumerate(outs):
            if stage == 'alta' and i == 1:
                continue  # Zero-value metadata output.
            coin = Coin(txhash, i, value, script, keys[i] if keys else b'')
            utxo[coin.outpoint()] = coin
            created.append(coin)
        row = dict(paso=label, fase=stage, txid=txhash[::-1].hex(), wtxid=double_sha(raw)[::-1].hex(),
                   padre=prev.txhash[::-1].hex(), indice=prev.index, origen=kind(prev.script),
                   destino=kind(scripts[0]), entrada_sat=prev.value, salidas_sat=values,
                   comision_sat=fee, base=len(base), total=len(raw), peso=weight, vB=vsize,
                   firma=sig, bytes_entrada_verificador=len(msg), sha256_entrada_verificador=sha(msg).hex())
        if prev.key:
            row.update(clave_publica=prev.key.hex(), mensaje=msg.hex(), firma_hex=w[-1].hex())
        else:
            row.update(digest=msg.hex())
        rows.append(row)
        return created

    current, = apply('alta', 'alta', data['alta'], origin, [1_000_000, 0])
    branches = []
    for i, (tx, payment) in enumerate(zip(data['pagos'], (100_000, 150_000, 200_000, 250_000)), 1):
        payee, current = apply(f'pago{i}', 'pagos', tx, current, [payment, current.value-payment-3000])
        branches.append(payee)
    branches.append(current)
    require(len(pq_keys) == 9 and current.value == 288_000 and len(utxo) == 5
            and sum(c.value for c in utxo.values()) == 988_000, 'payment balance')
    coins = branches
    for stage, name, fee, expected in [('retornos', 'retorno', 2000, 978_000),
                                       ('gastos', 'gasto', 1000, 973_000)]:
        following = []
        for i, (tx, prev) in enumerate(zip(data[stage], coins), 1):
            target = 'P2WPKH' if i % 2 else 'P2TR'
            out, = apply(f'{name}{i}', stage, tx, prev, [prev.value-fee], target)
            following.append(out)
        coins = following
        require(len(utxo) == 5 and sum(c.value for c in utxo.values()) == expected,
                'balance ' + stage)
    counts = Counter(r['firma'] for r in rows)
    require(counts == {'SQIsign III': 9, 'ECDSA': 4, 'Schnorr': 2}, 'signature counts')
    require(len(txids) == 15 and len(conventional_scripts) == 11, 'transaction or script count')
    final = [c.value for c in coins]
    require(sum(final) + sum(r['comision_sat'] for r in rows) == origin.value, 'conservation')
    summary = {}
    for stage in ('alta', 'pagos', 'retornos', 'gastos', 'total'):
        group = [r for r in rows if stage == 'total' or r['fase'] == stage]
        summary[stage] = dict(transacciones=len(group), **{
            k: sum(r[k] for r in group) for k in ('peso', 'vB', 'comision_sat')})
    return dict(transacciones_distintas=len(txids), firmas_verificadas=counts,
                claves_SQIsign_distintas=len(pq_keys), claves_cambio_distintas=4,
                programas_convencionales_distintos=len(conventional_scripts),
                origen_sat=origin.value, saldos_finales_sat=final, saldo_final_sat=sum(final),
                resumen=summary, registros=rows)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Uso: python3 -B verify.py vectores.json path/to/verificar156')
    vectors = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
    result = verify(vectors, str(Path(sys.argv[2]).resolve()))
    print(json.dumps(result, indent=2, ensure_ascii=False))
