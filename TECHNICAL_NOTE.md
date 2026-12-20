# Request for review | Four 248 vB SQIsign III payments with change on Bitcoin regtest

[PROJECT 512](README.md) · JM512 · Technical review draft · 20 December 2026

PROJECT 512 describes a research goal. This experiment measured transaction size and interoperability. It did not establish 512-bit classical or 256-bit quantum security. The underlying run is PQ-157, performed on 19 December 2026.

We tested one question. Can a single-input payment using a candidate post-quantum signature create two independently spendable outputs in 250 vB or less, then return each branch to a standard Bitcoin output?

In one isolated regtest chain the answer was **yes for this experimental rule set**. Four payments with fresh change keys occupied 248 vB each. All four recipients and the final change holder exited directly to P2WPKH or P2TR. Each resulting output was spent in an ordinary transaction. We invite independent reproduction and review of the state required to achieve this size.

**Do not send funds to the experimental programs.** The signing rules require modified Bitcoin Core nodes. Stock Bitcoin Core does not enforce SQIsign. This draft is for technical review only.

## One chain, four stages

The 100 preparation blocks create and mature one synthetic P2WPKH coin of 1,004,000 sat. The following table excludes coinbase transactions and sums virtual sizes after rounding each transaction separately.

| Height | Operation | Count | vB each | Sum of vB | Unspent test sat |
|---:|---|---:|---|---:|---:|
| 101 | P2WPKH funding | 1 | 231 | 231 | 1,000,000 |
| 102 | SQIsign III payment with change | 4 | 248 | 992 | 988,000 |
| 103 | Direct exit to P2WPKH or P2TR | 5 | 3 × 160 and 2 × 172 | 824 | 978,000 |
| 104 | Spend the five conventional outputs | 5 | 3 × 110 and 2 × 111 | 552 | 973,000 |

The 15 transactions weighed 10,386 WU and summed to 2,599 vB. The fixed fees totalled 31,000 test sat. This benchmark measures serialized transactions. It does not price CPU time or persistent state.

Each payment spends one previous output. Output 0 pays 100,000, 150,000, 200,000 or 250,000 sat in turn. Output 1 returns 897,000, 744,000, 541,000 or 288,000 sat. Payments 2–4 consume the previous output 1. The four payments entered the experimental mempools before the same block confirmed them in dependency order. A dependent payment still needs its ancestors confirmed in or before its block.

After a clean restart using the existing node database, each modified node evaluated each exit separately with an empty mempool and no peers. These nodes checked pre-signed transactions. The experiment did not restore private keys or reconstruct a wallet from backup. Recipients 1 and 3 and the final change holder exited to P2WPKH. Recipients 2 and 4 exited to P2TR. Each branch then spent to another key of the same type. The final amounts were 97,000, 147,000, 197,000, 247,000 and 285,000 sat. There was no intermediate single-output SQIsign transfer and no requirement to spend a sibling.

## Encoding tested

Each transaction in the recorded series is version 2 with one input, empty scriptSig, sequence 0xffffffff and locktime zero. The last two values describe the fixtures. B is the Bitcoin serialization without marker, flag or witness. X is the 129-byte verification key of the spent coin, V its amount in satoshis, and LE64 the eight-byte little-endian encoding. C consists of 32 copies of the byte 0x42, used only in the lab. Quoted labels are ASCII without terminators, unquoted byte strings are hexadecimal, slices are half-open and || means concatenation.

1. Funding uses a compressed P2WPKH key and SIGHASH_ALL. The positive output has script `57 20 || X[:32]`. A separate zero-value output carries `6a 4c 61 || X[32:]`. The P2WPKH signature binds both outputs.
2. The joint transaction has two positive outputs. Its witness is [Y, Z, S], with two 129-byte public keys and one 306-byte SQIsign III signature. X, Y and Z must be pairwise distinct. D is `SHA256("PQ154KEY" || Y || Z)`. The scripts are `58 10 || D[:16]` and `58 10 || D[16:]`. Check both halves together, then verify S under X on the full payment message.
3. For each exit, the only witness item is a 306-byte SQIsign III signature under the spent coin's key. Its only output uses native P2WPKH or P2TR. The destination and amount are in B. Verify the full exit message.
4. The last five spends use ordinary BIP 143 SIGHASH_ALL or BIP 341 key-path SIGHASH_DEFAULT.

```text
payment = "PQ154JT1" || C || 00010504 || X || LE64(V) || B || Y || Z
exit    = "PQ151EX1" || C || 00010501 || X || LE64(V) || B
```

The messages are 544 bytes for a payment and 263 or 275 bytes for an exit. The payment's stripped size is 105 bytes. The marker, flag, stack count and three length-prefixed items add 572 bytes. Applying [BIP 141](https://bips.dev/141/) gives 3 × 105 + 677 = 992 WU, or 248 vB. This is the size of one complete transaction without amortization.

## Where the cost goes

The complete ordered keys are supplied by the creating transaction. A payee supplies a 129-byte verification key before construction. An isolated 16-byte program does not identify a full recipient key. The pair digest depends on both keys, so a wallet needs the transaction context to recognize its output. No standalone address protocol was demonstrated. The modified nodes retain 97 extra key bytes for the funding coin and the full 129-byte key per joint output. Five live joint outputs after height 102 therefore require **645 bytes of auxiliary key data**, excluding ordinary UTXO storage and bookkeeping. The condition on X, Y and Z applies within a transaction. The wallet must manage historical freshness and validate the payment instructions. Fixed ordering reveals the change pattern.

## Height 102 reference values

For a block-only comparison, read the raw hex in `blocks[1].block` of [registro.json](experiment/registro.json). Ignore the coinbase. Read the other four transactions in block order. Each transaction pays the recipient at output 0 and sends change to output 1. The next payment spends the preceding change, leaving only the last change unspent.

| Payment in block | Transaction ID prefix | Output | Test sat | Witness item, zero-based |
|---:|---|---:|---:|---:|
| 1 | `bb8b4721` | 0 | 100,000 | 0 |
| 2 | `7c8d502b` | 0 | 150,000 | 0 |
| 3 | `a85234f8` | 0 | 200,000 | 0 |
| 4 | `7f4a61c8` | 0 | 250,000 | 0 |
| 4 | `7f4a61c8` | 1 | 288,000 | 1 |

Concatenate the five 129-byte witness items in table order, without lengths or separators. The 645 raw bytes have the following single SHA-256 digest.

```text
594a759677b3f7104be2a9f602274a3c3614a04602e67e6c874e03a0eed2686b
```

This comparison checks byte order and key extraction for the archived block. The experiment stores the full keys. The digest above is a reviewer convenience and is absent from the transaction format. The five values sum to 988,000 test sat.

## Evidence and limits

Two processes on one host shared the same modified Core 31.3 code. One used the [SQIsign reference C implementation](https://github.com/SQISign/the-sqisign/tree/6d017708db403bf83977fa70770fc4f7f9e9ff21). The other used [sqisign-verify 0.7.0](https://crates.io/crates/sqisign-verify/0.7.0) in Rust. Both checked the four payments and five exits during mempool and block processing. A separate reader reconstructed all 15 signed messages and verified nine SQIsign III, four ECDSA and two Schnorr signatures. This reader shares the C library with the first node.

A third, unmodified Core 31.3 process on the same host received blocks 1 through 103 via submitblock, with P2P disabled. It admitted the five **final conventional spends** to its standard regtest mempool and confirmed them in the archived block 104. All three instances agreed on the final block and UTXO MuHash and completed verifychain 4 0. Only the two modified nodes enforced the new authorization. The stock replay says nothing about standard relay of the internal transactions.

- Final block — `2043591c2450cc7ded3ab26d54f5c2608200b0201fcf0afc7a99191b74fa2a96`
- Final UTXO MuHash — `e0577a3967a01d7639844fc13cae7c2d7018798b9fcd25a5af62b636a850851a`
- Public fixture SHA-256 — `98ac07ab8ddeb4c43ba8a8ab55e10500b360cfc43bd9e52290b2e74ffb351ca0`

[SQIsign III](https://sqisign.org/) targets NIST category III and is a [candidate under evaluation](https://csrc.nist.gov/news/2026/nist-advances-9-candidates-to-the-3rd-round-of-pqc). Entry and final spending rely on the conventional schemes. This is a functional experiment with freshly generated, disposable keys. It leaves recovery from a backup, reorganizations, resource limits, deployment and independent review open.

## Review requested

1. Can a separate implementation reconstruct the 544-byte payment messages, all five exit messages and each child's full key from the published bytes?
2. What is the measured processing and storage cost, including undo data and reindexing, compared with ordinary one-input payments with change?
3. Can an independent wallet reconstruct the five live outputs after height 102, without consulting the test generator?

The [experiment directory](experiment/) contains the fixed vectors, recorded blocks and a dependency-free reader. The [reproduction guide](REPRODUCE.md) describes the checks. The cumulative patch contains earlier lab options. This note covers only the paths above. There is no assigned BIP number, production address format, or reserved witness version. Related work includes [BIP 360](https://bips.dev/360/) on a Merkle-root output type. Conventional signing follows [BIP 143](https://bips.dev/143/) and [BIP 341](https://bips.dev/341/).
