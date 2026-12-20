# Reproducing the PROJECT 512 experiment

[Overview](README.md) · [Technical note](TECHNICAL_NOTE.md) · [Experiment files](experiment/)

This guide covers the fixed PQ-157 run of 19 December 2026. All 27 source, data and notice files in `experiment/` match the PQ-158 review package byte for byte. The documentation and the scope of the file manifest have changed. Source comments, field names and some diagnostics are in Spanish. The archive contains no wallet, private key file or prebuilt executable.

## 1. Read the fixed records offline

Extract the ZIP first if you downloaded one. Run the following from the repository root with Python 3.10 or later. Use files with their original LF line endings.

```sh
cd experiment
python3 -I -B .
```

Expected summary for the archived run

```text
PQ-157 | 15 transactions | 4 x 248 vB | 5 direct exits | 5 conventional spends
104 archived blocks | matching tip and final MuHash | 1,004,000 - 31,000 = 973,000 test sat
```

The reader checks the 27 entries in `SHA256SUMS`, header links, transaction and witness commitments, payment keys, outpoints, sizes, balances and consistency of the recorded results. It compares the final MuHash values recorded by the three processes. It does not recompute the UTXO MuHash, validate proof of work, check signatures or start a node. The manifest covers only the listed files and provides no independent attestation of authorship.

## Environment for the remaining steps

Work in a disposable copy. Keep the same shell in `experiment/` for steps 2–5. Stop if a command fails. Downloads and builds may use the network. The node launchers require isolated Linux namespaces. Keep these tests separate from any real wallet or node.

Use Linux x86-64, Python 3.10+ and util-linux with user and network namespaces for nodes. Obtain dependencies before entering the isolated test. The working environment used Python 3.12, GCC 14.2, Boost 1.83, libevent 2.1.13, CMake 3.31.6, Ninja 1.11, Rust and Cargo 1.100.1, GNU tools and coincurve 21.0.0. Builds need standard C/C++ headers, binutils, pkg-config, patch, tar and the listed development packages. Source and stock binary hashes below refer to the tested versions. Follow the [Bitcoin Core download verification instructions](https://bitcoincore.org/en/download/) for release authenticity.

## 2. Replay with a stock node

Unmodified binaries are used only for the conventional check. P2P and wallets are disabled. The script creates a temporary regtest directory, checks the binary digest, replays the blocks and tests the five final spends before submitting the last block.

```sh
core=https://bitcoincore.org/bin/bitcoin-core-31.3
curl -fLSs "$core/bitcoin-31.3-x86_64-linux-gnu.tar.gz" -o stock.tar.gz
echo '864a06a5106e437a1b87b3c048cd7f14ee6140555262aae9d0e9e3b7bea87568  stock.tar.gz' | sha256sum -c - &&
  tar -xzf stock.tar.gz bitcoin-31.3/bin/bitcoind
unshare -Urn python3 -I -B stock.py bitcoin-31.3/bin/bitcoind vectores.json registro.json > replay.json
cmp stock.json replay.json
```

The archived run used a Linux x86-64 bitcoind binary with SHA-256 02e4491d63427e7a92a6b52e0686d5cb2ae530f403465027f97568d414fdb6db. Stock Core cannot check SQIsign authorization.

## 3. Rebuild and verify all 15 signatures

Use a Python build with RIPEMD-160 support in `hashlib`. This step can also run without step 2. The SQIsign archive is pinned by commit and SHA-256. The reader recompiles only the verification library. The labels from the earlier fixture format are retained.

```sh
curl -fLSs https://codeload.github.com/SQISign/the-sqisign/tar.gz/6d017708db403bf83977fa70770fc4f7f9e9ff21 -o sqisign.tar.gz
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install coincurve==21.0.0 cmake==3.31.6 ninja==1.11.1.4
sh lector/compilar.sh sqisign.tar.gz reader
python3 -B verify.py vectores.json reader/build/verificar156 > checked.json
cmp firmas.json checked.json
```

## 4. Replay with two modified nodes

This step uses the stock binary from step 2 and the SQIsign archive and build tools from step 3. The scripts verify archive digests before extraction, apply the exact lab patch and link two separate verification backends. Run the nodes with the supplied isolated launcher only. It creates fresh temporary data directories and a network namespace with loopback only. No live blockchain or user wallet is consulted.

```sh
curl -fLSs https://bitcoincore.org/bin/bitcoin-core-31.3/bitcoin-31.3.tar.gz -o bitcoin-31.3.tar.gz
JOBS=3 sh compilar.sh bitcoin-31.3.tar.gz sqisign.tar.gz nodes
sh ejecutar.sh nodes/nodeA nodes/nodeB new-run.json
unshare -Urn python3 -I -B stock.py bitcoin-31.3/bin/bitcoind vectores.json new-run.json > new-stock.json
```

The second node synchronizes over local P2P and both restart after the four payments. The harness checks the exact transaction sizes, fees, state, mempool admission and final chain verification. Fresh runs can vary in block hashes, logs, ordering of independent exits, executable hashes and P2P traffic volume. If the setup tip is old, the launcher mines one additional empty block before payment processing. The stock replay automatically includes it. Compare transaction IDs, weights, output balances and agreement between nodes within the same run.

## 5. Optional fresh fixtures

Skip this step for a fixed-data review. The fixed vectors suffice to reproduce the experiment. The optional generator creates new temporary test keys in RAM, signs one series, and exports only public data. It requires the SQIsign source extracted by step 3. New fixtures are separate datasets. In particular ECDSA lengths and transaction IDs can vary.

```sh
cmake -S generador -B generator -G Ninja -DCMAKE_BUILD_TYPE=Release -DSQI_PATH="$PWD/reader/lib"
cmake --build generator --target fixtures157 -j 3
unshare -Urn python3 -B generador/fixtures.py generator/fixtures157 fresh.json
python3 -B verify.py fresh.json reader/build/verificar156 > fresh-check.json
```

## Files and boundaries

| File | Purpose |
|---|---|
| vectores.json | 100 synthetic setup blocks, one funding transaction, four payments, five direct exits and five conventional spends |
| firmas.json | Reconstructed messages, signatures and key data for SQIsign, digests for conventional signatures, all weights and outpoints |
| registro.json | Modified-node records, four subsequent raw blocks, spend checks and restart state |
| stock.json | Stock replay, five ordinary admissions, final tip and UTXO summary |
| core-31.3.patch | Exact cumulative regtest-only lab patch. Contains historical formats outside the four-stage test |
| ensayo.py, core.py | Local P2P test and isolated node harness |
| verify.py, lector/, stock.py | Transaction-level verification and conventional replay |

There is no production deployment mechanism. Independent review, a smaller patch limited to the tested paths, recovery and reorg tests, and CPU and state accounting remain open.
