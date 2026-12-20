# PROJECT 512

**Four 248 vB payments with fresh change on Bitcoin regtest**

Technical review draft · [JM512](https://github.com/JM512research) · 20 December 2026

Can one SQIsign III signature authorize a payment and fresh change in fewer than 250 virtual bytes? In this isolated experiment, each of four chained payments weighed **992 WU (248 vB)**. At the end of the sequence, five outputs remained spendable separately under the experimental rules.

The size comes with a storage cost. The payment puts two full public keys in its witness. The modified nodes retain **129 extra bytes per live output**, or **645 key bytes** for the five outputs, before database overhead. A wallet needs the transaction context to recognize its output.

> **Regtest only. Never send real funds to these programs.** Stock Bitcoin Core does not enforce the experimental authorization. The project name refers to a research goal. These results establish neither 512-bit classical nor 256-bit quantum security.

## What was measured

| Stage | Transactions | Size per transaction |
|---|---:|---:|
| Fund the experiment from native SegWit | 1 | 231 vB |
| Pay a recipient and renew the change key | 4 | 248 vB |
| Return each branch to native SegWit or Taproot | 5 | 160 or 172 vB |
| Spend those conventional outputs | 5 | 110 or 111 vB |

Two modified Bitcoin Core 31.3 processes on one host used separate C and Rust SQIsign verifiers. After a clean restart, both processes used `testmempoolaccept` to check each of the five pre-signed exits separately. All five passed on both nodes. A third, unmodified process replayed the recorded blocks. Its mempool test covered only the five final conventional spends.

## Check the records

Clone the repository or extract its ZIP. From the directory containing this README, run the following with Python 3.10 or later.

```sh
python3 -I -B experiment
```

The check uses the standard library and runs offline. It reads the stored transactions and block records. It compares recorded node results and checks the file manifest. Signature verification and node replay are separate procedures.

- [Technical note](TECHNICAL_NOTE.md) covers the encoding, size calculation and storage cost.
- [Reproduction guide](REPRODUCE.md) covers signature verification, stock replay and the modified-node experiment.
- [Experiment files](experiment/) include the patch, fixed data and original test harness.

## Request for review

Can you reconstruct all five live public keys from the archived block at height 102 without using the generator or either node’s saved state? Compare your result with the [reference values](TECHNICAL_NOTE.md#height-102-reference-values). Reports of CPU time, memory and disk usage are especially useful. Please include the software versions, hardware and measurement method in a repository issue.

The experiment used synthetic funds and disposable test keys. Wallet recovery, reorganizations, resource limits and deployment remain open. No BIP number has been assigned.

## Provenance

JM512 used AI assistance to develop the prototype, prepare and run tests, and draft the documentation. The results are internal. Independent reproduction is welcome.

## License

JM512 licenses the original PROJECT 512 code under the [MIT License](LICENSE).

Third-party materials retain their own licenses. See the [Bitcoin Core notice](experiment/COPYING-Core) and the [SQIsign license](experiment/sqi/LICENSE) and [notice](experiment/sqi/NOTICE).
