# Bitcoin Private Money

Research and a regtest prototype for private payments whose data lives entirely in Bitcoin blocks: no custodian, no mandatory server, recovery from a 12-word seed.

**Status:** experimental. Runs on regtest only. The Groth16 setup is single-party and therefore insecure by construction. The circuit has not been audited. Do not use with real funds.

Final independent review: [`research/F-adversary/REVIEW-wave4.md`](research/F-adversary/REVIEW-wave4.md). Architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Delivery checklist: [`docs/DELIVERY.md`](docs/DELIVERY.md). Plain-language summary (Italian): [`docs/PLAIN-LANGUAGE.md`](docs/PLAIN-LANGUAGE.md).

## What was found

| Question | Answer with Bitcoin Core v32.1 |
|---|---|
| Hold real BTC in a private pool you can exit alone | Not possible without trusting an operator or a custodian. Would need a soft fork such as CCV or OP_CAT, none of which is active. |
| A new private asset with all data on-chain and no custodian | Works on regtest. Validity is enforced by every client replaying the chain, as with Runes; Bitcoin itself does not check the proofs. |
| Existing Runes, inscriptions or BRC-20 made private | Requires a custodian for Runes and inscriptions. BRC-20 through an indexer module: not tested. |
| Cost per payment (measured) | 454 vB published alone, 177 vB in a batch of 32. A plain BTC payment is 154 vB. |

Details, sources and counter-examples: [`decision.md`](decision.md). Protocol: [`spec/PBIT-v0.md`](spec/PBIT-v0.md).

## How it works

Each payment is one 664-byte record in a taproot script-path witness: 2 nullifiers, 3 note commitments (the third pays an optional relayer), an ephemeral key, 3 encrypted notes, and a 192-byte Groth16 proof on BLS12-381. BN254 is not used.

A relayer can publish records and pay the BTC fee, in exchange for a note bound by the proof. The sender then uses no BTC of their own.

Recipients scan every record, trial-decrypt notes (ECDH on secp256k1, ChaCha20-Poly1305) and keep those that open a commitment. The backup is the 12 words plus a birth height; any archival node supplies the rest.

## Layout

| Path | Content |
|---|---|
| `crates/pbit-core` | field encoding, Poseidon, keys, notes, Merkle tree, note encryption, addresses, record format |
| `crates/pbit-circuit` | transfer relation (2 inputs, 3 outputs), Groth16 prove, verify and batch verify |
| `crates/pbit-btc` | Bitcoin Core RPC, envelope encoding and reading, commit/reveal publishing |
| `crates/pbit-ledger` | deterministic state machine replaying the chain, reorg handling |
| `crates/pbit-wallet` | `pbit` command-line wallet |
| `crates/pbit-relayer` | `pbit-relayer`, batches records and pays the fees |
| `acceptance/` | independent reader in Python (proofs checked with snarkjs), acceptance tests, three-wallet scenario |
| `benchmarks/` | size, weight, fee and throughput measurements on regtest |
| `spec/` | protocol specification and byte-level serialization |
| `vectors/`, `params/` | test vectors and Poseidon parameters |
| `research/` | research reports and reviews (in Italian) |

## The process

The work was run as an experiment with seven AI agents, each with a separate role:
- A: Bitcoin transport;
- B: Ordinals and Runes;
- C: programmable-chain privacy systems;
- D: cryptography;
- E: custody;
- F: adversarial review;
- D2: an alternative proof system.

Every result was reviewed by a different agent, and the main claims were re-run independently. Their reports, reviews and the execution log are kept as written: `research/`, `decisions/`, `EXECUTION_LOG.md`. The original brief is `docs/MANDATE.md`.

## Build and test

Requirements:
- Rust (stable);
- Bitcoin Core v32.x;
- Python 3.9+;
- Node.js, only for snarkjs in the acceptance tests.

```sh
cargo build --locked --release
cargo test --locked --release -p pbit-core -p pbit-circuit -p pbit-ledger -p pbit-btc -p pbit-relayer --lib
cargo test --locked --release -p pbit-wallet --bins
```

Regtest integration tests and the three-wallet scenario (Alice 100 → Bob 37 → Carla 12, final balances 63 / 25 / 12, restore from seed, reorg) are described in [`acceptance/README.md`](acceptance/README.md). Every node is started with `-regtest -listen=0 -connect=0`; `infra/regtest.sh` refuses to continue if the node is not on regtest.

## Known limits

- **Setup and audit.** Single-party Groth16 setup. No audit.
- **Spending files.** Spending needs a 6.3 MB proving key that is not inscribed. The wallet checks it against the pinned verifying key at load time and verifies every proof it builds before publishing. A full restore needs an archival node, because pruned nodes and BIP 158 filters do not keep the data.
- **Privacy at the edges.** Deposits, withdrawals and the payer of a self-published record stay visible. In simulation, linkage drops to about 5–13% with 1,000 users and the recommended wallet rules. Below about 100 users it stays above 15%.
- **Malicious senders.** A sender can still publish a note the recipient cannot decrypt. Encryption verified in the proof (E2) fixes this; it is reviewed and planned for v0.2 (`research/D-crypto/relation-draft.md` §12).
- **Spam.** In the worst case, checking spam costs a reader 7.1 µs of CPU per vB on one thread and 7.8–8.4 µs/vB on four, against a threshold of 10. That was measured on a single machine.
- **Not measured.** Network-level and timing correlation, the real anonymity set, verification on slow hardware.

## License

MIT, see [`LICENSE`](LICENSE).
