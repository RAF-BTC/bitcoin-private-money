# Bitcoin Private Money

Research and a regtest prototype for private payments whose data lives entirely in Bitcoin blocks: no custodian, no mandatory server, recovery from a 12-word seed.

**Status:** experimental. Runs on regtest only. Neither the circuit nor the code has been audited. Do not use with real funds.

The proof system is Halo 2: no trusted setup and no key file. The first version used Groth16; the reasons for the change are in [`decisions/04-halo2-migration.md`](decisions/04-halo2-migration.md).

Independent review of the Groth16 version: [`research/F-adversary/REVIEW-wave4.md`](research/F-adversary/REVIEW-wave4.md). The Halo 2 version passed the same acceptance tests, run again on 2026-12-22, but has not had a new full review. Architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Delivery checklist: [`docs/DELIVERY.md`](docs/DELIVERY.md). Plain-language summary (Italian): [`docs/PLAIN-LANGUAGE.md`](docs/PLAIN-LANGUAGE.md).

## What was found

| Question | Answer with Bitcoin Core v32.1 |
|---|---|
| Hold real BTC in a private pool you can exit alone | Not possible without trusting an operator or a custodian. Would need a soft fork such as CCV or OP_CAT, none of which is active. |
| A new private asset with all data on-chain and no custodian | Works on regtest. Validity is enforced by every client replaying the chain, as with Runes; Bitcoin itself does not check the proofs. |
| Existing Runes, inscriptions or BRC-20 made private | Requires a custodian for Runes and inscriptions. BRC-20 through an indexer module: not tested. |
| Cost per payment (measured) | 1,440 vB published alone, 1,190 vB in a batch of 32, 1,185 vB in a full batch of 84. A plain BTC payment is 154 vB. The Groth16 version took 454 and 177 vB. |

Details, sources and counter-examples: [`decision.md`](decision.md). Protocol: [`spec/PBIT-v0.md`](spec/PBIT-v0.md).

## How it works

Each payment is one 4,696-byte record in a taproot script-path witness: 2 nullifiers, 3 note commitments (the third pays an optional relayer), an ephemeral key, 3 encrypted notes, and a 4,224-byte Halo 2 proof (IPA over the Pasta curves). Every program derives the keys from its own code and checks their hash against the inscribed manifest.

A relayer can publish records and pay the BTC fee, in exchange for a note bound by the proof. The sender then uses no BTC of their own.

Recipients scan every record, trial-decrypt notes (ECDH on secp256k1, ChaCha20-Poly1305) and keep those that open a commitment. The backup is the 12 words plus a birth height; any archival node supplies the rest.

## Layout

| Path | Content |
|---|---|
| `crates/pbit-core` | field encoding, Poseidon, keys, notes, Merkle tree, note encryption, addresses, record format |
| `crates/pbit-circuit` | transfer relation (2 inputs, 3 outputs), Halo 2 key derivation, prove and verify |
| `crates/pbit-btc` | Bitcoin Core RPC, envelope encoding and reading, commit/reveal publishing |
| `crates/pbit-ledger` | deterministic state machine replaying the chain, reorg handling |
| `crates/pbit-wallet` | `pbit` command-line wallet |
| `crates/pbit-relayer` | `pbit-relayer`, batches records and pays the fees |
| `acceptance/` | independent reader in Python with its own Halo 2 verifier, acceptance tests, three-wallet scenario |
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
- Python 3.9+, standard library only;
- ord 0.29.2, only for the test that inscribes the deployment with an ordinary wallet.

```sh
cargo build --locked --release
cargo test --locked --release -p pbit-core -p pbit-circuit -p pbit-ledger -p pbit-btc -p pbit-relayer --lib
cargo test --locked --release -p pbit-wallet --bins
python3 -I acceptance/tests/run_offline.py      # independent Python reader, no node needed
```

Regtest integration tests and the three-wallet scenario (Alice 100 → Bob 37 → Carla 12, final balances 63 / 25 / 12, restore from seed, reorg) are described in [`acceptance/README.md`](acceptance/README.md). Every node is started with `-regtest -listen=0 -connect=0`; `infra/regtest.sh` refuses to continue if the node is not on regtest.

## Known limits

- **No audit.** The inscribed key text does not show by itself that the key belongs to the right circuit. That has to be checked by building the inscribed source; the acceptance tests do it.
- **Size.** A payment takes about nine times the space of a plain BTC payment. Halo 2 costs about three times as much as Groth16 for a payment published alone, and seven times in a batch.
- **Restore.** A full restore needs an archival node, because pruned nodes and BIP 158 filters do not keep the data.
- **Quantum computers.** Neither the proofs nor the encryption of the notes resists them. Data written on the chain today could be decrypted later by whoever also knows the recipient's address.
- **Privacy at the edges.** Deposits, withdrawals and the payer of a self-published record stay visible. In simulation, linkage drops to about 5–13% with 1,000 users and the recommended wallet rules. Below about 100 users it stays above 15%.
- **Malicious senders.** A sender can still publish a note the recipient cannot decrypt. Encryption verified in the proof (E2) fixes this; it is reviewed and planned for v0.2 (`research/D-crypto/relation-draft.md` §12).
- **Spam.** In the worst case, checking spam costs a reader 5.8–6.0 µs of CPU per vB on one thread and 6.0–6.4 µs/vB on four (the default), against a threshold of 10. That was measured on a single machine with no other heavy work; on a busy one the cost can pass the threshold.
- **Not measured.** Network-level and timing correlation, the real anonymity set, verification on slow hardware.

## License

MIT, see [`LICENSE`](LICENSE).
