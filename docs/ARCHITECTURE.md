# Architecture

Prototype PrivateBIT v0, spec DRAFT 0.15. Regtest only. The normative text is `spec/PBIT-v0.md`; this page shows how the pieces fit.

## Components and data flow

```mermaid
flowchart LR
  subgraph User["User device"]
    W["pbit-wallet<br/>seed, notes, proofs"]
  end
  subgraph Optional["Optional"]
    R["pbit-relayer<br/>batches records, pays the fee"]
  end
  subgraph BTC["Bitcoin (regtest)"]
    C["commit tx<br/>P2TR output"]
    V["reveal tx<br/>script-path spend,<br/>envelope 'PBIT' in the witness"]
    M["manifest inscription<br/>pins VK text, Poseidon params, spec, source"]
  end
  subgraph Readers["Independent readers"]
    L["pbit-ledger (Rust, halo2_proofs)"]
    P["acceptance reader (Python, own verifier)"]
  end
  W -- "record file" --> R
  W -- "self-publish" --> C
  R --> C
  C --> V
  V --> L
  V --> P
  M --> L
  M --> P
  L -- "state: root, nullifiers, supply" --> W
```

- The **wallet** builds a record: a Halo 2 proof for 2 input notes and 3 output notes, the nullifiers, the new commitments and 3 encrypted note ciphertexts. It verifies its own proof against the pinned VK before the record leaves it (§10).
- The record reaches Bitcoin in one of two ways. The user can publish it themselves (commit, then reveal), which shows who pays the fee. Or a relayer puts it in an envelope with other records and pays the fee, collecting a fee note.
- **Bitcoin** stores, orders and keeps the data. It does not check proofs.
- Each **reader** scans blocks, reads only taproot script-path inputs, decodes envelopes and applies validation rules V-1 to V8 atomically per envelope. The result is a state digest per height. The two readers were written independently and must agree.

## A payment, step by step

```mermaid
sequenceDiagram
  participant A as Alice's wallet
  participant R as Relayer (optional)
  participant B as Bitcoin
  participant L as Readers
  participant Bo as Bob's wallet
  A->>A: pick 2 notes, build 3 outputs (Bob, change, fee)
  A->>A: prove, then verify the proof with the pinned VK
  A->>R: record file
  R->>R: precheck: anchor, nullifiers, proof
  R->>B: commit tx, then reveal tx with the envelope
  B->>L: block
  L->>L: V-1..V8, apply, new digest
  Bo->>L: scan records
  Bo->>Bo: try to decrypt each ciphertext, keep the matching notes
```

## Trust boundaries

| Party | Can | Cannot |
|---|---|---|
| Bitcoin miners | delay or censor carriers | change a record or forge a valid one |
| Relayer | refuse to publish, learn its own fee | spend or redirect notes, see amounts or recipients |
| Manifest publisher | choose the VK and the parameters | change a deployed manifest (clients pin it, Δ2). A key for a different circuit could hide a way to mint: the pinned key has to be rebuilt from the inscribed source (T21) |
| Reader operator | nothing beyond its own copy | make other readers accept a different state |
| Observer | see carriers, 2-in/3-out shape, MINT/BURN amounts, timing, who pays a self-published fee | see amounts, senders or recipients inside the pool |

## Where the trust roots are

- **On Bitcoin:** the manifest inscription and, through it, the inscriptions of the pinned VK text, the Poseidon parameters, the spec and the source archive. Each is checked against its SHA256 pin (§9).
- **Derived, not trusted:** every program derives the proving and verifying keys from its own circuit code at start-up and refuses to run if the hash of the key text differs from `vk_sha256`. There is no setup ceremony and no key file.
- **Outside the system:** the correctness of the circuit and of `halo2_proofs`. Neither the circuit nor this use of the library has been audited.

## Crates

| Crate | Owner | Role |
|---|---|---|
| `pbit-core` | D, B, C | field, Poseidon, notes, Merkle tree, records, manifest, encryption, addresses |
| `pbit-circuit` | D | R_transfer v0.1 circuit, Halo 2 prover and verifier, key derivation |
| `pbit-btc` | A | envelope encoding and decoding, commit/reveal publication |
| `pbit-relayer` | A | batching, fee policy, budget for unpaid records |
| `pbit-ledger` | B | deterministic state machine, reorgs, digest |
| `pbit-wallet` | C | CLI: keys, scan, send, restore, cancel, outbox |
| `acceptance/` | F | independent Python reader and acceptance tests |
| `benchmarks/` | E | sizes, fees, latency, throughput |
