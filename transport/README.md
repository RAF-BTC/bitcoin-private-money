# transport/ — PBIT v0 on Bitcoin: envelope, raw-block reading, ord

Owner: A. Normative base: `spec/PBIT-v0.md` DRAFT 0.14 §7 and §8.2 (V-1). A TRANSFER record is
4,696 B and a MINT record 4,768 B; `pbit-btc` treats records as opaque bytes.
Code: `crates/pbit-btc` (§1–§6, §8, §9) and `crates/pbit-relayer` (§7).
Independent vectors: `transport/vectors/envelope_v0.json`, produced by `transport/gen_vectors.py`
with the Python library `research/A-core/scripts/btclib.py`, which passes the BIP340 and BIP341 test
vectors and shares no code with the Rust crate.

## 1. Envelope (encoder)

The leaf is:

```
OP_PUSHBYTES_32 <x-only key> OP_CHECKSIG
OP_0 OP_IF OP_PUSHBYTES_4 "PBIT" OP_PUSHBYTES_1 0x00 <chunk_1> … <chunk_k> OP_ENDIF
```

- Chunks are at most 520 B. Every push uses the **length-based canonical opcode**:
  - `OP_PUSHBYTES_n` for 1–75 B;
  - `OP_PUSHDATA1` for 76–255 B;
  - `OP_PUSHDATA2` for 256–520 B.
- There is at least one chunk (spec DRAFT 0.10 §7.1). `CommitInfo::for_payload` refuses an empty
  payload.
- A 1-byte value is always `OP_PUSHBYTES_1 <b>`, never `OP_0`/`OP_n`. This differs from the
  BIP62/MINIMALDATA rule. MINIMALDATA does not apply here: the branch is never executed.
- The encoder rejects (panics on) any leaf that contains, outside a push, an opcode other than
  `OP_CHECKSIG`/`OP_IF`/`OP_ENDIF` or any OP_SUCCESSx (`envelope::leaf_is_safe`).
- The commit is `P2TR(internal = K, single leaf)`. K is the leaf's signing key, as required by spec DRAFT 0.3 §7.2
  (Δ3, A W4). From DRAFT 0.9 §3.2, K = `commit_key_for_payload(seed64, P)`, derived from
  KDF("commit/" ‖ SHA256(P)) with no counter, for both self-publishers and relayers. Before 0.3 the internal key
  was NUMS.
- The reveal spends the leaf with a SIGHASH_DEFAULT signature (64 B). Its witness is
  `[sig, leaf, control block (33 B)]`.
- **Reveal output** (since 2026-12-17, review C8): a single 0-value `OP_RETURN OP_PUSHBYTES_4
  00000000`. The whole commit value is the reveal fee, with a minimum of 330 sat because the commit
  output must not be dust.
- **nLockTime** follows Core's anti-fee-sniping rule (tip height, or with probability 1/10 up to 99
  blocks lower) on commit, reveal and cancellation.
- **Carrier signing** (spec §8.2 V-1 Δ7): carriers are signed only with SIGHASH_DEFAULT, and the fee
  sits in the carrier itself.

## 2. Reader rule (normative clarification; agreed with the ledger's provisional reader)

For every input of every transaction (spec DRAFT 0.10 §7.1;
`extract_envelopes(tx, prevouts)`):

1. the input's prevout must be witness v1 with a 32-byte program (P2TR). P2WSH, P2WPKH and inputs
   without a prevout are never read, because their witness arguments can be malleated by third
   parties and could imitate the template;
2. the witness must have at least 2 elements, and its last element must not start with `0x50`
   (annex);
3. the last element must be a control block: 33 + 32k bytes, k ≤ 128, first byte & 0xfe == 0xc0;
4. the tapscript is the second-to-last element;
5. the tapscript must be **exactly** the leaf of §1: same tokens, canonical pushes, nothing after
   `OP_ENDIF`;
6. anything else means the input carries **no envelope**: a non-push opcode, a non-canonical
   push, a truncated push, a version ≠ 0x00, a missing key prefix, a second envelope, or zero
   chunks after the version push (spec DRAFT 0.10 §7.1, F URGENT 15).

Consequences:
- An input carries at most one envelope, so a transaction carries several envelopes only through
  several inputs, in input order. The term "envelope order within the input" in spec §8.1 is
  therefore always 0.
- The record identifier is `(txid, input_index, record_index)`. It uses the txid, never the
  wtxid. A third party cannot alter the leaf without breaking the taproot commitment (wave 1,
  `research/A-core/logs/30_policy_results.jsonl`).

`transport/vectors/envelope_v0.json` holds 10 leaf vectors, 19 decoder vectors and 9 input vectors.
The input vectors pair a prevout scriptPubKey with a witness. They include a P2WSH input with the
template in the second-to-last element, which must be ignored. The vector set contains:
- leaf vectors (payloads of 1, 75, 76, 255, 256, 520, 521, 1040, 1041 and 50,000 B) give the
  leaf's SHA256, tapleaf hash, output key (internal key = signing key), control block and regtest address;
- decoder vectors: tapscript → expected payload, or `null`.

The provisional reader in `crates/pbit-ledger/src/chain.rs` (B) agrees with all 29 vectors:
`research/A-core/logs/wave2/xcheck_B_reader_vs_A_vectors.txt`.

## 3. Reading raw blocks (for the Rust ledger and the Python reader)

- **Call:** `getblock <hash> 3` on a node with undo data, i.e. not pruned (v32.1 `TxToUniv`). For
  each transaction it returns:
  - `hex`;
  - `vsize` = ceil(weight/4), the BIP141 value without sigop adjustment, which V-1 uses;
  - `fee`;
  - `vin[].prevout {value, scriptPubKey.hex}`;
  - `vin[].txinwitness` (hex array).
- **Python reader (F):** it can work on `txinwitness` alone, with no transaction parser, and
  compute the fee as Σ prevout − Σ vout.
- **Checks in `pbit_btc::fetch_block`:** the txid recomputed from `hex`, vsize = node vsize,
  fee = Σ prevouts − Σ outputs = node fee. Any mismatch is an error.
- **Pruned nodes:** `fetch_block` fails ("prevout missing") when undo data is gone. The ledger
  needs an archival node (G2; wave 1 `logs/95_pruning.log`).
- **Amounts:** BTC with 8 decimals, converted to satoshi by rounding `x·1e8`. This is exact
  because 21·10^14 < 2^53.

## 4. ord compatibility

- **PBIT records are not ord inscriptions.** ord 0.29.2 only recognises envelopes whose first
  push after `OP_IF` is `"ord"` (`src/inscriptions/envelope.rs:160-163`). A PBIT envelope
  produces no inscription: wave 1, case D3 in `research/A-core/logs/60_discriminant.json`. A
  reveal also creates no sat-bound object, and ord does not show it in its explorer.
- **G5 artifacts are standard ord inscriptions** (spec §7.3): manifest, pinned verifying-key text,
  source archive, Poseidon parameters, spec and HTML verifier.
  - `manifest_id_bytes` = 36 B (txid in internal order ‖ u32 index).
  - For a single-inscription reveal the index is 0.
- **Reading G5 artifacts without ord:** parse the ord envelope (tag `01` = content-type, empty
  push = start of body) from the reveal's witness, as `research/A-core/scripts/rawreader.py`
  does. Its inscription IDs agreed with ord's in wave 1.
- **Through ord:** `/content/<id>`, or recursion `/r/...` for an inscribed HTML verifier.
  - All `/content` pages share one browser origin: never store keys there (wave 1,
    `logs/88_shared_origin_storage.txt`).
  - ord 0.29.2 refuses `.wasm` files: use `.bin`.

## 5. Measured costs (regtest, Core v32.1)

Integration tests, `research/A-core/logs/wave2/pbit_btc_tests_v07.log` (OP_RETURN reveal output).
Before the change every reveal was 28 vB larger.

| Payload | Reveal vB | Reveal fee at 2 sat/vB |
|---|---|---|
| 1 B | 104 | 330 sat (the 330-sat commit minimum applies) |
| 520 B | 234 | 468 sat |
| 521 B (2 chunks) | 235 | 470 sat |
| 50,000 B | 12,676 | 25,352 sat |

In every case commit and reveal were accepted as a 1p1c package and mined in the same block at
positions 1 and 2. The commit's size depends on the inputs the Core wallet picks.

### 5.1 Records of 4,696 B, measured

Every figure below is a size reported by Core v32.1 (`getmempoolentry`, `getblock`) on a regtest
node started with `-acceptnonstdtxn=0` and default mempool policy otherwise. One row per experiment:
`transport/large_records.csv`; derived cost model: `transport/large_records_cost_model.csv`; logs:
`research/A-core/logs/wave5/`. To reproduce: `transport/measure_large_records.sh` (it starts two
nodes in a temporary directory, runs `crates/pbit-btc/tests/large_records.rs` and stops them).

| Item | vB | WU |
|---|---|---|
| commit (1 P2TR input, commit and change outputs) | 154 | 616 |
| reveal with 1 TRANSFER record | 1,286 | 5,141 |
| self-publish of one TRANSFER (commit + reveal) | 1,440 | 5,757 |
| reveal with 1 MINT record | 1,304 | 5,214 |
| each further record in the same envelope | 1,181.53 | 4,726.13 |
| fixed cost per carrier (commit + reveal without its record) | 258.47 | 1,030.87 |

One envelope with K TRANSFER records, payload `varint(K) ‖ (varint(4696) ‖ record)*`, commit and
reveal submitted together with `submitpackage` at 1 sat/vB, mined and read back:

| K | Payload B | Reveal WU | Reveal vB | Reveal vB per record | Commit + reveal vB |
|---|---|---|---|---|---|
| 1 | 4,700 | 5,141 | 1,286 | 1,286.0 | 1,440 |
| 2 | 9,399 | 9,867 | 2,467 | 1,233.5 | 2,621 |
| 8 | 37,593 | 38,224 | 9,556 | 1,194.5 | 9,710 |
| 32 | 150,369 | 151,653 | 37,914 | 1,184.8 | 38,068 |
| 64 | 300,737 | 302,888 | 75,722 | 1,183.2 | 75,876 |
| 83 | 390,018 | 392,684 | 98,171 | 1,182.8 | 98,325 |
| 84 | 394,717 | 397,410 | 99,353 | 1,182.8 | 99,507 (largest standard envelope) |
| 85 | 399,416 | 402,136 | 100,534 | — | refused: `tx-size` |

- **Largest standard envelope:** 84 TRANSFER records or 83 MINT records (398,695 WU). The longest
  standard payload is 397,292 B (exactly 400,000 WU); one byte more is refused with `tx-size`.
- **Over the limit:** `prepare_publish` refuses before it touches the wallet ("reveal would weigh
  about 402136 WU > 400000 (non-standard)"). The node answers `tx-size` to `sendrawtransaction` and
  "transaction failed: tx-size" to `submitpackage`. The reveal is valid by consensus: mined with
  `generateblock`, it is read back by `extract_envelopes`, so a reader must not assume the 400,000
  WU limit. One envelope of 840 records (3,970,351 WU) was mined and read back.
- **Estimators:** `reveal_vsize` equalled the node's vsize in every experiment (53 rows), including
  the last chunk at 75/76, 255/256 and 520/521 B, a leaf of 252/253 and 65,535/65,536 B, a payload
  of 65,535/65,536 B, and 2 to 80 inputs. With `fee_for` the reveal never paid less than the rate
  asked for, so the carrier floor of 1 sat/vB (V-1) holds.
- **One envelope per input:** each record costs 1,260 vB instead of 1,182. 79 inputs fit the
  standard weight (398,183 WU), 80 do not. Limits while the commits are unconfirmed are in §8.
- **Per block:** the default block template (`-blockreservedweight=8000`) mined 10 envelopes of 84
  records and one of 2: 842 records, block weight 3,991,679 WU. With an envelope of 3 instead, it
  left that reveal for the next block. Built by hand, a block with 10 × 84 + 3 = 843 records is
  valid (3,996,405 WU) and one with 844 is not (`bad-blk-weight`).
- **Reading** (two runs, on a machine that other builds were using): `extract_envelopes` on a
  full block of envelopes takes 0.30–0.54 ms. Its time per byte is 0.03–0.05 ns from 47 kB to
  1.6 MB and 0.08–0.10 ns at 3.2–4.0 MB: it is one copy of the payload, and nothing in it grows
  with the square of the size. `fetch_block` on such a block takes 130–186 ms, almost all of it in
  the node and in the 16 MB JSON answer of `getblock` verbosity 3. A hostile 3.9 MB leaf (a valid
  header followed by one-byte chunks, OP_NOP or empty pushes) costs 10–12 ms and a token vector of
  about 94 MB (24 B per token).

## 6. Commit without reveal (cancellation)

- `pbit_btc::recover_commit` spends the commit through the **key path**, signing with K tweaked by
  `H_TapTweak(K ‖ tapleaf_hash)`. The witness is a single 64-byte signature, so the envelope is never
  published.
- The cancellation tx is 111 vB. Integration test `recover_commit_without_reveal`: the commit
  block and the cancellation block contain no envelope, and the leaf bytes appear in no
  transaction.

**Carrier fee floor (V-1).**
- Core v32.1 relays and mines down to 0.1 sat/vB, but the ledger ignores every record of a
  carrier below the manifest's `min_carrier_feerate` (1 sat/vB in v0).
- `publish` and `publish_with` therefore refuse a lower feerate before touching the wallet (unit
  test `publish_refuses_feerate_below_carrier_floor`).
- Measured end to end: a reveal carrying a valid record at 0.5 sat/vB is relayed and mined, and the
  ledger reports `Reject::FeeFloor` with the state unchanged. Re-published at 2 sat/vB, the same
  record is applied (test `pbit-relayer/tests/regtest_e2e.rs`).

## 7. Relayer (`crates/pbit-relayer`)

**Checks.** For each record, `check_record` runs, cheapest first:
1. `Record::decode`;
2. the fee note: `ct_2` must decrypt with the relayer's `ivk_enc`, its plaintext must open `cm_2` to
   the relayer's `a_pk` in the deployment asset, and its value must be at least `min_fee`;
3. `Ledger::precheck` at `tip + 1` (V0–V6, the same code as `apply_block`);
4. `pbit_circuit::verify` on the record's proof **alone** (6.5–6.9 ms).

One proof that does not verify, even 4,224 random bytes, voids every record of its envelope (spec
§8.2.3). So there is no way around step 4: `plan_envelopes` takes only `Checked` values, and only
`check_record` makes them. `publish` runs all four checks again on every file of the queue, paid or
unpaid; a file that fails is dropped and logged in `rejected.jsonl`.

**Envelopes.** `plan_envelopes` puts paid records before unpaid ones, each in queue order, with
disjoint nullifiers across the whole plan.
- Records with an anchor at least 6 blocks deep share envelopes. An envelope is closed at the first
  record that exceeds `--max-batch` or 400,000 WU (84 TRANSFER or 83 MINT records), and that record
  opens the next one. One `publish` sends as many envelopes as the queue fills.
- Shallower records wait, or with `--shallow-alone` each travels in an envelope of its own (spec §10,
  R-1).
- `check_feerate` refuses feerates under the manifest floor.

**Funding.** Every envelope is funded with `Coins::Confirmed`: two large envelopes linked by
unconfirmed change do not fit in one cluster (§8). The funding wallet therefore needs one confirmed
coin per envelope and block; a full envelope costs about 199,000 sat at 2 sat/vB. When the coins run
out, `publish` sends what it can, leaves the other records queued and lists the envelopes it could not
fund under `unpublished`.

**Unpaid fallback (spec §10, F URGENT 19).** `FeePolicy { min_fee, accept_unpaid }`. With
`accept_unpaid` (off by default; `init --accept-unpaid`), a record whose `ct_2` does not decrypt with
the relayer's key is accepted as unpaid work (`unpaid: true`, fee 0). This covers a user whose chosen
relayer is silent. The record is unchanged, so its fee note still pays the relayer it is addressed to.
Everything else still applies: a fee note that does decrypt must open `cm_2` and reach `min_fee`, and
precheck and proof are unchanged.

**Unpaid budget (spec §10, F URGENT 25).** `UnpaidBudget` caps that work. The values are set at
`init` and stored in `config.json`:

| Limit | Flag | Default |
|---|---|---|
| unpaid records published per block (counted at the tip height of each `publish`) | `--unpaid-max-per-block` | 1 |
| sats charged to unpaid records in any 24 hours | `--unpaid-max-sat-per-day` | 20,000 |
| unpaid records waiting in the queue (each is verified again at every `publish`) | `--unpaid-max-queued` | 10 |

- An unpaid record is charged the reveal fee it adds to the paid records' reveal. In an envelope
  without paid records, it is charged the whole reveal fee plus a 250 vB commit (two P2WPKH inputs,
  the commit output and a P2TR change output, rounded up).
- At 2 sat/vB (unit test `unpaid_budget_per_day`): one TRANSFER in an envelope without paid records
  3,072 sat, one next to a paid record 2,362 sat. The default cap allows 6 to 8 unpaid records a day.
- Each publication with unpaid records is logged in `unpaid.jsonl` **before** broadcast, so a crash
  can only overstate the spending. The charge is taken back when nothing was broadcast.
- Unpaid records wait until their anchor is at least 6 blocks deep, even with `--shallow-alone`.
- `submit` refuses an unpaid record when `max_queued` unpaid records are already waiting
  (`UnpaidQueueFull`).

**Binary.** The state directory holds the config, the mnemonic (0600), the manifest, the ledger state,
the queue, the pending batches and the logs. The verifying key is derived from the circuit at every
start and must match the manifest: there is no key file. Commands:
- `init` checks the manifest against `--manifest-sha256` (spec §9 pin), its proof system and its
  verifying key, creates the state and syncs the ledger;
- `address` prints the PBIT address to which users pay the fee;
- `submit <file>` accepts raw bytes or hex, runs the four checks and refuses a nullifier that is
  already queued or in a pending batch;
- `publish --max-batch N --feerate F [--shallow-alone]` does, in order:
  - sends again the pending batches whose reveal is neither in the mempool nor in a block, commit and
    reveal together
    with `submit_pair`. A reorg can evict them: their anti-fee-sniping nLockTime is non-final at a
    lower height;
  - checks the whole queue again at the new tip;
  - holds the records of a pending batch (`held_by_pending`);
  - holds the records whose nullifier is already spent by someone else's carrier in the mempool
    (`in_mempool_carrier`, F URGENT 29). `pbit_btc::mempool_envelopes` reads those carriers with the
    block rule. If the carrier is mined, the next check drops the record; if it disappears, the record
    is published. If the mempool cannot be read, nothing is published;
  - for each planned envelope, writes `pending/<commit>.json` and `.payload` (commit outpoint,
    payload SHA-256, nullifiers, raw commit and reveal) **before** broadcasting (R-5);
- `recover --commit txid:vout` cancels a pending commit whose reveal is lost. It spends the commit
  through the key path; when the remainder would be dust, the cancellation has a single
  OP_RETURN output and the whole commit value goes to fees. The envelope is never published. Records
  of that batch that are still queued are planned again;
- `status`.

An unreadable `ledger.json` is rebuilt from the pinned manifest by syncing from the activation height
(R-4). A state directory made for the 664-byte records is refused with an instruction.

**Failed submissions.** `submit_pair` says by type what the network may hold:
- `SubmitError::NothingBroadcast`: the node would refuse the reveal, or refused the commit. The
  relayer removes the pending entry, takes back the unpaid charge and leaves the records queued.
- `SubmitError::RevealMissing`: the commit went out without its reveal, or a send got no answer. The
  entry stays, its records are held, and the next `publish` sends the same pair again.

**Pending batches.** The nullifiers of a batch stay blocked while its reveal can still be mined. Being
absent from the mempool is not enough: a second reveal with the same records would be paid and void.
They are free as soon as a block spends the commit output: from there the ledger decides, and a payment
that a reorg made void can be made again at once.

The files of the batch are kept longer, because after a reorg they are what sends the pair again or
cancels its commit. They are deleted (`release`) when one of these holds:
- *Applied*: the ledger applied a record of the reveal, with 6 confirmations.
- *Void*: the commit has 6 confirmations, its output is spent in a block, the reveal is not in the
  mempool and the ledger applied nothing.
- *Conflicted*: the commit is in no block and a block spent one of its coins in another transaction.
- `recover` cancelled the commit.

*Void* and *Conflicted* are decided only while the ledger is at the node's tip, and are logged in
`rejected.jsonl`.

**Tests.**
- 18 unit tests with real Halo 2 proofs, among them `records_with_a_bad_proof_never_reach_a_plan` and
  `a_long_queue_fills_several_shared_envelopes`. The `FakeLedger` in `src/tests.rs` stands in for
  `precheck` there. 2 command-line tests without a node (`tests/cli.rs`).
- 5 end-to-end tests on regtest with the real `Ledger` and the CLI binary (`tests/regtest_e2e.rs`,
  ignored by default; node and wallet in its header):
  - `mint_then_relayed_transfer_with_fee_floor`: a carrier under the floor is mined and ignored, the
    relayed record is applied, and `pbit` restored from the relayer's words spends its fee. It needs
    the wallet binary `pbit` in the same target directory;
  - `shallow_anchor_reorg_pending_and_recover`: a reorg of a shallow anchor voids only its own
    envelope; a commit whose reveal is lost is cancelled; the ledger state is rebuilt;
  - `unpaid_budget_per_block_per_day_and_never_alone`: 1 record per block, 7,500 sat per day and 4
    queued; a record that its owner publishes first is not published again;
  - `a_queue_over_84_records_needs_one_confirmed_coin_per_envelope`: 90 records go out in one
    `publish` as 84 + 6 and are all applied, next to two queue files with a bad proof that are
    dropped; a reorg removes both envelopes, the node loses its mempool, and the relayer sends them
    again; with one confirmed coin, the second of two envelopes waits a block;
  - `failed_submissions_never_lead_to_a_second_reveal`: refused, half-sent and unanswered submissions
    through a proxy, and the release of a conflicted batch.

**Backup.** The relayer seed is a 12-word BIP-39 mnemonic (spec §3.1). It is shown once by
`init`, together with the birth height, and kept in `mnemonic.txt` (mode 0600, directory 0700).
`pbit restore --words … --birth …` (C's wallet) recovers and spends the collected fee notes. The
end-to-end test checks this: the restored `pbit` shows `Balance: 1 spendable` and the same
address. Commit keys depend only on the seed and the payload (spec DRAFT 0.9 §3.2), so a restored
relayer never reuses a key on a different payload. `recover` re-derives the key from
`pending/<txid>.payload` after checking its SHA-256. The same payload published twice gets the same
commit address; R-2 and `pending/` stop the relayer from doing that.

## 8. Mempool limits for commit and reveal (Core v32.1, measured)

Carriers are version 2 transactions, so the TRUC limit of 1,000 vB for a child does not apply: a
reveal of 1,286 vB and one of 99,353 vB were accepted with their commit unconfirmed, both as a
package and one after the other, and reached a second node's mempool (`large_records.csv`, rows
`relay_to_peer_*`). The limits that do apply to an unconfirmed commit and its reveal:

| Limit | Value | First case over it | Node's answer |
|---|---|---|---|
| standard weight of the reveal | 400,000 WU | 85 records in one envelope; 80 envelopes of one record | `tx-size` |
| cluster size (`-limitclustersize`) | 101,000 vB | one commit with 78 outputs (3,465 vB) and its reveal (98,286 vB); two envelopes of 64 records whose commits are linked by unconfirmed change (from the measured sizes, the threshold is 43 records each) | `too-large-cluster` |
| package weight | 404,000 WU | the same commit with 78 outputs; 84 MINT records | `package-too-large` |
| cluster count (`-limitclustercount`) | 64 transactions | 64 separate unconfirmed commits and their reveal | `too-large-cluster` |
| package count | 25 transactions | 25 separate commits and their reveal | "Array must contain between 1 and 25 transactions." |
| Core wallet chain (`-limitdescendantcount`, used by the wallet only) | 25 transactions | the 14th commit funded in a row from one coin | "Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool" |

In the cluster and package cases the same reveal, when it was itself standard, was accepted once
its commits were confirmed.

- **`submitpackage` is not atomic.** When the node refuses the reveal (`tx-size`,
  `too-large-cluster`), it has already accepted the commit: the commit output, whose value is the
  whole reveal fee, then waits for the reveal to be sent again or for a cancellation (§6; 111 vB,
  75,611 of 75,722 sat came back for an envelope of 64 records).
- **`submit_pair` asks first.** It runs `testmempoolaccept` on the pair and broadcasts nothing if
  the node would refuse the reveal ("the node would refuse the reveal (too-large-cluster): nothing
  was broadcast"). The same pair is accepted as a package after the next block.
- **Funding.** A commit that spends the unconfirmed change of an earlier pair joins that pair's
  cluster. Whoever publishes more than one large envelope between two blocks needs one confirmed
  coin per envelope: `prepare_publish_from` with `Coins::Confirmed` uses no other coins and fails with
  `CannotFund` when there are none. A single-record publisher is limited by the wallet instead: 13 publications
  from one coin between two blocks.
- **No fee bump.** The reveal has no spendable output and its fee is the commit value, so it can be
  neither bumped by a child nor replaced without a new commit. At the largest size each 1 sat/vB
  is about 100,000 sat.

## 9. RPC connection

bitcoind closes a connection after 30 s without requests. `Rpc` keeps one connection open, so a call
after a pause can find it dead ("Connection reset by peer"). The call is repeated once on a new
connection only when that cannot run it twice:
- the client had not started to send the body of the request, which holds for a connection that died
  while idle, whatever the method;
- or the method is read-only.

A send that may have reached the node is not repeated: a reveal mined in the meantime would come back
as "missing inputs". The error then says that the node may have executed the request, and `submit_pair`
reports `RevealMissing`.
