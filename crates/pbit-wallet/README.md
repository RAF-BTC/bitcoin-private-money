# pbit: PrivateBIT test wallet

Command-line wallet for PrivateBIT v0 (spec `spec/PBIT-v0.md`, §10).

**Experimental and unaudited. Regtest only: never use it with real money.** Neither the circuit nor this
code has had an independent audit, and the backup words are stored unencrypted.

## Setup

One directory per user (`--home`, default `$PBIT_HOME` or `~/.pbit-regtest`):

```
pbit init --deployment deploy/alice.json      # shows 12 backup words and the birth height
pbit restore --words "..." --birth <height> --deployment deploy/alice.json
pbit address                                   # pbrt1... receiving address
pbit sync                                      # read the chain, update balance and outbox
pbit balance
pbit history
```

The deployment file says which network to follow and how to reach the Bitcoin node:

```json
{"network": "regtest", "manifest_path": "manifest.json", "manifest_id": "<72 hex>",
 "manifest_sha256": "<64 hex>", "rpc_url": "http://127.0.0.1:18503",
 "cookie_file": "regtest/.cookie", "core_wallet": "alice", "feerate_sat_vb": 2.0}
```

- The manifest is named by its inscription id **and** its SHA256. The wallet refuses a manifest whose
  bytes do not match `manifest_sha256`.
- There is no trusted setup, no key file and nothing to download. The wallet derives its proving and
  verifying keys from the circuit in its own code, in under a second, each time a command needs them.
- The SHA256 of the verifying-key text must equal `vk_sha256` in the manifest. If it does not, the wallet
  stops and says that this wallet version does not match the deployment.

`cargo run --release -p pbit-wallet --example regtest_deployment` writes a manifest for a test network.

## Paying

```
pbit send <amount> <pbrt1...> --relayer-fee <n> --relayer-address <pbrt1...>
pbit export-record --id <n> --out payment.pbit # hand this file to the relayer
pbit send <amount> <pbrt1...> --self-publish   # pay the Bitcoin fee yourself
pbit burn <amount> --to <public destination> --relayer-fee ... | --self-publish
```

- **Relayer (recommended).** The relayer pays the Bitcoin fee and receives a private fee note. If it
  has not published the record after 6 blocks, `pbit sync` explains the two fallbacks: give the same file
  to another relayer that accepts unpaid records, or publish it yourself. A payment file is 4,696 bytes.
- **Self-publish.** Your Bitcoin Core wallet funds the commit and reveal transactions. Anyone can see
  that the payment came from that wallet. One payment takes about 1,440 vB: 2,880 sat at 2 sat/vB.
- `pbit publish --id <n>` publishes a waiting record yourself. It refuses if the record is already in a
  block or in the mempool, whoever published it.
- Every proof is verified against the verifying key pinned in the manifest before the record is stored,
  exported or published. If the check fails, the payment is discarded.

Notes received less than 6 blocks ago are not spendable yet; the wallet says how long to wait.

## Self-published payments

The wallet signs the commit and the reveal, saves both in `wallet.json`, asks the node whether it would
take them, and then sends them. Three things can go wrong:

| What happened | What the wallet does |
|---|---|
| The node would refuse the payment | Nothing is sent and no fee is paid. The payment keeps waiting, and the message gives the reason and the command to publish it later |
| The commit went out, the reveal did not | The payment is marked "half sent". `pbit sync` sends the reveal again; `pbit cancel <id>` takes the bitcoin back |
| The node stopped answering | The signed transactions stay saved. `pbit sync` finishes sending them |

The raw transactions stay in `wallet.json` until the commit output is spent by a transaction with 6
confirmations, even after the record expires. Every `pbit sync` sends them again if the node lost them,
for example after a reorg.

`pbit cancel <id>` sweeps the commit back to your Bitcoin Core wallet through the key path, without
publishing the envelope. It works only while the reveal has not been mined and is not in the mempool.

**A cancel cannot take back a reveal that someone has already seen.** The reveal is broadcast when you
publish. Anyone who saw it can extract the record and publish it in their own transaction, and the
payment then goes through normally. For this reason the payment's notes stay reserved until the record
expires (`expiry_height`, 144 blocks by default), whether the cancel succeeds or not. A cancelled record
is never self-published again: the same record would reuse its commit address and link the two
publications. After expiry, make a new payment.

## Files

- `wallet.json` (mode 0600): backup words in clear, birth height, deployment, outbox with records not yet
  final and the raw transactions of self-publications.
- `cache.json`, `ledger.json`: rebuilt from the chain if deleted.

## Coming from an older version

- A `ledger.json` that this version cannot use, such as one of the Groth16 drafts, is read again from the
  chain at the next sync. The wallet says so in one line and does not touch `wallet.json` to do it.
- Waiting payments made by a Groth16 version (record version 0x00) can never be accepted. They cannot be
  published or exported, their notes are no longer reserved, and the next `pbit sync` removes them. One
  that was already self-published stays until its commit is spent; `pbit cancel <id>` takes the bitcoin
  back.
- Groth16 deployments do not work with this version: ask for a current deployment file.
