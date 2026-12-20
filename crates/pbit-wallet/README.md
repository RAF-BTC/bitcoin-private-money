# pbit: PrivateBIT test wallet

Command-line wallet for PrivateBIT v0 (spec `spec/PBIT-v0.md`, §10). Regtest only. It uses an
insecure single-party proving setup, so it is not meant for real money.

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

The deployment file names the manifest with its inscription id **and** its SHA256 (`manifest_sha256`).
The wallet refuses a manifest whose bytes do not match that pin. It refuses a proving key whose file
bytes do not match the manifest's `pk_sha256`, or that is not consistent with the verifying key pinned
in the manifest (checked at load time, about a second).

## Paying

```
pbit send <amount> <pbrt1...> --relayer-fee <n> --relayer-address <pbrt1...>
pbit export-record --id <n> --out payment.pbit # hand this file to the relayer
pbit send <amount> <pbrt1...> --self-publish   # pay the Bitcoin fee yourself
pbit burn <amount> --to <public destination> --relayer-fee ... | --self-publish
```

- **Relayer (recommended).** The relayer pays the Bitcoin fee and receives a private fee note. If it
  has not published the record after 6 blocks, `pbit sync` explains the two fallbacks: give the same file
  to another relayer that accepts unpaid records, or publish it yourself.
- **Self-publish.** Your Bitcoin Core wallet funds the commit and reveal transactions. Anyone can see
  that the payment came from that wallet.
- `pbit publish --id <n>` publishes a waiting record yourself. It refuses if the record is already in a
  block or in the mempool, whoever published it.
- Every proof is verified against the verifying key pinned in the manifest before the record is stored,
  exported or published. If the check fails, the record is discarded and the wallet says that the
  proving key is not consistent with the manifest.

Notes received less than 6 blocks ago are not spendable yet; the wallet says how long to wait.

## Self-published payments: retention, rebroadcast, cancel

The raw commit and reveal transactions stay in `wallet.json` until the commit output is spent by a
transaction with 6 confirmations, even after the record expires. Every `pbit sync` sends them again if the
node lost them, for example after a reorg.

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
