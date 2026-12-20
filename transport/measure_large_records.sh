#!/usr/bin/env bash
# Transport measurements for records of 4,696 B (TRANSFER) and 4,768 B (MINT), spec DRAFT 0.12 §7.2.
#
# Starts two isolated regtest nodes (Bitcoin Core from PATH) in a temporary directory outside the
# repository, both with -acceptnonstdtxn=0 and default mempool policy otherwise, runs the ignored
# tests of crates/pbit-btc/tests/large_records.rs (and then those of tests/regtest.rs) against them
# and stops them again. Writes:
#   transport/large_records.csv                 one row per experiment (MEASURED)
#   transport/large_records_cost_model.csv      the cost model derived from those rows
#   research/A-core/logs/wave5/large_records_<UTC>.log
#
# Usage: transport/measure_large_records.sh
# Ports: PBIT_PORT_BASE (default 18771) and the three ports after it.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
BASE="${PBIT_PORT_BASE:-18771}"
RPC_A=$BASE
P2P_A=$((BASE + 1))
RPC_B=$((BASE + 2))
P2P_B=$((BASE + 3))
CARGO="${CARGO:-$(command -v cargo || echo "$HOME/.cargo/bin/cargo")}"
TMP="$(cd "$(mktemp -d)" && pwd -P)"
LOG_DIR="$ROOT/research/A-core/logs/wave5"
LOG="$LOG_DIR/large_records_$(date -u +%Y%m%dT%H%MZ).log"
mkdir -p "$LOG_DIR"

# no absolute path, user name or host name may reach a file kept in the repository
sanitize() { sed -e "s#$TMP#<tmp>#g" -e "s#$ROOT#.#g" -e "s#$HOME#<home>#g"; }

node_a() { DATADIR="$TMP/a" RPCPORT="$RPC_A" P2PPORT="$P2P_A" "$ROOT/infra/regtest.sh" "$@"; }
node_b() { DATADIR="$TMP/b" RPCPORT="$RPC_B" P2PPORT="$P2P_B" "$ROOT/infra/regtest.sh" "$@"; }

stop_node() {
  local pidfile="$TMP/$1/regtest/bitcoind.pid" pid
  [[ -f "$pidfile" ]] || return 0
  pid="$(cat "$pidfile")"
  "node_$1" stop "$1" >/dev/null 2>&1 || true
  for _ in $(seq 1 120); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
}
cleanup() {
  stop_node a
  stop_node b
  rm -rf "$TMP"
}
trap cleanup EXIT

{
  echo "# large-record transport measurements, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# $(bitcoind --version | head -1)"
  node_a start a -acceptnonstdtxn=0 -listen=1 -bind="127.0.0.1:$P2P_A"
  node_b start b -acceptnonstdtxn=0 -connect="127.0.0.1:$P2P_A"
} 2>&1 | sanitize | tee "$LOG"

node_a cli a createwallet funder >/dev/null
ADDR="$(node_a cli a -rpcwallet=funder getnewaddress "" bech32m)"
node_a cli a generatetoaddress 130 "$ADDR" >/dev/null
# 150 confirmed coins of 1 BTC: every commit of a test can be funded from a confirmed coin
AMOUNTS=""
for _ in $(seq 1 150); do
  AMOUNTS+="\"$(node_a cli a -rpcwallet=funder getnewaddress "" bech32m)\":1,"
done
node_a cli a -rpcwallet=funder sendmany "" "{${AMOUNTS%,}}" >/dev/null
node_a cli a generatetoaddress 1 "$ADDR" >/dev/null
for _ in $(seq 1 120); do
  [[ "$(node_b cli b getblockcount)" == "131" ]] && break
  sleep 0.5
done

cd "$ROOT"
export PBIT_RPC_URL="http://127.0.0.1:$RPC_A" PBIT_COOKIE="$TMP/a/regtest/.cookie" PBIT_WALLET=funder
export PBIT_PEER_RPC_URL="http://127.0.0.1:$RPC_B" PBIT_PEER_COOKIE="$TMP/b/regtest/.cookie"
# the measurements first, on a wallet that holds only large coins; then the older integration tests
for suite in large_records regtest; do
  "$CARGO" test --offline --release -p pbit-btc --test "$suite" -- \
    --ignored --test-threads=1 --nocapture 2>&1 | sanitize | tee -a "$LOG"
done

grep -o 'CSV,.*' "$LOG" | cut -c5- >"$ROOT/transport/large_records.csv"
python3 "$ROOT/transport/large_records_cost_model.py" | tee -a "$LOG"
echo "log: ${LOG#"$ROOT"/}"
