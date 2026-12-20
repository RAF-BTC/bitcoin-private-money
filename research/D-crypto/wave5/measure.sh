#!/bin/sh
# Wave 5 measurements of crates/pbit-circuit (Halo 2, two lanes, k = 11). Run from the repository root
# after `cargo build --offline --release -p pbit-circuit --all-targets`.
# Waits (at most ~40 min) until the instantaneous CPU idle reported by top is >= $1 % on two
# consecutive checks, then runs $3 rounds. Each round interleaves this crate's examples with the D2
# prototype binary (read-only use), so that the numbers of a round see the same machine load.
# Usage: sh research/D-crypto/wave5/measure.sh <idle%> <tag> <rounds>
T=${1:-80}; TAG=${2:-quiet}; ROUNDS=${3:-3}
E=target/release/examples
P=research/D2-halo2/r-transfer-halo2/target/release/r-transfer-halo2
L=research/D-crypto/logs/wave5/measure-$TAG.log
idle() { top -l 2 -n 0 -s 1 | grep 'CPU usage' | tail -1; }
n=0; ok=0
while [ $n -lt 160 ]; do
  i=$(idle | sed 's/.* \([0-9.]*\)% idle.*/\1/')
  if awk "BEGIN{exit !($i >= $T)}"; then ok=$((ok+1)); else ok=0; fi
  [ $ok -ge 2 ] && break
  n=$((n+1)); sleep 13
done
{
  echo "# measure.sh threshold=$T tag=$TAG rounds=$ROUNDS started $(date -u +%Y-%m-%dT%H:%M:%SZ) after $n waits (quiet=$ok)"
  r=1
  while [ $r -le $ROUNDS ]; do
    echo "=== round $r $(date -u +%T) $(idle)"
    echo "--- verify_cpu 300 1 (rayon default: all cores)"
    $E/verify_cpu 300 1
    echo "--- RAYON_NUM_THREADS=1 verify_cpu 300 1"
    RAYON_NUM_THREADS=1 $E/verify_cpu 300 1
    if [ -x $P ]; then
      echo "--- D2 prototype bench-verify2 60, rayon default (verifier fans out)"
      $P bench-verify2 60
      echo "--- D2 prototype bench-verify2 60, RAYON_NUM_THREADS=1"
      RAYON_NUM_THREADS=1 $P bench-verify2 60
    fi
    echo "--- verify_cpu 200 4 (four calling threads)"
    $E/verify_cpu 200 4
    echo "--- measure 10 (rayon default)"
    $E/measure 10
    echo "--- RAYON_NUM_THREADS=1 measure 5"
    RAYON_NUM_THREADS=1 $E/measure 5
    r=$((r+1))
  done
  echo "=== peak memory, verifier from scratch: /usr/bin/time -l verify_cpu 50 1"
  /usr/bin/time -l $E/verify_cpu 50 1 2>&1 | grep -E 'maximum resident|peak memory|real|"max_rss"'
  echo "=== peak memory, prover: /usr/bin/time -l measure 3"
  /usr/bin/time -l $E/measure 3 2>&1 | grep -E 'maximum resident|peak memory|real|"max_rss_after_proving"'
  echo "# done $(date -u +%T) $(idle)"
} > $L 2>&1
echo "written $L"
