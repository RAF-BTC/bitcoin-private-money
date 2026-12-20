#!/bin/bash
# Wave 4 (C): F URGENT 24 and 23 on regtest.
#  - a manifest that pins F's subverted proving key (acceptance/tools/f-attack-w3, keys of seed 0x46):
#    the wallet refuses to keep or publish the record; the same VK with the honest key works;
#  - a record published by a relayer (A's pbit-relayer) is not self-published again with `pbit publish --id`,
#    neither while it is in the mempool nor once it is in a block.
# Run from the repo root:
#   BIN=<scratchpad>/target-c/release FBIN=<scratchpad>/target-f/release research/C-gloam/logs/wave2/40_w4_regtest.sh
# Node: research/C-gloam/w2/regtest (rpc 18503, -txindex for ord); ord server on 127.0.0.1:18523.
set -u
W2=research/C-gloam/w2
D=$W2/deploy11
B=$W2/bcli
ORD=$W2/ordw
PBIT=$BIN/pbit
RELAYER=$BIN/pbit-relayer
DEPLOY=$BIN/examples/regtest_deployment
MINER=$(cat $W2/miner_addr)
say() { echo; echo "### $*"; }
gen() {
  $B generatetoaddress "$1" "$MINER" >/dev/null
  until [ "$(curl -s http://127.0.0.1:18523/blockcount)" = "$(($($B getblockcount) + 1))" ]; do sleep 0.5; done
  echo "(mined $1 block(s), tip $($B getblockcount))"
}
quiet() { grep -v -E '^ *[0-9]+\. |Privacy level|^ +[0-9]+ (arriving|locked)'; }
pbit() { echo "\$ pbit $*" | sed "s#$W2/##g"; "$PBIT" "$@" 2>&1 | quiet; }
mint() { echo "\$ pbit mint $1 --to <alice> --home $(basename $2) --issuer-key <test key, not logged>"; "$PBIT" mint "$1" --to "$3" --home "$2" --issuer-key "$(cat $W2/deploy/issuer.key)" 2>&1 | quiet; }
inscribe() { $ORD inscribe --fee-rate 1 --file "$1" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["inscriptions"][0]["id"])'; }
sha() { shasum -a256 "$1" | cut -d' ' -f1; }
mid() { python3 -I -c "import sys;t,i=sys.argv[1].split('i');print(bytes.fromhex(t)[::-1].hex()+int(i).to_bytes(4,'little').hex())" "$1"; }
mempool() { echo "mempool: $($B getrawmempool | tr -d ' \n')"; }
deployment() { # <file> <manifest> <manifest id> <manifest sha> <pk file> <core wallet>
  python3 -I - "$@" <<'PY'
import json,sys
p,m,mid,msha,pk,who=sys.argv[1:]
json.dump({"network":"regtest","manifest_path":m,"manifest_id":mid,"manifest_sha256":msha,"vk_path":"vk.bin",
           "pk_path":pk,"rpc_url":"http://127.0.0.1:18503","cookie_file":"../regtest/regtest/.cookie",
           "core_wallet":who,"feerate_sat_vb":2.0},open(p,"w"),indent=2)
PY
}

say "chain check"; $B getblockchaininfo | grep '"chain"'
rm -rf $D && mkdir -p $D

say "keys of seed 0x46 (public, as in F's tool) and F's subverted proving key"
$DEPLOY keys $D "$(printf '46%.0s' $(seq 32))" > $D/keys.txt
VK_SHA=$(sed -n 1p $D/keys.txt)
"$FBIN/f-attack-w3" $D/f --keep | tee $D/f-report.json; echo
mv $D/f/pk-evil.bin $D/pk-evil.bin
echo "honest pk.bin  sha256 $(sha $D/pk.bin)"
echo "evil pk-evil.bin sha256 $(sha $D/pk-evil.bin)"

say "VK inscription; Poseidon and spec inscriptions reused from deploy10"
VK_ID=$(inscribe $D/vk.bin); gen 1
POS_ID=$(python3 -I -c "import json;print(json.load(open('$W2/deploy10/manifest.json'))['poseidon_params_inscription'])")
SPEC_ID=$(python3 -I -c "import json;print(json.load(open('$W2/deploy10/manifest.json'))['spec_inscription'])")
SPEC_SHA=$(python3 -I -c "import json;print(json.load(open('$W2/deploy10/manifest.json'))['spec_sha256'])")
ISSUER=$(python3 -I -c "import json;print(json.load(open('$W2/deploy10/manifest.json'))['asset']['issuer_xonly'])")
ACT=$(($($B getblockcount) + 4))
for kind in evil honest; do
  PKF=$([ $kind = evil ] && echo pk-evil.bin || echo pk.bin)
  $DEPLOY manifest $D/manifest-$kind.json $ACT $ISSUER $VK_SHA $VK_ID $(sha $D/$PKF) \
    $(sha params/poseidon-bls12-381-v0.json) $POS_ID $SPEC_SHA $SPEC_ID | tail -1 > $D/manifest-$kind.sha256
  ID=$(inscribe $D/manifest-$kind.json); gen 1
  echo "manifest-$kind: inscription $ID, pk_sha256 $(sha $D/$PKF), activation $ACT"
  for who in issuer alice bob; do
    deployment $D/$kind-$who.json manifest-$kind.json $(mid $ID) $(cat $D/manifest-$kind.sha256) $PKF $who
  done
done

say "wallets"
for kind in evil honest; do for who in issuer alice bob; do
  rm -rf $W2/home-11$kind$who
  "$PBIT" init --home $W2/home-11$kind$who --deployment $D/$kind-$who.json --birth $((ACT - 1)) > /dev/null && echo "init home-11$kind$who"
done; done
gen $((ACT - 1 - $($B getblockcount)))

say "URGENT 24: manifest pinning the subverted key"
mempool
mint 50 $W2/home-11evilissuer "$("$PBIT" address --home $W2/home-11evilalice)"
mempool
python3 -I -c "import json;print('outbox of the issuer:', json.load(open('$W2/home-11evilissuer/wallet.json'))['outbox'])"

say "control: same VK, honest key"
ALICE=$("$PBIT" address --home $W2/home-11honestalice); BOB=$("$PBIT" address --home $W2/home-11honestbob)
mint 50 $W2/home-11honestissuer "$ALICE"
gen 6
pbit sync --home $W2/home-11honestalice

say "URGENT 23: relayer publishes Alice's record, then Alice tries to publish it herself"
rm -rf $W2/relayer11
echo "\$ pbit-relayer init (wallet carla, manifest-honest, min fee 1)"
"$RELAYER" --state $W2/relayer11 init --rpc-url http://127.0.0.1:18503 --cookie $W2/regtest/regtest/.cookie \
  --wallet carla --manifest $D/manifest-honest.json --manifest-id $(python3 -I -c "import json;print(json.load(open('$D/honest-alice.json'))['manifest_id'])") \
  --manifest-sha256 $(cat $D/manifest-honest.sha256) --vk $D/vk.bin --min-fee 1 2>&1 | grep -v -i -E 'mnemonic|words|seed' | sed "s#$W2/##g"
RADDR=$("$RELAYER" --state $W2/relayer11 address)
pbit send 10 "$BOB" --relayer-fee 1 --relayer-address "$RADDR" --home $W2/home-11honestalice
N=$(python3 -I -c "import json;print(max(o['id'] for o in json.load(open('$W2/home-11honestalice/wallet.json'))['outbox']))")
pbit export-record --id $N --out $D/payment.pbit --home $W2/home-11honestalice
echo "\$ pbit-relayer submit payment.pbit && pbit-relayer publish --max-batch 1"
"$RELAYER" --state $W2/relayer11 submit $D/payment.pbit 2>&1 | sed "s#$W2/##g" | tail -2
"$RELAYER" --state $W2/relayer11 publish --max-batch 1 2>&1 | sed "s#$W2/##g" | tail -3
mempool
pbit publish --id $N --home $W2/home-11honestalice
mempool
gen 1
pbit publish --id $N --home $W2/home-11honestalice
mempool
gen 5
pbit sync --home $W2/home-11honestalice
pbit sync --home $W2/home-11honestbob
