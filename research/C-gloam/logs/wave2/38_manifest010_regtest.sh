#!/bin/bash
# Wave 3 part 2 (C): fresh regtest deployment with a DRAFT 0.10 manifest (Poseidon, spec and VK
# inscription ids; pk_sha256 = SHA256 of the compressed pk file), then mint and a private payment.
# Run from the repo root: BIN=<scratchpad>/target-c/release research/C-gloam/logs/wave2/38_manifest010_regtest.sh
# Node: research/C-gloam/w2/regtest (rpc 18503, -txindex for ord), ord server 127.0.0.1:18523.
# The Groth16 seed is random and never printed; the issuer test key is never printed.
set -u
W2=research/C-gloam/w2
D=$W2/deploy10
B=$W2/bcli
ORD=$W2/ordw
PBIT=$BIN/pbit
DEPLOY=$BIN/examples/regtest_deployment
MINER=$(cat $W2/miner_addr)
say() { echo; echo "### $*"; }
gen() {
  $B generatetoaddress "$1" "$MINER" >/dev/null
  until [ "$(curl -s http://127.0.0.1:18523/blockcount)" = "$(( $($B getblockcount) + 1 ))" ]; do sleep 0.5; done
  echo "(mined $1 block(s), tip $($B getblockcount))"
}
pbit() { echo "\$ pbit $*"; "$PBIT" "$@" 2>&1 | grep -v -E '^ *[0-9]+\. |Anonymity|Privacy level'; }
inscribe() { $ORD inscribe --fee-rate 1 --file "$1" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["inscriptions"][0]["id"])'; }
sha() { shasum -a256 "$1" | cut -d' ' -f1; }

say "chain check"; $B getblockchaininfo | grep '"chain"'
rm -rf $D && mkdir -p $D

say "keys (insecure single-party setup, random seed not printed)"
$DEPLOY keys $D "$(head -c32 /dev/urandom | xxd -p -c64)" > $D/keys.txt
VK_SHA=$(sed -n 1p $D/keys.txt); PK_SHA=$(sed -n 2p $D/keys.txt)
echo "vk_sha256 $VK_SHA = sha256(vk.bin) $(sha $D/vk.bin)"
echo "pk_sha256 $PK_SHA = sha256(pk.bin) $(sha $D/pk.bin), $(wc -c < $D/pk.bin | tr -d ' ') bytes (compressed)"

say "inscriptions: VK, Poseidon parameters, spec"
VK_ID=$(inscribe $D/vk.bin); gen 1
POS_ID=$(inscribe params/poseidon-bls12-381-v0.json); gen 1
SPEC_ID=$(inscribe spec/PBIT-v0.md); gen 1
echo "vk $VK_ID"; echo "poseidon $POS_ID"; echo "spec $SPEC_ID"

say "manifest (regtest_deployment manifest) and its inscription"
ACT=$(( $($B getblockcount) + 4 ))
ISSUER=$(python3 -I -c "import json;print(json.load(open('$W2/deploy/manifest.json'))['asset']['issuer_xonly'])")
$DEPLOY manifest $D/manifest.json $ACT $ISSUER $VK_SHA $VK_ID $PK_SHA \
  $(sha params/poseidon-bls12-381-v0.json) $POS_ID $(sha spec/PBIT-v0.md) $SPEC_ID > $D/manifest.out
cat $D/manifest.json; echo
MSHA=$(tail -1 $D/manifest.out); echo "manifest_sha256 $MSHA"
MAN_ID=$(inscribe $D/manifest.json)
gen 1
echo "manifest inscription $MAN_ID, activation height $ACT"
MID=$(python3 -I -c "
import sys;t,i=sys.argv[1].split('i');print(bytes.fromhex(t)[::-1].hex()+int(i).to_bytes(4,'little').hex())" $MAN_ID)

say "everything reachable from the manifest id: ord content vs pins"
for pair in "$MAN_ID:$MSHA" "$VK_ID:$VK_SHA" "$POS_ID:$(sha params/poseidon-bls12-381-v0.json)" "$SPEC_ID:$(sha spec/PBIT-v0.md)"; do
  id=${pair%%:*}; want=${pair##*:}
  got=$(curl -s http://127.0.0.1:18523/content/$id | shasum -a256 | cut -d' ' -f1)
  [ "$got" = "$want" ] && echo "ok  $id" || echo "MISMATCH $id ($got != $want)"
done

for who in issuer alice bob; do
  python3 -I - $D/$who.json $MID $MSHA $who <<'PY'
import json,sys
p,mid,msha,who=sys.argv[1:]
json.dump({"network":"regtest","manifest_path":"manifest.json","manifest_id":mid,"manifest_sha256":msha,
           "vk_path":"vk.bin","pk_path":"pk.bin","rpc_url":"http://127.0.0.1:18503",
           "cookie_file":"../regtest/regtest/.cookie","core_wallet":who,"feerate_sat_vb":2.0},open(p,"w"),indent=2)
PY
done
# a copy of the deployment whose pk.bin has one byte changed
mkdir -p $D/badpk && cp $D/manifest.json $D/vk.bin $D/badpk/ && cp $D/pk.bin $D/badpk/pk.bin
python3 -I -c "
import sys;p=sys.argv[1];b=bytearray(open(p,'rb').read());b[-1]^=1;open(p,'wb').write(b)" $D/badpk/pk.bin
sed 's#"cookie_file": "../regtest#"cookie_file": "../../regtest#' $D/issuer.json > $D/badpk/issuer.json

say "wallets"
rm -rf $W2/home-10issuer $W2/home-10alice $W2/home-10bob $W2/home-10badpk
for who in issuer alice bob; do "$PBIT" init --home $W2/home-10$who --deployment $D/$who.json --birth $((ACT - 1)) > /dev/null && echo "init home-10$who"; done
"$PBIT" init --home $W2/home-10badpk --deployment $D/badpk/issuer.json --birth $((ACT - 1)) > /dev/null && echo "init home-10badpk"
ALICE=$("$PBIT" address --home $W2/home-10alice); BOB=$("$PBIT" address --home $W2/home-10bob)
gen $(( ACT - 1 - $($B getblockcount) ))

say "proving key with one changed byte: refused before deserializing"
echo "\$ pbit mint 1 --home home-10badpk --issuer-key <test key, not logged>"
"$PBIT" mint 1 --home $W2/home-10badpk --issuer-key "$(cat $W2/deploy/issuer.key)" 2>&1 | grep -v -E 'Anonymity|Privacy level|^Balance|^ +[0-9]+ '

say "mint 50 to Alice (self-published by the issuer)"
echo "\$ pbit mint 50 --to <alice> --home home-10issuer --issuer-key <test key, not logged>"
"$PBIT" mint 50 --to "$ALICE" --home $W2/home-10issuer --issuer-key "$(cat $W2/deploy/issuer.key)" 2>&1 | grep -v -E 'Anonymity|Privacy level|^Balance|^ +[0-9]+ '
gen 6
pbit sync --home $W2/home-10alice

say "Alice pays Bob 20 privately (self-published)"
pbit send 20 "$BOB" --self-publish --home $W2/home-10alice
gen 6
pbit sync --home $W2/home-10alice
pbit sync --home $W2/home-10bob
pbit history --home $W2/home-10bob
