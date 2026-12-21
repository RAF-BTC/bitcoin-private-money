"""F second independent reader for PBIT v0 (spec/PBIT-v0.md DRAFT 0.13).

Usage (from the repository root):
  python3 -m acceptance.reader.main sync --rpcport PORT --datadir DIR \\
      --manifest-id <txid>i<n> --manifest-sha256 HEX --from-chain [--save-artifacts DIR]
  python3 -m acceptance.reader.main sync --rpcport PORT --datadir DIR \\
      --manifest-id <txid>i<n> --manifest-sha256 HEX \\
      --manifest manifest.json --vk vk-pinned.txt --params poseidon-params.json
  options: [--follow SECONDS] [--digests out.txt] [--log out.jsonl] [--verbose]

Prints one line per height >= activation (spec §8.5.5): <height> <state digest hex>
(--verbose appends block hash, root, leaf count, nullifier count, minted, burned).
Exit status 3 and a HALT line when a block or its prevouts are unavailable (spec §8.5.7).
"""
import argparse
import json
import os
import sys
import time

from .ledger import Config, Ledger, MissingData
from .rpc import RPC


class _ChainMoved(Exception):
    """The node's active chain changed while a pass was reading it."""


def line(L, h, verbose=False):
    s = "%d %s" % (h, L.digests[h].hex())
    if verbose:
        s += " hash=%s root=%s leaves=%d nf=%d minted=%d burned=%d" % (
            L.hashes[h], L.roots[h].to_bytes(32, "little").hex(), L.leaf_count, len(L.nullifiers), L.minted, L.burned)
    return s


def _pass(L, rpc, out, log, start, verbose):
    tip = rpc.call("getblockcount")
    have = max(L.hashes) if L.hashes else start - 1
    # Fork point (spec §8.3): walk back while our hash differs from the node's.
    h = have
    while h >= start and (h > tip or rpc.call("getblockhash", h) != L.hashes[h]):
        h -= 1
    if h < have:
        for k in range(have, h, -1):
            if k in L.undo:
                L.undo_block(k)
            else:
                L.hashes.pop(k)
                L.roots.pop(k)
        print("# reorg: rolled back %d..%d" % (h + 1, have), file=out, flush=True)
    for k in range(h + 1, tip + 1):
        try:
            bh = rpc.call("getblockhash", k)
        except Exception:
            raise _ChainMoved()
        try:
            if k < L.cfg.activation:
                blk = rpc.call("getblockheader", bh)
            else:
                blk = rpc.call("getblock", bh, 3)
        except Exception as e:
            raise MissingData("height %d (%s): block unavailable: %s" % (k, bh, e))
        if k - 1 in L.hashes and blk.get("previousblockhash") != L.hashes[k - 1]:
            raise _ChainMoved()
        if k < L.cfg.activation:
            L.note_pre_activation(k, bh)
            continue
        for r in L.apply_block(blk):
            log.write(json.dumps({"height": r[0], "txid": r[1], "input": r[2], "record": r[3], "result": r[4]}) + "\n")
        print(line(L, k, verbose), file=out, flush=True)
    return tip


def sync_once(L, rpc, out, log, start, verbose=False):
    """Bring L to the node tip, undoing blocks that left the active chain. Returns the tip height."""
    while True:
        try:
            return _pass(L, rpc, out, log, start, verbose)
        except _ChainMoved:
            continue


def first_height(cfg) -> int:
    """Block hashes are needed from here on: a record may anchor W blocks back (spec §8.5.1)."""
    return max(0, cfg.activation - cfg.window)


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sync"])
    ap.add_argument("--rpcport", type=int, required=True)
    ap.add_argument("--datadir", required=True)
    ap.add_argument("--manifest-id", required=True, help="<txid>i<n>, or the 36 bytes as 72 hex digits")
    ap.add_argument("--manifest-sha256", required=True, help="spec §9: the configured pin of the manifest bytes")
    ap.add_argument("--from-chain", action="store_true",
                    help="fetch the manifest, the pinned VK text, the Poseidon parameters, the spec and the "
                         "source archive from their inscriptions (--manifest-id in <txid>i<n> form)")
    ap.add_argument("--save-artifacts", default=None, help="with --from-chain: directory for the fetched artifacts")
    ap.add_argument("--manifest", help="canonical manifest file (without --from-chain)")
    ap.add_argument("--vk", help="pinned verifying-key text file (without --from-chain)")
    ap.add_argument("--params", help="Poseidon parameter file (without --from-chain)")
    ap.add_argument("--follow", type=float, default=0, help="keep following the tip for N seconds")
    ap.add_argument("--digests", default="-")
    ap.add_argument("--log", default=os.devnull)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    rpc = RPC(a.rpcport, a.datadir)
    rpc.assert_regtest()
    if a.from_chain:
        from .bootstrap import bootstrap
        art, report = bootstrap(rpc, a.manifest_id, a.manifest_sha256)
        print("# bootstrap from chain: " + json.dumps([{k: r[k] for k in ("artifact", "id", "bytes", "ok")} for r in report]),
              file=sys.stderr)
        if a.save_artifacts:
            os.makedirs(a.save_artifacts, exist_ok=True)
            for name, fn in (("manifest", "manifest.json"), ("vk", "vk-pinned.txt"), ("poseidon_params", "poseidon-params.json"),
                             ("spec", "spec.md"), ("source", "source.tar.xz")):
                with open(os.path.join(a.save_artifacts, fn), "wb") as f:
                    f.write(art[name])
        cfg = Config(art["manifest"], a.manifest_sha256, a.manifest_id, art["vk"], art["poseidon_params"])
    else:
        if not (a.manifest and a.vk and a.params):
            ap.error("without --from-chain, --manifest, --vk and --params are required")
        cfg = Config(_read(a.manifest), a.manifest_sha256, a.manifest_id, _read(a.vk), _read(a.params))
    L = Ledger(cfg)
    start = first_height(cfg)
    out = sys.stdout if a.digests == "-" else open(a.digests, "w")
    log = open(a.log, "w")
    t_end = time.time() + a.follow
    try:
        sync_once(L, rpc, out, log, start, a.verbose)
        while time.time() < t_end:
            time.sleep(1.0)
            sync_once(L, rpc, out, log, start, a.verbose)
    except MissingData as e:
        tip = max(L.hashes) if L.hashes else start - 1
        print("# HALT at height %d: %s" % (tip, e), file=out, flush=True)
        print("HALT at height %d: %s" % (tip, e), file=sys.stderr)
        log.close()
        sys.exit(3)
    log.close()


if __name__ == "__main__":
    main()
