"""F second independent reader for PBIT v0 (spec/PBIT-v0.md DRAFT 0.2).

Usage (from .):
  python3 -m acceptance.reader.main sync --rpcport 18506 --datadir .regtest/F \\
      --manifest manifest.json --manifest-id <txid>i<n> --vk 0=path/to/vk.bin \\
      [--nf-sort bytes|int] [--follow SECONDS] [--digests out.txt] [--log out.jsonl]

Prints one line per height >= activation (spec 0.6 §8.5.5): <height> <state digest hex>
(--verbose appends block hash, root, leaf count, nullifier count, minted, burned).
"""
import argparse
import json
import sys
import time

from .ledger import Config, Ledger, MissingData
from .rpc import RPC


VERBOSE = False


def line(L, h):
    """spec 0.6 §8.5.5: '<height> <lowercase hex digest>'; --verbose appends state details."""
    s = "%d %s" % (h, L.digests[h].hex())
    if VERBOSE:
        s += " hash=%s root=%s leaves=%d nf=%d minted=%d burned=%d" % (
            L.hashes[h], L.roots[h].to_bytes(32, "little").hex(), L.leaf_count, len(L.nullifiers), L.minted, L.burned)
    return s


def sync_once(L, rpc, out, log, start):
    """Bring L to the node tip, undoing blocks that left the active chain. Returns new tip height."""
    tip = rpc.call("getblockcount")
    have = max(L.hashes) if L.hashes else start - 1
    # reorg detection: walk back while our hash differs from the node's
    h = have
    while h >= start and h in L.hashes and (h > tip or rpc.call("getblockhash", h) != L.hashes[h]):
        h -= 1
    if h < have:
        for k in range(have, h, -1):
            if k in L.undo:
                L.undo_block(k)
            else:
                L.hashes.pop(k, None)
                L.roots.pop(k, None)
                L.digests.pop(k, None)
        print("# reorg: rolled back %d..%d" % (h + 1, have), file=out, flush=True)
    for k in range(h + 1, tip + 1):
        bh = rpc.call("getblockhash", k)
        if k < L.cfg.activation:
            L.note_pre_activation(k, bh)
            continue
        try:
            blk = rpc.call("getblock", bh, 3)
        except Exception as e:  # spec 0.7 §8.5.7: never skip a block; stop at the previous height
            raise MissingData("height %d (%s): block unavailable: %s" % (k, bh, e))
        res = L.apply_block(blk)
        for r in res:
            log.write(json.dumps({"height": r[0], "txid": r[1], "input": r[2], "record": r[3], "result": r[4]}) + "\n")
        print(line(L, k), file=out, flush=True)
    return tip


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sync"])
    ap.add_argument("--rpcport", type=int, required=True)
    ap.add_argument("--datadir", required=True)
    ap.add_argument("--manifest", help="canonical manifest file (or use --from-chain)")
    ap.add_argument("--manifest-sha256", help="spec §9 pin of the manifest bytes")
    ap.add_argument("--from-chain", action="store_true",
                    help="spec 0.10: fetch manifest, VKs, params and spec from their inscriptions (needs --manifest-id in <txid>i<n> form and --manifest-sha256)")
    ap.add_argument("--save-artifacts", default=None, help="with --from-chain: directory where the fetched artifacts are written")
    ap.add_argument("--manifest-id", required=True)
    ap.add_argument("--vk", action="append", default=[], help="index=path to arkworks-compressed VK bytes")
    ap.add_argument("--nf-sort", choices=["bytes", "int"], default="bytes")
    ap.add_argument("--digest-version", choices=["0.4", "0.5"], default="0.5", help="spec §8.4 variant (0.5: nf_acc)")
    ap.add_argument("--params", default=None, help="pinned Poseidon params file (checked against the manifest pin and F's regeneration)")
    ap.add_argument("--follow", type=float, default=0, help="keep following the tip for N seconds")
    ap.add_argument("--digests", default="-")
    ap.add_argument("--log", default="/dev/null")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    global VERBOSE
    VERBOSE = a.verbose
    rpc = RPC(a.rpcport, a.datadir)
    rpc.assert_regtest()
    if a.from_chain:
        import hashlib
        import os
        from .bootstrap import bootstrap
        m, text, vks, params, spec, report = bootstrap(rpc, a.manifest_id, a.manifest_sha256)
        d = a.save_artifacts or os.path.join(os.path.dirname(os.path.abspath(a.log)) if a.log != "/dev/null" else ".", "from-chain")
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "manifest.json"), "w").write(text)
        open(os.path.join(d, "poseidon-params.json"), "wb").write(params)
        open(os.path.join(d, "spec.md"), "wb").write(spec)
        for i, b in vks.items():
            open(os.path.join(d, "vk%d.bin" % i), "wb").write(b)
        print("# bootstrap from chain: " + json.dumps([{k: r[k] for k in ("artifact", "id", "bytes", "ok")} for r in report]), file=sys.stderr)
        cfg = Config(m, a.manifest_id, vks, a.nf_sort, a.digest_version, os.path.join(d, "poseidon-params.json"),
                     manifest_sha256=a.manifest_sha256, manifest_text=text)
    else:
        vks = {}
        for spec in a.vk:
            i, p = spec.split("=", 1)
            vks[int(i)] = open(p, "rb").read()
        text = open(a.manifest).read()
        cfg = Config(json.loads(text), a.manifest_id, vks, a.nf_sort, a.digest_version, a.params,
                     manifest_sha256=a.manifest_sha256, manifest_text=text)
    L = Ledger(cfg)
    start = max(0, cfg.activation - cfg.window)
    out = sys.stdout if a.digests == "-" else open(a.digests, "w")
    log = open(a.log, "w")
    t_end = time.time() + a.follow
    try:
        sync_once(L, rpc, out, log, start)
        while time.time() < t_end:
            time.sleep(1.0)
            sync_once(L, rpc, out, log, start)
    except MissingData as e:
        tip = max(L.digests) if L.digests else start - 1
        print("# HALT at height %d: %s" % (tip, e), file=out, flush=True)
        print("HALT at height %d: %s" % (tip, e), file=sys.stderr)
        log.close()
        sys.exit(3)
    log.close()


if __name__ == "__main__":
    main()
