"""spec 0.10 §9 bootstrap: from the manifest inscription id and its SHA256 alone, fetch from Bitcoin the
manifest, every VK, the Poseidon parameters and the spec, and check each against its pin.
Uses only the node (getrawtransaction) and F's own ord-envelope parser; no ord code, no ord server."""
import hashlib
import json

from . import ordenv


class BootstrapError(Exception):
    pass


def fetch(rpc, inscription_id: str) -> bytes:
    try:
        _ct, body = ordenv.inscription_from_tx(rpc, inscription_id)
    except Exception as e:
        raise BootstrapError("inscription %s not found or not parseable: %s" % (inscription_id, e))
    return body


def bootstrap(rpc, manifest_id: str, manifest_sha256: str):
    """Return (manifest dict, manifest text, {index: vk bytes}, params bytes, spec bytes, report)."""
    report = []
    mb = fetch(rpc, manifest_id)
    got = hashlib.sha256(mb).hexdigest()
    report.append({"artifact": "manifest", "id": manifest_id, "bytes": len(mb), "sha256": got, "pin": manifest_sha256,
                   "ok": got == manifest_sha256})
    if got != manifest_sha256:
        raise BootstrapError("manifest inscription does not match the configured SHA256")
    text = mb.decode("ascii")
    m = json.loads(text)
    if json.dumps(m, sort_keys=True, separators=(",", ":")) != text:
        raise BootstrapError("manifest inscription is not canonical")

    def pinned(kind, iid, pin):
        b = fetch(rpc, iid)
        h = hashlib.sha256(b).hexdigest()
        report.append({"artifact": kind, "id": iid, "bytes": len(b), "sha256": h, "pin": pin, "ok": h == pin})
        if h != pin:
            raise BootstrapError("%s inscription %s does not match its pin" % (kind, iid))
        return b

    vks = {int(v["index"]): pinned("vk%d" % int(v["index"]), v["vk_inscription"], v["vk_sha256"]) for v in m["vks"]}
    params = pinned("poseidon_params", m["poseidon_params_inscription"], m["poseidon_params_sha256"])
    spec = pinned("spec", m["spec_inscription"], m["spec_sha256"])
    return m, text, vks, params, spec, report
