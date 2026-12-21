"""Spec PBIT-v0 §9 (DRAFT 0.13): from the manifest inscription id and its SHA256 alone, fetch from
Bitcoin the manifest, the pinned verifying-key text, the Poseidon parameters, the spec and the source
archive, and check each one against its pin. Uses only the node (getrawtransaction) and this
reader's own ord-envelope parser: no ord code, no ord server."""
import hashlib

from . import manifest as mf, ordenv


class BootstrapError(Exception):
    pass


def fetch(rpc, inscription_id: str):
    """(content type, body) of an inscription."""
    try:
        return ordenv.inscription_from_tx(rpc, inscription_id)
    except Exception as e:
        raise BootstrapError("inscription %s not found or not parseable: %s" % (inscription_id, e))


def bootstrap(rpc, manifest_id: str, manifest_sha256: str):
    """Returns (artifacts, report). artifacts: name -> bytes for "manifest", "vk", "poseidon_params",
    "spec" and "source". report: one entry per artifact with its id, size, hash and pin."""
    artifacts, report = {}, []

    def pinned(name, iid, pin):
        content_type, body = fetch(rpc, iid)
        got = hashlib.sha256(body).hexdigest()
        report.append({"artifact": name, "id": iid, "content_type": content_type, "bytes": len(body),
                       "sha256": got, "pin": pin, "ok": got == pin})
        if got != pin:
            raise BootstrapError("%s inscription %s does not match its pin" % (name, iid))
        artifacts[name] = body

    if mf.parse_inscription_id(manifest_id) is None:
        raise BootstrapError("the manifest id must have the form <txid>i<index>")
    pinned("manifest", manifest_id, manifest_sha256)
    try:
        m = mf.parse(artifacts["manifest"])
    except mf.ManifestError as e:
        raise BootstrapError("manifest inscription refused: %s" % e)
    pinned("vk", m["vks"][0]["vk_inscription"], m["vks"][0]["vk_sha256"])
    pinned("poseidon_params", m["poseidon_params_inscription"], m["poseidon_params_sha256"])
    pinned("spec", m["spec_inscription"], m["spec_sha256"])
    pinned("source", m["source_inscription"], m["source_sha256"])
    return artifacts, report
