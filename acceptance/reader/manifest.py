"""The genesis manifest of spec PBIT-v0 §9 (DRAFT 0.13): one strict check, used by every entry point.

A manifest is accepted only if it is the canonical JSON text (sorted keys, no insignificant
whitespace) of an object with exactly the fields of §9, the fixed v0 parameters, a single
verifying-key entry with index 0 and the one proof-system string this reader implements.
"""
import json
import re
import struct

from . import secp

SYSTEM_V0 = "halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2"
ANCHOR_WINDOW_V0 = 2016
MIN_CARRIER_FEERATE_V0 = 1
SUPPLY_CAP_MAX = 1 << 63

_TOP = {"activation_height", "anchor_window", "asset", "min_carrier_feerate", "network",
        "poseidon_params_inscription", "poseidon_params_sha256", "protocol", "source_inscription",
        "source_sha256", "spec_inscription", "spec_sha256", "version", "vks"}
_ASSET = {"decimals", "issuer_xonly", "name", "supply_cap"}
_VK = {"index", "system", "vk_inscription", "vk_sha256"}
_HEX64 = re.compile(r"[0-9a-f]{64}")
_INSCRIPTION = re.compile(r"([0-9a-f]{64})i(0|[1-9][0-9]*)")
_U32_MAX = 0xFFFFFFFF


class ManifestError(ValueError):
    pass


def _int(v) -> bool:
    return type(v) is int


def _hex64(v) -> bool:
    return isinstance(v, str) and _HEX64.fullmatch(v) is not None


def parse_inscription_id(v):
    """'<txid>i<index>' -> (txid display hex, index), or None."""
    m = _INSCRIPTION.fullmatch(v) if isinstance(v, str) else None
    if m is None or int(m.group(2)) > _U32_MAX:
        return None
    return m.group(1), int(m.group(2))


def canonical(manifest: dict) -> str:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"))


def parse(text) -> dict:
    """The manifest object of a canonical manifest text; ManifestError for anything else."""
    if isinstance(text, bytes):
        try:
            text = text.decode("ascii")
        except UnicodeDecodeError:
            raise ManifestError("manifest is not ASCII")
    try:
        m = json.loads(text)
    except (ValueError, RecursionError):
        raise ManifestError("manifest is not JSON")
    if not isinstance(m, dict) or canonical(m) != text:
        raise ManifestError("manifest is not in canonical form (sorted keys, no whitespace)")
    if set(m) != _TOP:
        raise ManifestError("manifest fields differ from spec §9")
    asset, vks = m["asset"], m["vks"]
    if not isinstance(asset, dict) or set(asset) != _ASSET:
        raise ManifestError("asset fields differ from spec §9")
    if not isinstance(vks, list) or len(vks) != 1 or not isinstance(vks[0], dict) or set(vks[0]) != _VK:
        raise ManifestError("vks must hold exactly one entry with the fields of spec §9")
    vk = vks[0]
    if m["protocol"] != "PBIT" or not _int(m["version"]) or m["version"] != 0:
        raise ManifestError("protocol PBIT version 0 expected")
    if m["network"] != "regtest":
        raise ManifestError("only network regtest is defined")
    if not _int(m["activation_height"]) or not 0 <= m["activation_height"] <= _U32_MAX:
        raise ManifestError("activation_height must be a u32")
    if not _int(m["anchor_window"]) or m["anchor_window"] != ANCHOR_WINDOW_V0:
        raise ManifestError("anchor_window must be 2016 in v0")
    if not _int(m["min_carrier_feerate"]) or m["min_carrier_feerate"] != MIN_CARRIER_FEERATE_V0:
        raise ManifestError("min_carrier_feerate must be 1 in v0")
    if not _int(asset["decimals"]) or asset["decimals"] != 0:
        raise ManifestError("asset.decimals must be 0 in v0")
    if not _int(asset["supply_cap"]) or not 1 <= asset["supply_cap"] <= SUPPLY_CAP_MAX:
        raise ManifestError("asset.supply_cap must be between 1 and 2^63")
    name = asset["name"]
    if not isinstance(name, str) or not 1 <= len(name) <= 32 or any(not 0x20 <= ord(c) <= 0x7E for c in name):
        raise ManifestError("asset.name must be 1 to 32 printable ASCII characters")
    if not _hex64(asset["issuer_xonly"]) or secp.lift_x(int(asset["issuer_xonly"], 16)) is None:
        raise ManifestError("asset.issuer_xonly is not a valid x-only key")
    for k in ("poseidon_params_sha256", "source_sha256", "spec_sha256"):
        if not _hex64(m[k]):
            raise ManifestError("%s must be 64 lowercase hex digits" % k)
    for k in ("poseidon_params_inscription", "source_inscription", "spec_inscription"):
        if parse_inscription_id(m[k]) is None:
            raise ManifestError("%s is not an inscription id <txid>i<index>" % k)
    if not _int(vk["index"]) or vk["index"] != 0:
        raise ManifestError("vks[0].index must be 0")
    if vk["system"] != SYSTEM_V0:
        raise ManifestError("vks[0].system is not a proof system this reader implements")
    if not _hex64(vk["vk_sha256"]):
        raise ManifestError("vks[0].vk_sha256 must be 64 lowercase hex digits")
    if parse_inscription_id(vk["vk_inscription"]) is None:
        raise ManifestError("vks[0].vk_inscription is not an inscription id <txid>i<index>")
    return m


def id_bytes(manifest_id: str) -> bytes:
    """manifest_id_bytes of spec §9: txid in internal byte order followed by the u32 index.

    Accepts the ord form '<txid>i<index>' or the 36 bytes as 72 hex digits."""
    parsed = parse_inscription_id(manifest_id)
    if parsed is not None:
        return bytes.fromhex(parsed[0])[::-1] + struct.pack("<I", parsed[1])
    if isinstance(manifest_id, str) and re.fullmatch(r"[0-9a-f]{72}", manifest_id):
        return bytes.fromhex(manifest_id)
    raise ManifestError("manifest id must be <txid>i<index> or 72 hex digits")
