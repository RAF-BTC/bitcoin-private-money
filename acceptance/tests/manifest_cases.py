"""Manifests at the limits of spec §9 (DRAFT 0.13), derived from a valid base manifest.

accepted(base) and refused(base) return {name: manifest text}. They are the same cases for the unit
test of F's reader (test_unit.py) and for the probe of B's pbit-ledger (manifest_probe.py).
"""
import copy
import json

from acceptance.reader import manifest as mf


def _variant(base, change):
    m = copy.deepcopy(base)
    change(m)
    return mf.canonical(m)


def accepted(base: dict) -> dict:
    cases = {
        "baseline": lambda m: None,
        "supply_cap_1": lambda m: m["asset"].update(supply_cap=1),
        "supply_cap_2^63": lambda m: m["asset"].update(supply_cap=2 ** 63),
        "name_32_chars": lambda m: m["asset"].update(name="N" * 32),
        "name_with_quote_and_backslash": lambda m: m["asset"].update(name='A"\\ ~'),
        "activation_height_0": lambda m: m.update(activation_height=0),
        "inscription_index_u32_max": lambda m: m.update(spec_inscription="ab" * 32 + "i4294967295"),
    }
    return {name: _variant(base, f) for name, f in cases.items()}


def refused(base: dict) -> dict:
    text = mf.canonical(base)
    vk = base["vks"][0]
    changes = {
        "missing_source_inscription": lambda m: m.pop("source_inscription"),
        "missing_source_sha256": lambda m: m.pop("source_sha256"),
        "missing_spec_inscription": lambda m: m.pop("spec_inscription"),
        "extra_field": lambda m: m.update(extra="x"),
        "extra_asset_field": lambda m: m["asset"].update(symbol="P"),
        "pk_sha256_of_draft_011": lambda m: m["vks"][0].update(pk_sha256="00" * 32),
        "no_vks": lambda m: m.update(vks=[]),
        "two_vks": lambda m: m["vks"].append(dict(vk, index=1)),
        "two_vks_same_index": lambda m: m["vks"].append(dict(vk)),
        "vk_index_1": lambda m: m["vks"][0].update(index=1),
        "vk_index_as_string": lambda m: m["vks"][0].update(index="0"),
        "vks_not_a_list": lambda m: m.update(vks=m["vks"][0]),
        "system_groth16": lambda m: m["vks"][0].update(system="groth16-bls12-381/arkworks-0.6/R_transfer-v0.1"),
        "system_one_lane": lambda m: m["vks"][0].update(system=mf.SYSTEM_V0.replace("k11-lanes2", "k12-lanes1")),
        "system_trailing_space": lambda m: m["vks"][0].update(system=mf.SYSTEM_V0 + " "),
        "anchor_window_0": lambda m: m.update(anchor_window=0),
        "anchor_window_144": lambda m: m.update(anchor_window=144),
        "anchor_window_u32_max": lambda m: m.update(anchor_window=4294967295),
        "min_carrier_feerate_0": lambda m: m.update(min_carrier_feerate=0),
        "decimals_8": lambda m: m["asset"].update(decimals=8),
        "supply_cap_0": lambda m: m["asset"].update(supply_cap=0),
        "supply_cap_2^63+1": lambda m: m["asset"].update(supply_cap=2 ** 63 + 1),
        "name_empty": lambda m: m["asset"].update(name=""),
        "name_33_chars": lambda m: m["asset"].update(name="N" * 33),
        "name_with_terminal_escape": lambda m: m["asset"].update(name="PBIT\u001b[31m"),
        "name_with_DEL": lambda m: m["asset"].update(name="PBIT\u007f"),
        "name_non_ascii": lambda m: m["asset"].update(name="PBITé"),
        "network_mainnet": lambda m: m.update(network="mainnet"),
        "version_1": lambda m: m.update(version=1),
        "protocol_other": lambda m: m.update(protocol="pbit"),
        "activation_height_negative": lambda m: m.update(activation_height=-1),
        "activation_height_2^32": lambda m: m.update(activation_height=2 ** 32),
        "activation_height_string": lambda m: m.update(activation_height=str(m["activation_height"])),
        "issuer_not_on_curve": lambda m: m["asset"].update(issuer_xonly="ff" * 32),
        "issuer_uppercase": lambda m: m["asset"].update(issuer_xonly=m["asset"]["issuer_xonly"].upper()),
        "vk_sha256_uppercase": lambda m: m["vks"][0].update(vk_sha256=vk["vk_sha256"].upper()),
        "source_sha256_short": lambda m: m.update(source_sha256="ab" * 31),
        "spec_inscription_index_01": lambda m: m.update(spec_inscription="ab" * 32 + "i01"),
        "source_inscription_no_index": lambda m: m.update(source_inscription="ab" * 32),
        "vk_inscription_uppercase": lambda m: m["vks"][0].update(vk_inscription="AB" * 32 + "i0"),
        "inscription_index_2^32": lambda m: m.update(spec_inscription="ab" * 32 + "i4294967296"),
    }
    out = {name: _variant(base, f) for name, f in changes.items()}
    first, second = list(base)[:2]
    swapped = dict([(second, base[second]), (first, base[first])] + [(k, v) for k, v in base.items() if k not in (first, second)])
    out.update({
        "anchor_window_float": text.replace('"anchor_window":2016', '"anchor_window":2016.0'),
        "min_carrier_feerate_true": text.replace('"min_carrier_feerate":1', '"min_carrier_feerate":true'),
        "decimals_false": text.replace('"decimals":0', '"decimals":false'),
        "supply_cap_float": text.replace('"supply_cap":%d' % base["asset"]["supply_cap"], '"supply_cap":%d.0' % base["asset"]["supply_cap"]),
        "version_false": text.replace('"version":0', '"version":false'),
        "whitespace": text.replace(",", ", ", 1),
        "trailing_newline": text + "\n",
        "unsorted_keys": json.dumps(swapped, separators=(",", ":")),
        "duplicate_key": text.replace('{"activation_height":', '{"activation_height":1,"activation_height":', 1),
        "unicode_escape_in_name": text.replace('"%s"' % base["asset"]["name"], '"\\u0050%s"' % base["asset"]["name"][1:]),
        "not_an_object": "[" + text + "]",
        "truncated": text[:-1],
        "empty": "",
    })
    return out
