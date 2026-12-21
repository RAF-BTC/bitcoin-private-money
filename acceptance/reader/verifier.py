"""Check V7 of spec PBIT-v0 §8.2: Halo2.Verify(vk[0], x, proof), in pure Python.

The verifying key is read from the pinned text (spec §9). Its SHA256 is the manifest's `vk_sha256`
and the `vk_id` of message M. This reader has no circuit code and cannot regenerate the key: the
pin shows that the key is the one the manifest names, not that it encodes R_transfer (§8.5.4).
"""
from . import halo2_params, halo2_verifier, halo2_vk
from .manifest import SYSTEM_V0

# What "k11-lanes2" means for the key (spec §5, proof system table).
_SHAPE_V0 = {"k": 11, "num_advice_columns": 9, "num_fixed_columns": 22, "num_instance_columns": 1, "degree": 6}


class Verifier:
    def __init__(self, system: str, pinned_text: bytes, vk_sha256: str):
        if system != SYSTEM_V0:
            raise ValueError("proof system %r is not implemented" % system)
        vk = halo2_vk.load(pinned_text, vk_sha256)
        shape = {name: getattr(vk, name) for name in _SHAPE_V0}
        if shape != _SHAPE_V0 or len(vk.lookups) != 1 or vk.proof_len != halo2_verifier.PROOF_BYTES:
            raise halo2_vk.VkError("pinned text: not the two-lane k = 11 layout of spec §5")
        self.vk = vk
        self.vk_id = bytes.fromhex(vk.sha256)
        self.params = halo2_params.load(vk.k, halo2_verifier.N_PUBLIC)

    def verify(self, public_inputs, proof: bytes) -> bool:
        """True only for a valid proof of exactly 4,224 bytes with exactly 10 public inputs."""
        return halo2_verifier.verify_transfer(self.vk, self.params, public_inputs, proof)
