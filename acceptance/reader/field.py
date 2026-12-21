"""The field F of spec PBIT-v0 §1 (base field of Pallas) and its canonical 32-byte encoding."""
from .pasta import P


class NonCanonical(ValueError):
    pass


def to_le32(x: int) -> bytes:
    if not 0 <= x < P:
        raise ValueError("field element out of range")
    return x.to_bytes(32, "little")


def from_le32_canonical(b: bytes) -> int:
    """Decode 32 bytes little-endian; reject integers >= p (spec §1: a decoder MUST NOT reduce)."""
    if len(b) != 32:
        raise ValueError("need 32 bytes")
    v = int.from_bytes(b, "little")
    if v >= P:
        raise NonCanonical("field element >= p")
    return v
