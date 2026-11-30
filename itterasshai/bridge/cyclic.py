"""De Bruijn patterns, byte-for-byte the same as pwntools' cyclic()/cyclic_find() (alphabet a-z,
subsequence length 4), so offsets match the solver scripts you write with pwntools.
Pure Python: no gdb import (unit-tested on its own)."""

from __future__ import annotations

ALPHABET = b"abcdefghijklmnopqrstuvwxyz"
N = 4
MAX = len(ALPHABET) ** N  # 456976 bytes before the pattern repeats


def _de_bruijn(k: bytes = ALPHABET, n: int = N):
    """The classic recursive de Bruijn generator (the one pwntools uses)."""
    a = [0] * len(k) * n

    def db(t, p):
        if t > n:
            if n % p == 0:
                for j in range(1, p + 1):
                    yield k[a[j]]
        else:
            a[t] = a[t - p]
            yield from db(t + 1, p)
            for j in range(a[t - p] + 1, len(k)):
                a[t] = j
                yield from db(t + 1, t)

    return db(1, 1)


_CACHE = bytearray()


def cyclic(length: int) -> bytes:
    length = max(0, min(int(length), MAX))
    if len(_CACHE) < length:
        _CACHE[:] = bytes(b for _, b in zip(range(MAX), _de_bruijn()))
    return bytes(_CACHE[:length])


def cyclic_find(sub: bytes | int, width: int = 4) -> int:
    """Offset of `sub` (bytes, or an int read from a register/memory, little-endian) or -1."""
    if isinstance(sub, int):
        sub = (sub & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
    sub = bytes(sub)[:N]
    if len(sub) < N or any(b not in ALPHABET for b in sub):
        return -1
    pat = cyclic(MAX)
    return pat.find(sub)


def looks_cyclic(value: int, width: int = 8) -> int:
    """Offset of a register/memory value that came from the pattern, or -1. Every byte of the
    low 4 must be a-z; for 8-byte values the high 4 must continue the same pattern (or be 0)."""
    raw = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
    off = cyclic_find(raw[:4])
    if off < 0:
        return -1
    if width > 4 and any(raw[4:]):
        if cyclic(off + width)[off:off + width] != raw:
            return -1
    return off
