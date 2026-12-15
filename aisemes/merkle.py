"""Merkle tree with RFC 6962 (Certificate Transparency) hashing rules.

Leaf hash  = SHA-256(0x00 || leaf)
Inner hash = SHA-256(0x01 || left || right)

Domain separation between leaves and inner nodes prevents second-preimage
attacks that splice an inner node in as a leaf. The tree shape follows
RFC 6962, section 2.1: for n > 1 leaves, split at k = largest power of two
strictly smaller than n. Inclusion proofs let an auditor verify one LHV against
a committed root without seeing the others (SRS 14.3, forensic visibility).
"""

from __future__ import annotations

import hashlib

EMPTY_ROOT = hashlib.sha256(b"").hexdigest()


def _leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _root(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 1:
        return _leaf(leaves[0])
    k = _split(n)
    return _node(_root(leaves[:k]), _root(leaves[k:]))


def merkle_root(leaves: list[bytes]) -> str:
    """Hex root of the ordered list of leaf byte-strings."""
    if not leaves:
        return EMPTY_ROOT
    return _root(list(leaves)).hex()


def _path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n == 1:
        return []
    k = _split(n)
    if m < k:
        return _path(m, leaves[:k]) + [_root(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_root(leaves[:k])]


def inclusion_proof(index: int, leaves: list[bytes]) -> list[str]:
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index out of range")
    return [h.hex() for h in _path(index, list(leaves))]


def verify_inclusion(leaf: bytes, index: int, size: int, proof: list[str], root_hex: str) -> bool:
    """Verify an RFC 6962 / RFC 9162 audit path."""
    if not 0 <= index < size:
        return False
    try:
        path = [bytes.fromhex(p) for p in proof]
    except ValueError:
        return False
    fn, sn = index, size - 1
    r = _leaf(leaf)
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while True:
                    fn >>= 1
                    sn >>= 1
                    if fn & 1 or fn == 0:
                        break
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hex
