"""Canonical encoding, signatures, nonces, Merkle tree, LHV/GHV."""

import json
import os
import stat

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aisemes import crypto
from aisemes.canonical import CanonicalizationError, canonical_bytes, canonical_str
from aisemes.merkle import EMPTY_ROOT, inclusion_proof, merkle_root, verify_inclusion
from aisemes.state import (
    GENESIS_GHV,
    ArtefactState,
    compute_ghv,
    compute_lhv,
    lhv_proof,
    lhv_root,
    verify_lhv_proof,
)

# ------------------------------------------------------------- canonical
json_scalars = st.none() | st.booleans() | st.integers(-(2**53) + 1, 2**53 - 1) | st.text(max_size=20)
json_values = st.recursive(json_scalars, lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c,
                                                                                               max_size=4), max_leaves=20)


def test_rfc8785_key_ordering_vector():
    # RFC 8785 section 3.2.3 sorting example: keys sorted by UTF-16 code units
    obj = {"€": "Euro Sign", "\r": "Carriage Return", "דּ": "Hebrew Letter Dalet With Dagesh",
           "1": "One", "\U0001f600": "Emoji: Grinning Face", "\u0080": "Control", "ö": "Latin Small Letter O With Diaeresis"}
    order = list(json.loads(canonical_str(obj)).keys())
    assert order == ["\r", "1", "\u0080", "ö", "€", "\U0001f600", "דּ"]


def test_canonical_whitespace_and_escapes():
    assert canonical_bytes({"b": [1, True, None], "a": "x\"\\\n"}) == b'{"a":"x\\"\\\\\\n","b":[1,true,null]}'
    assert canonical_bytes({"k": "é"}) == '{"k":"é"}'.encode()


@pytest.mark.parametrize("bad", [1.5, {"a": float("nan")}, 2**53, {1: "x"}, object()])
def test_canonical_rejects_unsafe_values(bad):
    with pytest.raises(CanonicalizationError):
        canonical_bytes(bad)


@given(json_values)
@settings(max_examples=300)
def test_canonical_roundtrip_idempotent(v):
    c = canonical_bytes(v)
    assert canonical_bytes(json.loads(c)) == c


@given(st.dictionaries(st.text(max_size=6), st.integers(0, 9), min_size=1, max_size=8))
def test_canonical_independent_of_insertion_order(d):
    rev = dict(reversed(list(d.items())))
    assert canonical_bytes(d) == canonical_bytes(rev)


# ---------------------------------------------------------- signatures
def test_sign_verify_and_tamper():
    k = crypto.SigningKey.generate()
    obj = {"node": "n1", "v": 1}
    sig = k.sign(crypto.CTX_EVIDENCE, obj)
    assert crypto.verify(k.public_b64, crypto.CTX_EVIDENCE, obj, sig)
    assert not crypto.verify(k.public_b64, crypto.CTX_EVIDENCE, {"node": "n1", "v": 2}, sig)
    other = crypto.SigningKey.generate()
    assert not crypto.verify(other.public_b64, crypto.CTX_EVIDENCE, obj, sig)


def test_domain_separation_prevents_cross_protocol_reuse():
    k = crypto.SigningKey.generate()
    obj = {"proposal_id": "a" * 64}
    sig = k.sign(crypto.CTX_VOTE, obj)
    for ctx in crypto.ALL_CONTEXTS - {crypto.CTX_VOTE}:
        assert not crypto.verify(k.public_b64, ctx, obj, sig)


@pytest.mark.parametrize("sig", ["", "AAAA", "!!notbase64", "A" * 88, crypto.b64e(b"\x00" * 63)])
def test_verify_rejects_malformed_signatures(sig):
    k = crypto.SigningKey.generate()
    assert crypto.verify(k.public_b64, crypto.CTX_EVENT, {"a": 1}, sig) is False


def test_verify_rejects_malformed_public_key():
    assert crypto.verify(crypto.b64e(b"\x01" * 31), crypto.CTX_EVENT, {}, crypto.b64e(b"\x00" * 64)) is False


def test_unknown_context_rejected():
    with pytest.raises(ValueError):
        crypto.SigningKey.generate().sign("nope", {})


def test_key_file_permissions(tmp_path):
    k = crypto.SigningKey.generate()
    p = tmp_path / "k.pem"
    k.save(p)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert crypto.SigningKey.load(p).key_id == k.key_id
    os.chmod(p, 0o644)
    with pytest.raises(PermissionError):
        crypto.SigningKey.load(p)


def test_encrypted_key_roundtrip(tmp_path):
    k = crypto.SigningKey.generate()
    k.save(tmp_path / "k.pem", passphrase=b"correct horse")
    assert crypto.SigningKey.load(tmp_path / "k.pem", passphrase=b"correct horse").key_id == k.key_id
    with pytest.raises(Exception):
        crypto.SigningKey.load(tmp_path / "k.pem", passphrase=b"wrong")


def test_nonce_properties():
    ns = {crypto.new_nonce() for _ in range(5000)}
    assert len(ns) == 5000 and all(len(n) == 64 for n in ns)
    with pytest.raises(ValueError):
        crypto.new_nonce(8)


def test_hash_file_matches_hashlib(alpine):
    import hashlib
    p = alpine / "bin" / "busybox"
    assert crypto.hash_file(p) == hashlib.sha256(p.read_bytes()).hexdigest()


# --------------------------------------------------------------- merkle
def _ref_root(leaves):
    """Independent textbook RFC 6962 MTH used as an oracle."""
    import hashlib
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + _ref_root(leaves[:k]) + _ref_root(leaves[k:])).digest()


def test_merkle_empty_root():
    assert merkle_root([]) == EMPTY_ROOT == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@given(st.lists(st.binary(max_size=12), min_size=1, max_size=70))
@settings(max_examples=150, deadline=None)
def test_merkle_root_and_all_proofs(leaves):
    root = merkle_root(leaves)
    assert root == _ref_root(leaves).hex()
    for i, leaf in enumerate(leaves):
        pr = inclusion_proof(i, leaves)
        assert verify_inclusion(leaf, i, len(leaves), pr, root)
        assert not verify_inclusion(leaf + b"x", i, len(leaves), pr, root)
        if len(leaves) > 1:
            j = (i + 1) % len(leaves)
            if leaves[j] != leaf:
                assert not verify_inclusion(leaf, j, len(leaves), pr, root)


def test_merkle_proof_rejects_bad_inputs():
    leaves = [b"a", b"b", b"c"]
    root = merkle_root(leaves)
    pr = inclusion_proof(1, leaves)
    assert not verify_inclusion(b"b", 5, 3, pr, root)
    assert not verify_inclusion(b"b", 1, 3, ["zz"], root)
    assert not verify_inclusion(b"b", 1, 3, pr + [pr[0]], root)
    with pytest.raises(IndexError):
        inclusion_proof(3, leaves)


def test_leaf_node_domain_separation():
    """An inner node cannot be passed off as a leaf (second-preimage defence)."""
    import hashlib
    l0, l1 = b"x", b"y"
    inner = hashlib.sha256(b"\x00" + l0).digest() + hashlib.sha256(b"\x00" + l1).digest()
    assert merkle_root([l0, l1]) != merkle_root([inner])


# -------------------------------------------------------------- LHV/GHV
def test_lhv_deterministic_and_order_independent():
    a = [ArtefactState("x", "1" * 64, "1" * 64), ArtefactState("y", "2" * 64, "3" * 64)]
    assert compute_lhv("s", 1, a) == compute_lhv("s", 1, list(reversed(a)))
    assert compute_lhv("s", 1, a) != compute_lhv("s", 2, a)
    assert compute_lhv("s", 1, a) != compute_lhv("s", 1, [a[0], ArtefactState("y", "2" * 64, None)])


def test_ghv_chain_binds_version_previous_and_event():
    r = "ab" * 32
    g1 = compute_ghv(1, GENESIS_GHV, r, "e1")
    assert g1 != compute_ghv(2, GENESIS_GHV, r, "e1")
    assert g1 != compute_ghv(1, g1, r, "e1")
    assert g1 != compute_ghv(1, GENESIS_GHV, r, "e2")


@given(st.dictionaries(st.text("abcdefgh", min_size=1, max_size=5), st.sampled_from(["a" * 64, "b" * 64, "c" * 64]),
                       min_size=1, max_size=20))
def test_lhv_selective_disclosure_proofs(lhvs):
    root = lhv_root(lhvs)
    for sid, h in lhvs.items():
        idx, pr = lhv_proof(lhvs, sid)
        assert verify_lhv_proof(sid, h, idx, len(lhvs), pr, root)
        assert not verify_lhv_proof(sid, "d" * 64, idx, len(lhvs), pr, root)
