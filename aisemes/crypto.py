"""Cryptographic profile of AI-SEMES (SRS section 9.4).

* Hash: SHA-256 (algorithm id ``sha256``) -- one canonical algorithm.
* Signatures: Ed25519 (RFC 8032) over canonical JSON, with domain separation.
* Nonces: 256-bit values from the operating-system CSPRNG (``secrets``).

Every signature is computed over ``b"AISEMES/1|" + context + b"|" + canonical``
so that a signature produced for one message type (e.g. a vote) can never be
replayed as another (e.g. evidence).
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_bytes

HASH_ALG = "sha256"
SIG_ALG = "ed25519"
NONCE_BYTES = 32
DOMAIN = b"AISEMES/1|"

# Signature contexts (domain separation tags).
CTX_MANIFEST = "manifest"
CTX_CHALLENGE = "challenge"
CTX_EVIDENCE = "evidence"
CTX_EVENT = "event"
CTX_PROPOSAL = "proposal"
CTX_VOTE = "vote"
CTX_COMMIT = "commit"
CTX_MODEL = "model"
CTX_CERT = "node-cert"
CTX_REVOCATION = "revocation"
ALL_CONTEXTS = {
    CTX_MANIFEST, CTX_CHALLENGE, CTX_EVIDENCE, CTX_EVENT,
    CTX_PROPOSAL, CTX_VOTE, CTX_COMMIT, CTX_MODEL, CTX_CERT, CTX_REVOCATION,
}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(obj: Any) -> str:
    """SHA-256 of the canonical encoding of ``obj`` (hex)."""
    return sha256_hex(canonical_bytes(obj))


def hash_file(path: str | os.PathLike, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def new_nonce(nbytes: int = NONCE_BYTES) -> str:
    if nbytes < 16:
        raise ValueError("nonce must be at least 128 bits")
    return secrets.token_hex(nbytes)


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


def _signing_input(context: str, obj: Any) -> bytes:
    if context not in ALL_CONTEXTS:
        raise ValueError(f"unknown signature context {context!r}")
    return DOMAIN + context.encode() + b"|" + canonical_bytes(obj)


def public_key_bytes(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id_of(pub_raw: bytes) -> str:
    """Key identifier: first 128 bits of SHA-256 over the raw public key."""
    return sha256_hex(pub_raw)[:32]


def load_public_key(pub_b64: str) -> Ed25519PublicKey:
    raw = b64d(pub_b64)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


@dataclass
class SigningKey:
    """An Ed25519 private key with its derived identifiers."""

    private: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(Ed25519PrivateKey.generate())

    @property
    def public_raw(self) -> bytes:
        return public_key_bytes(self.private.public_key())

    @property
    def public_b64(self) -> str:
        return b64e(self.public_raw)

    @property
    def key_id(self) -> str:
        return key_id_of(self.public_raw)

    def sign(self, context: str, obj: Any) -> str:
        return b64e(self.private.sign(_signing_input(context, obj)))

    # -- persistence -----------------------------------------------------
    def save(self, path: str | os.PathLike, passphrase: bytes | None = None) -> None:
        enc = (
            serialization.BestAvailableEncryption(passphrase)
            if passphrase
            else serialization.NoEncryption()
        )
        pem = self.private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc
        )
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        # Create with 0600 before writing the secret.
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)

    @classmethod
    def load(cls, path: str | os.PathLike, passphrase: bytes | None = None) -> "SigningKey":
        p = Path(path)
        mode = p.stat().st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise PermissionError(f"private key {p} is accessible by group/others")
        key = serialization.load_pem_private_key(p.read_bytes(), password=passphrase)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError("not an Ed25519 private key")
        return cls(key)


def verify(pub_b64: str, context: str, obj: Any, sig_b64: str) -> bool:
    """Verify an Ed25519 signature. Returns False on any malformed input."""
    try:
        pub = load_public_key(pub_b64)
        sig = b64d(sig_b64)
        if len(sig) != 64:
            return False
        pub.verify(sig, _signing_input(context, obj))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
