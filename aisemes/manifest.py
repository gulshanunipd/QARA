"""Signed software manifests (FR-03, SRS section 9.2, AT-02).

A manifest lists the authorised artefacts of one node: path, owning service,
expected SHA-256, criticality and permitted version. The baseline authority
signs the canonical body with its Ed25519 key; agents and validators accept a
manifest only if the signature verifies against an enrolled admin key, the
manifest is inside its validity window and it has not been revoked.
"""

from __future__ import annotations

import os
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Iterable, Literal

from pydantic import BaseModel, Field, field_validator

from .crypto import CTX_MANIFEST, HASH_ALG, SigningKey, digest, hash_file, verify

Criticality = Literal["mandatory", "optional"]


class Artefact(BaseModel):
    artefact_id: str = Field(min_length=1, max_length=256)
    path: str = Field(min_length=1, max_length=1024)  # relative POSIX path under the node root
    service_id: str = Field(min_length=1, max_length=128)
    expected_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    algorithm: str = HASH_ALG
    criticality: Criticality = "mandatory"
    permitted_version: str = ""

    @field_validator("path")
    @classmethod
    def _safe_path(cls, v: str) -> str:
        p = PurePosixPath(v)
        if p.is_absolute() or ".." in p.parts:
            raise ValueError("artefact path must be relative and must not contain '..'")
        return str(p)


class ManifestBody(BaseModel):
    manifest_id: str
    node_id: str
    version: int = Field(ge=1)
    issued_at: int  # unix seconds
    expires_at: int
    signer_key_id: str
    hash_alg: str = HASH_ALG
    artefacts: list[Artefact]
    revoked: bool = False

    def canonical(self) -> dict:
        return self.model_dump(mode="json")

    @property
    def digest(self) -> str:
        return digest(self.canonical())

    def services(self) -> dict[str, list[Artefact]]:
        out: dict[str, list[Artefact]] = {}
        for a in self.artefacts:
            out.setdefault(a.service_id, []).append(a)
        return out


class SignedManifest(BaseModel):
    body: ManifestBody
    signature: str

    @property
    def digest(self) -> str:
        return self.body.digest


class ManifestError(ValueError):
    pass


def sign_manifest(body: ManifestBody, admin_key: SigningKey) -> SignedManifest:
    if body.signer_key_id != admin_key.key_id:
        raise ManifestError("signer_key_id does not match signing key")
    ids = [a.artefact_id for a in body.artefacts]
    if len(ids) != len(set(ids)):
        raise ManifestError("duplicate artefact ids")
    return SignedManifest(body=body, signature=admin_key.sign(CTX_MANIFEST, body.canonical()))


def verify_manifest(m: SignedManifest, trusted_admin_keys: dict[str, str], *, node_id: str | None = None,
                    at: float | None = None) -> tuple[bool, str]:
    """Return (ok, reason). ``trusted_admin_keys`` maps key_id -> public key (b64)."""
    at = time.time() if at is None else at
    pub = trusted_admin_keys.get(m.body.signer_key_id)
    if pub is None:
        return False, "UNTRUSTED_SIGNER"
    if not verify(pub, CTX_MANIFEST, m.body.canonical(), m.signature):
        return False, "BAD_MANIFEST_SIGNATURE"
    if m.body.revoked:
        return False, "MANIFEST_REVOKED"
    if not (m.body.issued_at - 5 <= at <= m.body.expires_at):
        return False, "MANIFEST_EXPIRED"
    if node_id is not None and m.body.node_id != node_id:
        return False, "MANIFEST_WRONG_NODE"
    return True, "OK"


def build_manifest(
    node_id: str,
    root: str | os.PathLike,
    services: dict[str, Iterable[str]],
    admin_key: SigningKey,
    *,
    version: int = 1,
    validity_s: int = 365 * 24 * 3600,
    criticality: dict[str, Criticality] | None = None,
    permitted_versions: dict[str, str] | None = None,
) -> SignedManifest:
    """Hash the listed files under ``root`` and sign a manifest.

    ``services`` maps service_id -> iterable of relative paths. ``criticality``
    maps a relative path to its criticality (default mandatory).
    """
    rootp = Path(root)
    criticality = criticality or {}
    permitted_versions = permitted_versions or {}
    arts: list[Artefact] = []
    for sid, paths in services.items():
        for rel in paths:
            fp = rootp / rel
            if not fp.is_file():
                raise ManifestError(f"artefact not found: {rel}")
            arts.append(Artefact(artefact_id=f"{sid}:{rel}", path=rel, service_id=sid,
                                 expected_hash=hash_file(fp), criticality=criticality.get(rel, "mandatory"),
                                 permitted_version=permitted_versions.get(sid, "")))
    t = int(time.time())
    body = ManifestBody(manifest_id=f"m-{uuid.uuid4().hex[:16]}", node_id=node_id, version=version,
                        issued_at=t, expires_at=t + validity_s, signer_key_id=admin_key.key_id, artefacts=arts)
    return sign_manifest(body, admin_key)
