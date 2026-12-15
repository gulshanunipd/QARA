"""Local and global hash values (SRS FR-09, FR-10 and section 14.3).

LHV_i = H(Canonical({service_id, manifest_version, artefacts[(id, expected, observed)], meta}))
GHV   = H(Canonical({version, previous_ghv, lhv_root, event_id}))

where lhv_root is the RFC 6962 Merkle root over the LHVs ordered by service id.
Binding the previous GHV and the version number turns the per-node GHV sequence
into a hash chain, so a finalised transition can only extend the state it was
computed from (SRS invariant INV-5).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .crypto import digest
from .merkle import inclusion_proof, merkle_root, verify_inclusion

GENESIS_GHV = "0" * 64


@dataclass(frozen=True)
class ArtefactState:
    artefact_id: str
    expected_hash: str
    observed_hash: str | None  # None = missing / unreadable

    def as_dict(self) -> dict:
        return {
            "artefact_id": self.artefact_id,
            "expected": self.expected_hash,
            "observed": self.observed_hash,
        }


def compute_lhv(
    service_id: str,
    manifest_version: int,
    artefacts: Iterable[ArtefactState],
    service_meta: dict | None = None,
) -> str:
    arts = sorted(artefacts, key=lambda a: a.artefact_id)
    return digest(
        {
            "service_id": service_id,
            "manifest_version": manifest_version,
            "artefacts": [a.as_dict() for a in arts],
            "meta": service_meta or {},
        }
    )


def ordered_lhvs(lhvs: dict[str, str]) -> list[tuple[str, str]]:
    """Sort (service_id, lhv) pairs by the stable service identifier."""
    return sorted(lhvs.items(), key=lambda kv: kv[0])


def _leaves(lhvs: dict[str, str]) -> list[bytes]:
    # The leaf binds the service id too, so LHVs cannot be swapped between services.
    return [f"{sid}:{h}".encode() for sid, h in ordered_lhvs(lhvs)]


def lhv_root(lhvs: dict[str, str]) -> str:
    return merkle_root(_leaves(lhvs))


def lhv_proof(lhvs: dict[str, str], service_id: str) -> tuple[int, list[str]]:
    order = [sid for sid, _ in ordered_lhvs(lhvs)]
    idx = order.index(service_id)
    return idx, inclusion_proof(idx, _leaves(lhvs))


def verify_lhv_proof(service_id: str, lhv: str, index: int, size: int, proof: list[str], root: str) -> bool:
    return verify_inclusion(f"{service_id}:{lhv}".encode(), index, size, proof, root)


def compute_ghv(version: int, previous_ghv: str, root: str, event_id: str) -> str:
    return digest(
        {
            "version": version,
            "previous_ghv": previous_ghv,
            "lhv_root": root,
            "event_id": event_id,
        }
    )
