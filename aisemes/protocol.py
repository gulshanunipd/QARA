"""Wire formats for the challenge-response protocol (SRS 9.3 and 15.3).

All timestamps on the wire are integer milliseconds so that the canonical
encoding never contains floats. Signatures cover the canonical encoding of the
whole body, so every security-relevant field (nonce, node, manifest version,
measurements, LHVs, GHV, telemetry digest) is bound by the signature.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from . import PROTOCOL_VERSION
from .crypto import HASH_ALG, SIG_ALG, digest

Depth = Literal["standard", "deep"]
Status = Literal["PASS", "FAIL", "INCONCLUSIVE"]

HEX64 = r"^[0-9a-f]{64}$"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChallengeBody(Strict):
    protocol_version: str = PROTOCOL_VERSION
    challenge_id: str = Field(min_length=8, max_length=64)
    node_id: str = Field(min_length=1, max_length=128)
    nonce: str = Field(pattern=r"^[0-9a-f]{32,128}$")
    issued_at_ms: int
    expires_at_ms: int
    manifest_id: str
    manifest_version: int
    depth: Depth = "standard"
    state_version: int = Field(ge=0)  # last finalised version known to the verifier
    prev_ghv: str = Field(pattern=HEX64)
    verifier_key_id: str


class SignedChallenge(Strict):
    body: ChallengeBody
    signature: str


class Measurement(Strict):
    artefact_id: str
    path: str
    service_id: str
    observed_hash: str | None = Field(default=None, pattern=HEX64)
    size: int | None = None
    error: str | None = None


class Telemetry(Strict):
    ts_ms: int
    # integers only (scaled), e.g. cpu_permille = cpu% * 10
    values: dict[str, int] = Field(default_factory=dict)


class EvidenceBody(Strict):
    protocol_version: str = PROTOCOL_VERSION
    node_id: str
    key_id: str
    challenge: ChallengeBody
    challenge_digest: str = Field(pattern=HEX64)
    measured_at_ms: int
    manifest_id: str
    manifest_version: int
    manifest_digest: str = Field(pattern=HEX64)
    agent_version: str
    os_meta: dict[str, str] = Field(default_factory=dict)
    depth: Depth
    measurements: list[Measurement]
    unlisted_files: list[str] = Field(default_factory=list)  # deep scans only
    process_meta: dict[str, int] = Field(default_factory=dict)  # deep scans only
    lhvs: dict[str, str]
    lhv_root: str = Field(pattern=HEX64)
    ghv: str = Field(pattern=HEX64)
    telemetry: Telemetry | None = None
    telemetry_digest: str | None = None
    hash_alg: str = HASH_ALG
    sig_alg: str = SIG_ALG

    def canonical(self) -> dict:
        return self.model_dump(mode="json")


class SignedEvidence(Strict):
    body: EvidenceBody
    signature: str

    @property
    def evidence_id(self) -> str:
        return digest({"body": self.body.canonical(), "signature": self.signature})


class DecisionResult(BaseModel):
    status: Status
    reason_codes: list[str]
    node_id: str
    challenge_id: str | None = None
    evidence_id: str | None = None
    lhvs: dict[str, str] = Field(default_factory=dict)
    lhv_root: str | None = None
    ghv: str | None = None
    risk_score: float | None = None  # advisory, attached after the verdict
    latency_ms: float | None = None
    decision_id: str | None = None
    proposal_id: str | None = None
    finality: str | None = None  # final | rejected | pending | None (no commit needed)
    finality_latency_ms: float | None = None


class Event(Strict):
    """Authenticated software-state-change notification (FR-11)."""

    node_id: str
    key_id: str
    seq: int = Field(ge=0)
    ts_ms: int
    kind: Literal["file_changed", "file_deleted", "file_created", "file_restored", "service_start",
                  "service_blocked", "telemetry", "heartbeat"]
    detail: dict = Field(default_factory=dict)


class SignedEvent(Strict):
    body: Event
    signature: str

    @property
    def event_id(self) -> str:
        return digest({"body": self.body.model_dump(mode="json"), "signature": self.signature})
