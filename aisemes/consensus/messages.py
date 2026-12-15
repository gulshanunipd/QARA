"""Consensus messages: node certificates, revocations, proposals, votes, commits."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..crypto import CTX_CERT, CTX_REVOCATION, SigningKey, digest, verify
from ..manifest import SignedManifest
from ..protocol import SignedChallenge, SignedEvidence

HEX64 = r"^[0-9a-f]{64}$"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- identities
class NodeCertBody(Strict):
    node_id: str
    key_id: str
    public_key: str
    valid_from_ms: int
    expires_at_ms: int | None = None
    issuer_key_id: str


class NodeCertificate(Strict):
    body: NodeCertBody
    signature: str

    @classmethod
    def issue(cls, admin: SigningKey, node_id: str, key_id: str, public_key: str, valid_from_ms: int,
              expires_at_ms: int | None = None) -> "NodeCertificate":
        b = NodeCertBody(node_id=node_id, key_id=key_id, public_key=public_key, valid_from_ms=valid_from_ms,
                         expires_at_ms=expires_at_ms, issuer_key_id=admin.key_id)
        return cls(body=b, signature=admin.sign(CTX_CERT, b.model_dump(mode="json")))

    def verify(self, admin_keys: dict[str, str]) -> bool:
        pub = admin_keys.get(self.body.issuer_key_id)
        return pub is not None and verify(pub, CTX_CERT, self.body.model_dump(mode="json"), self.signature)


class RevocationBody(Strict):
    seq: int = Field(ge=0)
    key_id: str
    owner_id: str
    revoked_at_ms: int
    reason: str = ""
    issuer_key_id: str


class RevocationNotice(Strict):
    body: RevocationBody
    signature: str

    @classmethod
    def issue(cls, admin: SigningKey, seq: int, key_id: str, owner_id: str, revoked_at_ms: int,
              reason: str = "") -> "RevocationNotice":
        b = RevocationBody(seq=seq, key_id=key_id, owner_id=owner_id, revoked_at_ms=revoked_at_ms,
                           reason=reason, issuer_key_id=admin.key_id)
        return cls(body=b, signature=admin.sign(CTX_REVOCATION, b.model_dump(mode="json")))

    def verify(self, admin_keys: dict[str, str]) -> bool:
        pub = admin_keys.get(self.body.issuer_key_id)
        return pub is not None and verify(pub, CTX_REVOCATION, self.body.model_dump(mode="json"), self.signature)


# ----------------------------------------------------------------- proposals
class ProposalBody(Strict):
    node_id: str
    version: int = Field(ge=1)
    prev_ghv: str = Field(pattern=HEX64)
    ghv: str = Field(pattern=HEX64)
    lhv_root: str = Field(pattern=HEX64)
    evidence_digest: str = Field(pattern=HEX64)
    challenge_id: str
    status: Literal["PASS", "FAIL", "INCONCLUSIVE"]
    reasons: list[str]
    policy_version: str
    event_id: str
    proposer_id: str
    proposer_key_id: str
    created_at_ms: int
    manifest_version: int = Field(default=0, ge=0)  # monotone per node (anti-rollback)

    @property
    def proposal_id(self) -> str:
        return digest(self.model_dump(mode="json"))


class SignedProposal(Strict):
    body: ProposalBody
    signature: str

    @property
    def proposal_id(self) -> str:
        return self.body.proposal_id


class ProposalBundle(Strict):
    """Everything a validator needs to re-check a proposal independently."""

    proposal: SignedProposal
    evidence: SignedEvidence
    manifest: SignedManifest
    challenge: SignedChallenge
    node_cert: NodeCertificate


class VoteBody(Strict):
    proposal_id: str = Field(pattern=HEX64)
    node_id: str
    version: int
    validator_id: str
    validator_key_id: str
    vote: Literal["ACCEPT", "REJECT"]
    reasons: list[str] = Field(default_factory=list)
    ts_ms: int

    @property
    def vote_id(self) -> str:
        return digest(self.model_dump(mode="json"))


class SignedVote(Strict):
    body: VoteBody
    signature: str


class CommitCertificate(Strict):
    proposal: SignedProposal
    votes: list[SignedVote]

    @property
    def digest(self) -> str:
        return digest(self.model_dump(mode="json"))


def fault_bound(n: int) -> int:
    """Largest f with n >= 3f + 1."""
    return max(0, (n - 1) // 3)


def quorum_size(n: int) -> int:
    """Quorum q = ceil((n + f + 1) / 2). For n = 3f+1 this is 2f+1.

    Any two quorums intersect in at least f+1 validators, hence in at least one
    honest validator; since honest validators accept at most one proposal per
    (node, version) slot, two conflicting proposals cannot both reach quorum.
    """
    f = fault_bound(n)
    return (n + f + 2) // 2
