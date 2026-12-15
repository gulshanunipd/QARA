"""PoRA-inspired validator (FR-13, SRS 14.5, AT-09).

Each validator independently re-executes the deterministic attestation policy
on the evidence bundle, checks version continuity against its own ledger
replica, and signs at most one ACCEPT vote per (node, version) slot. It appends
a block only after verifying a commit certificate carrying a quorum of valid
ACCEPT votes from distinct registered validators (FR-14).
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from ..crypto import CTX_CHALLENGE, CTX_PROPOSAL, CTX_VOTE, SigningKey, digest, verify
from ..policy import POLICY_VERSION, PolicyOptions, evaluate
from ..registry import KeyStatus
from .ledger import Ledger
from .messages import (
    CommitCertificate,
    NodeCertificate,
    ProposalBundle,
    RevocationNotice,
    SignedVote,
    VoteBody,
    quorum_size,
)


class Trust:
    """Static trust anchors shared by all validators (configured out-of-band)."""

    def __init__(self, admin_keys: dict[str, str], proposer_keys: dict[str, str],
                 validator_keys: dict[str, tuple[str, str]]):
        self.admin_keys = dict(admin_keys)          # key_id -> pub
        self.proposer_keys = dict(proposer_keys)    # key_id -> pub
        self.validator_keys = dict(validator_keys)  # validator_id -> (key_id, pub)

    @property
    def n(self) -> int:
        return len(self.validator_keys)

    @property
    def quorum(self) -> int:
        return quorum_size(self.n)


def check_certificate(cert: CommitCertificate, trust: Trust) -> tuple[bool, str]:
    """Quorum check on a commit certificate, run by every replica."""
    p = cert.proposal
    pub = trust.proposer_keys.get(p.body.proposer_key_id)
    if pub is None or not verify(pub, CTX_PROPOSAL, p.body.model_dump(mode="json"), p.signature):
        return False, "BAD_PROPOSAL_SIGNATURE"
    pid = p.proposal_id
    voters: set[str] = set()
    for sv in cert.votes:
        vb = sv.body
        reg = trust.validator_keys.get(vb.validator_id)
        if reg is None or reg[0] != vb.validator_key_id:
            continue
        if vb.proposal_id != pid or vb.vote != "ACCEPT" or vb.node_id != p.body.node_id \
                or vb.version != p.body.version:
            continue
        if not verify(reg[1], CTX_VOTE, vb.model_dump(mode="json"), sv.signature):
            continue
        voters.add(vb.validator_id)
    if len(voters) < trust.quorum:
        return False, f"NO_QUORUM:{len(voters)}/{trust.quorum}"
    return True, "OK"


class Validator:
    def __init__(self, validator_id: str, key: SigningKey, trust: Trust, ledger_path=None,
                 policy_opts: PolicyOptions | None = None, max_proposal_age_ms: int = 60_000):
        self.id = validator_id
        self.key = key
        self.trust = trust
        # the replica re-verifies every stored commit certificate when it reloads
        self.ledger = Ledger(ledger_path, cert_check=lambda c, _: check_certificate(c, trust))
        self.policy_opts = policy_opts or PolicyOptions()
        self.max_proposal_age_ms = max_proposal_age_ms
        self.revoked: dict[str, int] = {}  # key_id -> revoked_at_ms
        self._rev_seq = -1
        self._slot_votes: dict[tuple[str, int], str] = {}  # (node, version) -> proposal_id accepted
        self._votes_cast: dict[str, SignedVote] = {}
        self.equivocations: list[tuple[str, int, str, str]] = []
        self._lock = threading.Lock()
        # Vote locks and revocations are safety state: they are journalled (fsync) next to the
        # ledger and reloaded on restart, so a crash cannot make an honest replica vote twice
        # for one (node, version) slot or forget a revoked key.
        base = Path(ledger_path) if ledger_path else None
        self._vote_journal = base.with_suffix(".votes.jsonl") if base else None
        self._rev_journal = base.with_suffix(".revocations.jsonl") if base else None
        self._reload_journals()

    # ------------------------------------------------------------ journals
    @staticmethod
    def _journal_append(path: Path | None, rec: dict) -> None:
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":"), sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    @staticmethod
    def _journal_read(path: Path | None) -> list[dict]:
        if path is None or not path.exists():
            return []
        out = []
        lines = path.read_text(encoding="utf-8").split("\n")
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                if i >= len(lines) - 2:  # torn final write: the vote was never returned
                    break
                raise
        return out

    def _reload_journals(self) -> None:
        for r in self._journal_read(self._vote_journal):
            self._slot_votes[(r["node_id"], int(r["version"]))] = r["proposal_id"]
        for r in self._journal_read(self._rev_journal):
            n = RevocationNotice.model_validate(r)
            if n.verify(self.trust.admin_keys):
                self.revoked[n.body.key_id] = n.body.revoked_at_ms
                self._rev_seq = max(self._rev_seq, n.body.seq)

    # ----------------------------------------------------------- revocation
    def apply_revocation(self, notice: RevocationNotice) -> bool:
        if not notice.verify(self.trust.admin_keys):
            return False
        with self._lock:
            if notice.body.key_id not in self.revoked:
                self._journal_append(self._rev_journal, notice.model_dump(mode="json"))
            self.revoked[notice.body.key_id] = notice.body.revoked_at_ms
            self._rev_seq = max(self._rev_seq, notice.body.seq)
        return True

    def _key_status(self, cert: NodeCertificate, at_ms: int) -> str:
        if not cert.verify(self.trust.admin_keys):
            return KeyStatus.UNKNOWN
        r = self.revoked.get(cert.body.key_id)
        if r is not None and r <= at_ms:
            return KeyStatus.REVOKED
        if at_ms < cert.body.valid_from_ms - self.policy_opts.skew_ms:
            return KeyStatus.NOT_YET_VALID
        if cert.body.expires_at_ms is not None and at_ms > cert.body.expires_at_ms:
            return KeyStatus.EXPIRED
        return KeyStatus.ACTIVE

    # ---------------------------------------------------------------- voting
    def _sign(self, body: VoteBody) -> SignedVote:
        return SignedVote(body=body, signature=self.key.sign(CTX_VOTE, body.model_dump(mode="json")))

    def validate(self, bundle: ProposalBundle) -> list[str]:
        """Return the list of rejection reasons (empty = valid)."""
        reasons: list[str] = []
        p = bundle.proposal.body
        now_ms = int(time.time() * 1000)
        pub = self.trust.proposer_keys.get(p.proposer_key_id)
        if pub is None or not verify(pub, CTX_PROPOSAL, p.model_dump(mode="json"), bundle.proposal.signature):
            return ["BAD_PROPOSAL_SIGNATURE"]
        if p.policy_version != POLICY_VERSION:
            reasons.append("POLICY_VERSION")
        if abs(now_ms - p.created_at_ms) > self.max_proposal_age_ms:
            reasons.append("PROPOSAL_STALE")
        ch = bundle.challenge
        if pub != self.trust.proposer_keys.get(ch.body.verifier_key_id) or \
                not verify(pub, CTX_CHALLENGE, ch.body.model_dump(mode="json"), ch.signature):
            reasons.append("BAD_CHALLENGE_SIGNATURE")
        cert = bundle.node_cert
        if cert.body.node_id != p.node_id or cert.body.key_id != bundle.evidence.body.key_id:
            reasons.append("CERT_MISMATCH")
        if bundle.evidence.evidence_id != p.evidence_digest:
            reasons.append("EVIDENCE_DIGEST")
        if ch.body.challenge_id != p.challenge_id or ch.body.node_id != p.node_id:
            reasons.append("CHALLENGE_REF")
        if p.challenge_id in self.ledger.used_challenges:
            reasons.append("CHALLENGE_ALREADY_FINAL")
        v, g = self.ledger.node_state(p.node_id)
        if p.version != v + 1 or p.prev_ghv != g:
            reasons.append("VERSION_DISCONTINUITY")
        mv = bundle.evidence.body.manifest_version
        if p.manifest_version != mv or bundle.manifest.body.version != mv:
            reasons.append("MANIFEST_VERSION_MISMATCH")
        elif mv < self.ledger.manifest_versions.get(p.node_id, 0):
            reasons.append("MANIFEST_ROLLBACK")
        if reasons:
            return reasons
        # independent re-execution of the deterministic policy at proposal time
        verdict = evaluate(bundle.evidence, node_public_key=cert.body.public_key,
                           key_status=self._key_status(cert, p.created_at_ms), manifest=bundle.manifest,
                           admin_keys=self.trust.admin_keys, recorded_challenge=ch.body,
                           challenge_state="pending", expected_state=(v, g), now_ms=p.created_at_ms,
                           opts=self.policy_opts)
        if verdict.status != p.status:
            reasons.append(f"VERDICT_MISMATCH:{verdict.status}")
        if verdict.authentic and (verdict.ghv != p.ghv or verdict.lhv_root != p.lhv_root):
            reasons.append("STATE_MISMATCH")
        if not verdict.authentic:
            # Unauthenticated evidence never changes ledger state.
            reasons.append("EVIDENCE_NOT_AUTHENTIC")
        return reasons

    def vote(self, bundle: ProposalBundle) -> SignedVote:
        p = bundle.proposal.body
        pid = bundle.proposal.proposal_id
        with self._lock:
            prior_vote = self._votes_cast.get(pid)
            if prior_vote is not None and prior_vote.body.vote == "ACCEPT":
                return prior_vote  # an ACCEPT is final for this replica; a REJECT may be re-evaluated
        reasons = self.validate(bundle)
        with self._lock:
            slot = (p.node_id, p.version)
            prior = self._slot_votes.get(slot)
            if prior is not None and prior != pid:
                self.equivocations.append((p.node_id, p.version, prior, pid))
                reasons.append("SLOT_ALREADY_VOTED")
            decision = "REJECT" if reasons else "ACCEPT"
            if decision == "ACCEPT":
                # persist the slot lock before the vote can leave this replica
                self._journal_append(self._vote_journal, {"node_id": p.node_id, "version": p.version,
                                                          "proposal_id": pid})
                self._slot_votes[slot] = pid
            sv = self._sign(VoteBody(proposal_id=pid, node_id=p.node_id, version=p.version, validator_id=self.id,
                                     validator_key_id=self.key.key_id, vote=decision, reasons=reasons,
                                     ts_ms=int(time.time() * 1000)))
            self._votes_cast[pid] = sv
            return sv

    def commit(self, cert: CommitCertificate) -> tuple[bool, str]:
        ok, why = check_certificate(cert, self.trust)
        if not ok:
            return False, why
        try:
            self.ledger.append(cert)
        except Exception as e:  # LedgerCorrupt -> conflicting or discontinuous
            return False, str(e)
        return True, "OK"


# ------------------------------------------------------------------ faults
class ByzantineValidator(Validator):
    """Fault-injection validator used in tests and RQ4 experiments.

    behaviour:
      * ``accept_all``  - votes ACCEPT for anything, including conflicting proposals
      * ``reject_all``  - votes REJECT for everything
      * ``silent``      - never answers (raises TimeoutError)
      * ``bad_sig``     - returns ACCEPT votes with an invalid signature
      * ``wrong_id``    - signs votes claiming another validator's identity
    """

    def __init__(self, *a, behaviour: str = "accept_all", **kw):
        super().__init__(*a, **kw)
        self.behaviour = behaviour

    def vote(self, bundle: ProposalBundle) -> SignedVote:
        p = bundle.proposal.body
        pid = bundle.proposal.proposal_id
        if self.behaviour == "silent":
            raise TimeoutError("silent validator")
        body = VoteBody(proposal_id=pid, node_id=p.node_id, version=p.version, validator_id=self.id,
                        validator_key_id=self.key.key_id,
                        vote="REJECT" if self.behaviour == "reject_all" else "ACCEPT", reasons=[],
                        ts_ms=int(time.time() * 1000))
        if self.behaviour == "bad_sig":
            return SignedVote(body=body, signature=self.key.sign(CTX_VOTE, {"forged": digest(body.model_dump())}))
        if self.behaviour == "wrong_id":
            others = [v for v in self.trust.validator_keys if v != self.id]
            body = body.model_copy(update={"validator_id": others[0]})
        return self._sign(body)

    def commit(self, cert: CommitCertificate) -> tuple[bool, str]:
        if self.behaviour == "silent":
            return False, "silent"
        return super().commit(cert)
