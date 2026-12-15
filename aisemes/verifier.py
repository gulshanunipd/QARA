"""Challenge/verifier service (FR-05..FR-08, FR-12, FR-15, FR-19, FR-20).

The verifier coordinates; it is not the sole authority for ledger finality
(see consensus.coordinator). Its verdict is computed by the pure function
:func:`aisemes.policy.evaluate`; the advisory AI risk score is attached to the
result afterwards and is never an input to the verdict (INV-4).
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import defaultdict

from sqlalchemy import func, select, update

from .audit import AuditLog
from .config import Settings
from .consensus.coordinator import Coordinator, RoundResult
from .consensus.messages import (
    NodeCertificate,
    ProposalBody,
    ProposalBundle,
    RevocationNotice,
    SignedProposal,
)
from .crypto import CTX_CHALLENGE, CTX_EVENT, CTX_PROPOSAL, SigningKey, digest, new_nonce, verify
from .db import (
    Alert,
    Challenge,
    Database,
    Decision,
    EventRecord,
    EvidenceRecord,
    KeyRecord,
    ManifestRecord,
    Node,
    Proposal,
    StateCommitment,
    VoteRecord,
)
from .manifest import SignedManifest, verify_manifest
from .policy import POLICY_VERSION, PolicyOptions, evaluate
from .protocol import ChallengeBody, DecisionResult, SignedChallenge, SignedEvent, SignedEvidence
from .registry import KeyStatus, Registry
from .state import GENESIS_GHV

log = logging.getLogger("aisemes.verifier")


class VerifierError(ValueError):
    pass


class Verifier:
    def __init__(self, db: Database, settings: Settings, verifier_key: SigningKey,
                 admin_keys: dict[str, str], *, admin_key: SigningKey | None = None,
                 coordinator: Coordinator | None = None, verifier_id: str = "verifier-1",
                 policy_opts: PolicyOptions | None = None):
        self.db = db
        self.settings = settings
        self.key = verifier_key
        self.admin_keys = dict(admin_keys)
        self.admin_key = admin_key
        self.coordinator = coordinator
        self.id = verifier_id
        self.audit = AuditLog(db)
        self.registry = Registry(db, self.audit)
        self.policy_opts = policy_opts or PolicyOptions(skew_ms=settings.clock_skew_s * 1000,
                                                        telemetry_max_age_ms=settings.telemetry_max_age_s * 1000)
        self._node_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
        self._event_seq: dict[str, int] = {}
        self._rev_seq_lock = threading.Lock()
        self.round_log: list[RoundResult] = []
        self._stranded: dict[str, tuple] = {}  # node -> (bundle, lhvs) of a round without quorum
        self.registry.register_key(self.id, "verifier", self.key.public_b64, actor="system")

    # ============================================================ manifests
    def store_manifest(self, sm: SignedManifest, actor: str = "admin") -> None:
        ok, why = verify_manifest(sm, self.admin_keys)
        if not ok:
            raise VerifierError(why)
        if len(sm.body.artefacts) > self.settings.max_artefacts_per_manifest:
            raise VerifierError("manifest exceeds artefact bound")
        with self.db.session() as s:
            if s.get(Node, sm.body.node_id) is None:
                raise VerifierError("unknown node")
            cur = s.execute(select(func.max(ManifestRecord.version)).where(
                ManifestRecord.node_id == sm.body.node_id)).scalar()
            if cur is not None and sm.body.version <= cur:
                raise VerifierError("manifest version must increase")
            s.execute(update(ManifestRecord).where(ManifestRecord.node_id == sm.body.node_id,
                                                   ManifestRecord.status == "active").values(status="superseded"))
            s.add(ManifestRecord(manifest_id=sm.body.manifest_id, node_id=sm.body.node_id, version=sm.body.version,
                                 body=sm.body.canonical(), signature=sm.signature,
                                 signer_key_id=sm.body.signer_key_id, status="active"))
        self.audit.append(actor, "manifest.store", sm.body.node_id,
                          {"manifest_id": sm.body.manifest_id, "version": sm.body.version, "digest": sm.digest,
                           "artefacts": len(sm.body.artefacts)})

    def revoke_manifest(self, manifest_id: str, actor: str = "admin") -> None:
        with self.db.session() as s:
            m = s.get(ManifestRecord, manifest_id)
            if m is None:
                raise VerifierError("unknown manifest")
            m.status = "revoked"
            node = m.node_id
        self.audit.append(actor, "manifest.revoke", node, {"manifest_id": manifest_id})

    def active_manifest(self, node_id: str) -> SignedManifest | None:
        with self.db.session() as s:
            m = s.execute(select(ManifestRecord).where(ManifestRecord.node_id == node_id,
                                                       ManifestRecord.status == "active")).scalar_one_or_none()
        if m is None:
            return None
        return SignedManifest.model_validate({"body": m.body, "signature": m.signature})

    def get_manifest(self, manifest_id: str) -> SignedManifest | None:
        with self.db.session() as s:
            m = s.get(ManifestRecord, manifest_id)
        if m is None:
            return None
        return SignedManifest.model_validate({"body": m.body, "signature": m.signature})

    # ========================================================= certificates
    def node_certificate(self, node_id: str, key_id: str) -> NodeCertificate:
        if self.admin_key is None:
            raise VerifierError("no baseline authority key available to certify nodes")
        with self.db.session() as s:
            k = s.get(KeyRecord, key_id)
        if k is None or k.owner_id != node_id:
            raise VerifierError("unknown node key")
        return NodeCertificate.issue(self.admin_key, node_id, key_id, k.public_key, int(k.valid_from * 1000),
                                     int(k.expires_at * 1000) if k.expires_at else None)

    def revoke_node_key(self, node_id: str, actor: str = "admin", reason: str = "") -> list[str]:
        keys = self.registry.revoke_node_keys(node_id, actor=actor, reason=reason)
        if self.coordinator and self.admin_key:
            for kid in keys:
                with self._rev_seq_lock:
                    seq = len(self.audit.query(action="key.revoke", limit=100000))
                notice = RevocationNotice.issue(self.admin_key, seq, kid, node_id, int(time.time() * 1000), reason)
                self.coordinator.broadcast_revocation(notice)
        return keys

    # ============================================================ challenges
    def current_state(self, node_id: str) -> tuple[int, str]:
        with self.db.session() as s:
            sc = s.execute(select(StateCommitment).where(StateCommitment.node_id == node_id)
                           .order_by(StateCommitment.version.desc()).limit(1)).scalar_one_or_none()
        return (0, GENESIS_GHV) if sc is None else (sc.version, sc.current_ghv)

    def issue_challenge(self, node_id: str, depth: str = "standard", actor: str = "verifier") -> SignedChallenge:
        node = self.registry.get_node(node_id)
        if node is None:
            raise VerifierError("unknown node")
        if node.status == "revoked":
            raise VerifierError("node revoked")
        m = self.active_manifest(node_id)
        if m is None:
            raise VerifierError("node has no active manifest")
        version, ghv = self.current_state(node_id)
        now_ms = int(time.time() * 1000)
        body = ChallengeBody(challenge_id=uuid.uuid4().hex, node_id=node_id,
                             nonce=new_nonce(self.settings.nonce_bytes), issued_at_ms=now_ms,
                             expires_at_ms=now_ms + self.settings.challenge_ttl_s * 1000,
                             manifest_id=m.body.manifest_id, manifest_version=m.body.version, depth=depth,
                             state_version=version, prev_ghv=ghv, verifier_key_id=self.key.key_id)
        sig = self.key.sign(CTX_CHALLENGE, body.model_dump(mode="json"))
        with self.db.session() as s:
            s.add(Challenge(challenge_id=body.challenge_id, node_id=node_id, nonce=body.nonce,
                            issued_at=now_ms / 1000, expires_at=body.expires_at_ms / 1000, depth=depth,
                            manifest_id=m.body.manifest_id, manifest_version=m.body.version,
                            body=body.model_dump(mode="json"), signature=sig, status="pending"))
        if depth == "deep":
            self.audit.append(actor, "attestation.deep_requested", node_id, {"challenge_id": body.challenge_id})
        return SignedChallenge(body=body, signature=sig)

    def _consume(self, challenge_id: str) -> bool:
        """Atomic single-use transition pending -> consumed (INV-2)."""
        with self.db.session() as s:
            r = s.execute(update(Challenge).where(Challenge.challenge_id == challenge_id,
                                                  Challenge.status == "pending").values(status="consumed"))
            return r.rowcount == 1

    def expire_challenges(self) -> list[DecisionResult]:
        """Mark unanswered challenges as expired and record INCONCLUSIVE (S10)."""
        now = time.time()
        out = []
        with self.db.session() as s:
            rows = list(s.execute(select(Challenge).where(Challenge.status == "pending",
                                                          Challenge.expires_at < now - self.settings.clock_skew_s))
                        .scalars())
            for c in rows:
                c.status = "expired"
        for c in rows:
            out.append(self._record_decision(c.node_id, "INCONCLUSIVE", ["NO_RESPONSE"], challenge_id=c.challenge_id))
        return out

    # ============================================================== evidence
    def submit_evidence(self, sev: SignedEvidence, finalise: bool = True) -> DecisionResult:
        t0 = time.perf_counter()
        b = sev.body
        node = self.registry.get_node(b.node_id)
        if node is None:
            return self._record_decision(b.node_id, "FAIL", ["UNKNOWN_NODE"], persist_node=False)
        with self._node_locks[b.node_id]:
            now_ms = int(time.time() * 1000)
            kstatus, krec = self.registry.key_status(b.key_id, owner_id=b.node_id, at=now_ms / 1000)
            with self.db.session() as s:
                ch = s.get(Challenge, b.challenge.challenge_id)
            recorded = ChallengeBody.model_validate(ch.body) if ch is not None and ch.node_id == b.node_id else None
            state = ch.status if ch is not None else None
            manifest = self.active_manifest(b.node_id)
            expected_state = self.current_state(b.node_id)
            verdict = evaluate(sev, node_public_key=krec.public_key if krec else None, key_status=kstatus,
                               manifest=manifest, admin_keys=self.admin_keys, recorded_challenge=recorded,
                               challenge_state=state, expected_state=expected_state, now_ms=now_ms,
                               opts=self.policy_opts)
            # single use: only authentic evidence consumes the challenge, so a MITM
            # injecting garbage cannot burn an honest node's challenge
            if verdict.authentic and recorded is not None and "REPLAY" not in verdict.reasons \
                    and "STALE" not in verdict.reasons:
                if not self._consume(recorded.challenge_id):
                    verdict.status, verdict.reasons = "FAIL", ["REPLAY"]
            eid = sev.evidence_id
            if verdict.authentic:
                with self.db.session() as s:
                    if s.get(EvidenceRecord, eid) is None:
                        s.add(EvidenceRecord(evidence_id=eid, challenge_id=b.challenge.challenge_id, node_id=b.node_id,
                                             manifest_id=b.manifest_id, body=b.canonical(), signature=sev.signature))
            latency = (time.perf_counter() - t0) * 1000
            res = self._record_decision(b.node_id, verdict.status, verdict.reasons, evidence_id=eid,
                                        challenge_id=b.challenge.challenge_id, latency_ms=latency,
                                        lhvs=verdict.lhvs, lhv_root=verdict.lhv_root, ghv=verdict.ghv)
            if verdict.authentic and verdict.ghv and recorded is not None and finalise and self.coordinator \
                    and "REPLAY" not in verdict.reasons and "STALE" not in verdict.reasons \
                    and "STATE_ADVANCED" not in verdict.reasons:
                if self._needs_commit(b.node_id, verdict.lhv_root, verdict.status):
                    rr = self._propose(sev, manifest, verdict, now_ms, res)
                    res.proposal_id, res.finality = rr.proposal_id, rr.outcome
                    res.finality_latency_ms = rr.latency_ms
            return res

    def _needs_commit(self, node_id: str, lhv_root: str, status: str) -> bool:
        """commit_policy=on_change: commit only when the measured state (LHV root) or
        the verdict differs from the last finalised commitment (SEMES-style)."""
        if self.settings.commit_policy == "every":
            return True
        with self.db.session() as s:
            sc = s.execute(select(StateCommitment).where(StateCommitment.node_id == node_id)
                           .order_by(StateCommitment.version.desc()).limit(1)).scalar_one_or_none()
        return sc is None or sc.status != status or sc.lhv_root != lhv_root

    def _propose(self, sev: SignedEvidence, manifest: SignedManifest, verdict, now_ms: int,
                 res: DecisionResult) -> RoundResult | None:
        b = sev.body
        body = ProposalBody(node_id=b.node_id, version=b.challenge.state_version + 1, prev_ghv=b.challenge.prev_ghv,
                            ghv=verdict.ghv, lhv_root=verdict.lhv_root, evidence_digest=sev.evidence_id,
                            challenge_id=b.challenge.challenge_id, status=verdict.status, reasons=verdict.reasons,
                            policy_version=POLICY_VERSION, event_id=b.challenge.challenge_id, proposer_id=self.id,
                            proposer_key_id=self.key.key_id, created_at_ms=now_ms,
                            manifest_version=b.manifest_version)
        sp = SignedProposal(body=body, signature=self.key.sign(CTX_PROPOSAL, body.model_dump(mode="json")))
        with self.db.session() as s:
            ch = s.get(Challenge, b.challenge.challenge_id)
            challenge = SignedChallenge.model_validate({"body": ch.body, "signature": ch.signature})
        bundle = ProposalBundle(proposal=sp, evidence=sev, manifest=manifest, challenge=challenge,
                                node_cert=self.node_certificate(b.node_id, b.key_id))
        with self.db.session() as s:
            s.add(Proposal(proposal_id=sp.proposal_id, node_id=b.node_id, version=body.version,
                           body=body.model_dump(mode="json"), signature=sp.signature))
        stranded = self._stranded.pop(b.node_id, None)
        if stranded is not None:
            prior = self.retry_stranded_bundle(*stranded)
            if prior is not None:
                # Either the stranded slot is now final (this evidence was measured against an
                # older state), or it is still open. In both cases do not propose a second value
                # for the slot: that would split the honest slot locks and block it for good.
                outcome = "superseded" if prior.outcome == "final" else "deferred"
                with self.db.session() as s:
                    s.get(Proposal, sp.proposal_id).status = outcome
                return RoundResult(sp.proposal_id, outcome, 0, 0, 0, self.coordinator.trust.quorum)
        rr = self.coordinator.run_round(bundle)
        self._record_round(bundle, verdict.lhvs, rr)
        return rr

    def _record_round(self, bundle: ProposalBundle, lhvs, rr: RoundResult) -> None:
        sp, body = bundle.proposal, bundle.proposal.body
        self.round_log.append(rr)
        with self.db.session() as s:
            p = s.get(Proposal, sp.proposal_id)
            p.status = rr.outcome
            if rr.outcome == "final":
                p.finalised_at = time.time()
                for v in rr.certificate.votes:
                    s.add(VoteRecord(vote_id=v.body.vote_id, proposal_id=sp.proposal_id,
                                     validator_id=v.body.validator_id, vote=v.body.vote, reasons=v.body.reasons,
                                     signature=v.signature, timestamp=v.body.ts_ms / 1000))
                s.add(StateCommitment(node_id=body.node_id, version=body.version, previous_ghv=body.prev_ghv,
                                      current_ghv=body.ghv, lhv_root=body.lhv_root, lhvs=lhvs,
                                      event_id=body.event_id, status=body.status,
                                      ledger_tx_id=rr.certificate.digest))
        self.audit.append(self.id, "consensus.round", body.node_id,
                          {"proposal_id": sp.proposal_id, "version": body.version, "outcome": rr.outcome,
                           "accept": rr.accept, "reject": rr.reject, "no_response": rr.no_response,
                           "quorum": rr.quorum, "latency_ms": rr.latency_ms})
        if rr.outcome != "final":
            # Honest validators that accepted keep their slot lock (INV-6), so a *new* proposal for
            # this slot cannot reach a quorum, whether the round ended pending or was rejected by
            # replicas that were behind. (The coordinator stops counting once the outcome is decided,
            # so rr.accept may miss accepts.) Keep the bundle and re-drive the same proposal later.
            prev = self._stranded.get(body.node_id)
            tries = prev[2] + 1 if prev and prev[0].proposal.proposal_id == sp.proposal_id else 0
            if tries < self.MAX_REDRIVE:
                self._stranded[body.node_id] = (bundle, lhvs, tries)
        if rr.outcome != "final":
            self._alert(body.node_id, "consensus", "medium", None, sp.proposal_id,
                        {"outcome": rr.outcome, "reasons": rr.reject_reasons})

    MAX_REDRIVE = 3

    def retry_stranded_bundle(self, bundle: ProposalBundle, lhvs, tries: int = 0) -> RoundResult | None:
        """Re-run a round for a proposal that did not reach a quorum (same proposal id).

        Validators that already voted return their recorded vote; the others vote now.
        Validators refuse proposals older than their freshness window (60 s by default),
        so a stranded slot can be re-driven only within that window."""
        age_ms = int(time.time() * 1000) - bundle.proposal.body.created_at_ms
        if age_ms > self.settings.stranded_retry_window_s * 1000:
            self.audit.append(self.id, "consensus.stranded_expired", bundle.proposal.body.node_id,
                              {"proposal_id": bundle.proposal.proposal_id, "age_ms": age_ms})
            return None
        self.coordinator.drain(timeout=self.coordinator.timeout)
        self.coordinator.repair_lagging()  # replicas that rejected for being behind catch up first
        self._stranded[bundle.proposal.body.node_id] = (bundle, lhvs, tries)
        rr = self.coordinator.run_round(bundle)
        self._record_round(bundle, lhvs, rr)
        if rr.outcome == "final":
            self._stranded.pop(bundle.proposal.body.node_id, None)
        return rr

    def retry_stranded(self) -> dict[str, str]:
        out = {}
        for node, (bundle, lhvs, tries) in list(self._stranded.items()):
            self._stranded.pop(node, None)
            rr = self.retry_stranded_bundle(bundle, lhvs, tries)
            out[node] = rr.outcome if rr else "expired"
        return out

    # ============================================================ decisions
    def _record_decision(self, node_id: str, status: str, reasons: list[str], *, evidence_id: str | None = None,
                         challenge_id: str | None = None, latency_ms: float | None = None,
                         lhvs: dict | None = None, lhv_root: str | None = None, ghv: str | None = None,
                         persist_node: bool = True) -> DecisionResult:
        did = uuid.uuid4().hex
        risk = None
        with self.db.session() as s:
            n = s.get(Node, node_id) if persist_node else None
            if n is not None:
                risk = n.risk_score
                n.last_status = status
                n.last_attested_at = time.time()
            s.add(Decision(decision_id=did, evidence_id=evidence_id, challenge_id=challenge_id, node_id=node_id,
                           status=status, reason_codes=reasons, risk_score=risk, policy_version=POLICY_VERSION,
                           latency_ms=latency_ms))
        self.audit.append(self.id, "attestation.decision", node_id,
                          {"decision_id": did, "status": status, "reasons": reasons[:20], "challenge_id": challenge_id,
                           "evidence_id": evidence_id})
        if status == "FAIL":
            self._alert(node_id, "integrity", "high", risk, evidence_id, {"reasons": reasons[:20]})
        elif status == "INCONCLUSIVE":
            self._alert(node_id, "freshness", "medium", risk, evidence_id, {"reasons": reasons[:20]})
        return DecisionResult(status=status, reason_codes=reasons, node_id=node_id, challenge_id=challenge_id,
                              evidence_id=evidence_id, lhvs=lhvs or {}, lhv_root=lhv_root, ghv=ghv,
                              risk_score=risk, latency_ms=latency_ms, decision_id=did)

    def _alert(self, node_id: str, category: str, severity: str, score: float | None, ref: str | None,
               detail: dict) -> str:
        aid = uuid.uuid4().hex
        with self.db.session() as s:
            s.add(Alert(alert_id=aid, node_id=node_id, category=category, severity=severity, score=score,
                        evidence_ref=ref, detail=detail))
        return aid

    def raise_alert(self, node_id: str, category: str, severity: str, score: float | None, detail: dict) -> str:
        return self._alert(node_id, category, severity, score, None, detail)

    # ================================================================ events
    def handle_event(self, sev: SignedEvent) -> tuple[bool, str]:
        """Authenticate a state-change event (FR-11). Returns (accepted, reason)."""
        b = sev.body
        kstatus, krec = self.registry.key_status(b.key_id, owner_id=b.node_id)
        if kstatus != KeyStatus.ACTIVE or krec is None:
            return False, f"KEY_{kstatus.upper()}"
        if not verify(krec.public_key, CTX_EVENT, b.model_dump(mode="json"), sev.signature):
            return False, "BAD_SIGNATURE"
        last = self._event_seq.get(b.node_id)
        if last is None:
            with self.db.session() as s:
                last = s.execute(select(func.max(EventRecord.seq)).where(EventRecord.node_id == b.node_id)).scalar()
                last = -1 if last is None else last
        if b.seq <= last:
            return False, "EVENT_REPLAY"
        if abs(time.time() * 1000 - b.ts_ms) > self.settings.challenge_ttl_s * 1000 * 4:
            return False, "EVENT_STALE"
        self._event_seq[b.node_id] = b.seq
        with self.db.session() as s:
            s.add(EventRecord(event_id=sev.event_id, node_id=b.node_id, seq=b.seq, kind=b.kind,
                              body=b.model_dump(mode="json")))
        if b.kind in ("file_changed", "file_deleted", "service_blocked"):
            self.audit.append(b.node_id, f"event.{b.kind}", b.node_id, {"detail": b.detail})
        return True, "OK"
