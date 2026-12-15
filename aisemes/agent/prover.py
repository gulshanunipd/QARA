"""Software prover agent (FR-04, FR-06, FR-09, FR-10, FR-11)."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Callable

from .. import __version__
from ..crypto import CTX_CHALLENGE, CTX_EVENT, CTX_EVIDENCE, SigningKey, digest, verify
from ..manifest import SignedManifest, verify_manifest
from ..protocol import (
    EvidenceBody,
    Event,
    SignedChallenge,
    SignedEvent,
    SignedEvidence,
)
from ..state import ArtefactState, compute_ghv, compute_lhv, lhv_root
from .measure import host_telemetry, measure_artefacts, os_meta, process_metadata, scan_unlisted


class AgentError(Exception):
    pass


def lhvs_from_measurements(manifest_body, measurements) -> dict[str, str]:
    """Deterministic LHV per service from manifest expectations and observations."""
    obs = {m.artefact_id: m.observed_hash for m in measurements}
    out: dict[str, str] = {}
    for sid, arts in manifest_body.services().items():
        states = [ArtefactState(a.artefact_id, a.expected_hash, obs.get(a.artefact_id)) for a in arts]
        out[sid] = compute_lhv(sid, manifest_body.version, states)
    return out


class ProverAgent:
    """Measures the node, answers challenges and publishes signed events.

    The agent authenticates the verifier's challenge (signature by an enrolled
    verifier key) before measuring, so a network attacker cannot make agents do
    work for forged challenges, and it refuses manifests not signed by a trusted
    baseline authority.
    """

    def __init__(self, node_id: str, key: SigningKey, root: str | os.PathLike,
                 manifest: SignedManifest, trusted_admin_keys: dict[str, str],
                 trusted_verifier_keys: dict[str, str], *,
                 telemetry_fn: Callable[[], object] | None = host_telemetry,
                 publish: Callable[[SignedEvent], None] | None = None):
        self.node_id = node_id
        self.key = key
        self.root = Path(root)
        self.trusted_admin_keys = dict(trusted_admin_keys)
        self.trusted_verifier_keys = dict(trusted_verifier_keys)
        self.telemetry_fn = telemetry_fn
        self.publish = publish
        self._seq = 0
        self._lock = threading.Lock()
        self.manifest: SignedManifest | None = None
        self.install_manifest(manifest)

    # -------------------------------------------------------------- manifest
    def install_manifest(self, m: SignedManifest) -> None:
        ok, why = verify_manifest(m, self.trusted_admin_keys, node_id=self.node_id)
        if not ok:
            raise AgentError(f"manifest rejected: {why}")
        if self.manifest is not None and m.body.version < self.manifest.body.version:
            raise AgentError("manifest rollback refused")
        self.manifest = m

    # ------------------------------------------------------------- evidence
    def answer(self, ch: SignedChallenge) -> SignedEvidence:
        b = ch.body
        pub = self.trusted_verifier_keys.get(b.verifier_key_id)
        if pub is None or not verify(pub, CTX_CHALLENGE, b.model_dump(mode="json"), ch.signature):
            raise AgentError("challenge not authenticated")
        if b.node_id != self.node_id:
            raise AgentError("challenge addressed to another node")
        now_ms = int(time.time() * 1000)
        if now_ms > b.expires_at_ms:
            raise AgentError("challenge expired")
        m = self.manifest
        assert m is not None
        if b.manifest_id != m.body.manifest_id or b.manifest_version != m.body.version:
            # verifier expects a manifest we do not have; answer anyway so the verifier
            # records MANIFEST_MISMATCH, but never silently measure against another baseline.
            pass
        measurements = measure_artefacts(m.body, self.root)
        lhvs = lhvs_from_measurements(m.body, measurements)
        root = lhv_root(lhvs)
        ghv = compute_ghv(b.state_version + 1, b.prev_ghv, root, b.challenge_id)
        tele = self.telemetry_fn() if self.telemetry_fn else None
        deep = b.depth == "deep"
        body = EvidenceBody(
            node_id=self.node_id, key_id=self.key.key_id, challenge=b,
            challenge_digest=digest(b.model_dump(mode="json")),
            measured_at_ms=int(time.time() * 1000), manifest_id=m.body.manifest_id,
            manifest_version=m.body.version, manifest_digest=m.digest, agent_version=__version__,
            os_meta=os_meta(), depth=b.depth, measurements=measurements,
            unlisted_files=scan_unlisted(m.body, self.root) if deep else [],
            process_meta=process_metadata() if deep else {},
            lhvs=lhvs, lhv_root=root, ghv=ghv, telemetry=tele,
            telemetry_digest=digest(tele.model_dump(mode="json")) if tele else None,
        )
        return SignedEvidence(body=body, signature=self.key.sign(CTX_EVIDENCE, body.canonical()))

    # --------------------------------------------------------------- events
    def make_event(self, kind: str, detail: dict | None = None) -> SignedEvent:
        with self._lock:
            seq = self._seq
            self._seq += 1
        ev = Event(node_id=self.node_id, key_id=self.key.key_id, seq=seq, ts_ms=int(time.time() * 1000),
                   kind=kind, detail=detail or {})
        return SignedEvent(body=ev, signature=self.key.sign(CTX_EVENT, ev.model_dump(mode="json")))

    def emit(self, kind: str, detail: dict | None = None) -> SignedEvent:
        ev = self.make_event(kind, detail)
        if self.publish:
            self.publish(ev)
        return ev
