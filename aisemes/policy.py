"""Deterministic attestation verdict (FR-07, FR-19, INV-1..INV-4).

``evaluate`` is a pure function of the evidence, the registry view, the signed
manifest, the recorded challenge and the clock. It has no parameter through
which an AI score could enter, so INV-4 ("AI never changes FAIL to PASS")
holds by construction; the property is also tested with Hypothesis. The same
function is executed independently by every validator (section 14.5).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .agent.prover import lhvs_from_measurements
from .crypto import CTX_EVIDENCE, digest, verify
from .manifest import SignedManifest, verify_manifest
from .protocol import ChallengeBody, SignedEvidence
from .registry import KeyStatus
from .state import compute_ghv, lhv_root

POLICY_VERSION = "policy/1.0"


@dataclass
class Verdict:
    status: str
    reasons: list[str] = field(default_factory=list)
    lhvs: dict[str, str] = field(default_factory=dict)
    lhv_root: str | None = None
    ghv: str | None = None
    authentic: bool = False  # signature verified with an active enrolled key


@dataclass
class PolicyOptions:
    skew_ms: int = 5000
    telemetry_max_age_ms: int = 120_000
    require_telemetry: bool = True
    strict_unlisted: bool = False  # S2: unlisted files fail only if policy says so


def evaluate(ev: SignedEvidence, *, node_public_key: str | None, key_status: str,
             manifest: SignedManifest | None, admin_keys: dict[str, str],
             recorded_challenge: ChallengeBody | None, challenge_state: str | None,
             expected_state: tuple[int, str], now_ms: int,
             opts: PolicyOptions | None = None) -> Verdict:
    opts = opts or PolicyOptions()
    fail: list[str] = []
    inc: list[str] = []
    warn: list[str] = []
    b = ev.body

    # INV-1: authentication with a currently enrolled, non-revoked key
    if key_status != KeyStatus.ACTIVE or node_public_key is None:
        return Verdict("FAIL", [f"KEY_{key_status.upper()}"])
    if not verify(node_public_key, CTX_EVIDENCE, b.canonical(), ev.signature):
        return Verdict("FAIL", ["BAD_SIGNATURE"])
    v = Verdict("FAIL", authentic=True)

    # INV-2: freshness
    if recorded_challenge is None:
        v.reasons = ["UNKNOWN_CHALLENGE"]
        return v
    if b.challenge != recorded_challenge or b.challenge_digest != digest(recorded_challenge.model_dump(mode="json")):
        v.reasons = ["CHALLENGE_MISMATCH"]
        return v
    if b.node_id != recorded_challenge.node_id:
        v.reasons = ["NODE_MISMATCH"]
        return v
    if challenge_state == "consumed":
        v.reasons = ["REPLAY"]
        return v
    if challenge_state == "expired" or now_ms > recorded_challenge.expires_at_ms + opts.skew_ms:
        v.reasons = ["STALE"]
        return v
    if not (recorded_challenge.issued_at_ms - opts.skew_ms <= b.measured_at_ms <= now_ms + opts.skew_ms):
        fail.append("BAD_TIMESTAMP")

    # Baseline: signed manifest and its version
    if manifest is None:
        v.reasons = ["NO_ACTIVE_MANIFEST"]
        return v
    ok, why = verify_manifest(manifest, admin_keys, node_id=b.node_id, at=now_ms / 1000)
    if not ok:
        fail.append(why)
    if (b.manifest_id, b.manifest_version, b.manifest_digest) != (
            manifest.body.manifest_id, manifest.body.version, manifest.digest):
        v.reasons = fail + ["MANIFEST_MISMATCH"]
        return v

    # INV-3: every mandatory artefact measured and matching
    expected = {a.artefact_id: a for a in manifest.body.artefacts}
    seen: set[str] = set()
    for m in b.measurements:
        a = expected.get(m.artefact_id)
        if a is None or m.artefact_id in seen or m.path != a.path or m.service_id != a.service_id:
            fail.append(f"MEASUREMENT_INVALID:{m.artefact_id}")
            continue
        seen.add(m.artefact_id)
        if m.observed_hash is None:
            (fail if a.criticality == "mandatory" else warn).append(f"MISSING_ARTEFACT:{a.artefact_id}")
        elif m.observed_hash != a.expected_hash:
            if a.criticality == "mandatory":
                fail.append(f"HASH_MISMATCH:{a.artefact_id}")
            else:
                warn.append(f"OPTIONAL_DRIFT:{a.artefact_id}")
    for aid, a in expected.items():
        if aid not in seen:
            (fail if a.criticality == "mandatory" else warn).append(f"NOT_MEASURED:{aid}")

    # LHV / GHV consistency (FR-09, FR-10)
    lhvs = lhvs_from_measurements(manifest.body, b.measurements)
    root = lhv_root(lhvs)
    ghv = compute_ghv(b.challenge.state_version + 1, b.challenge.prev_ghv, root, b.challenge.challenge_id)
    if lhvs != b.lhvs:
        fail.append("LHV_INCONSISTENT")
    if root != b.lhv_root:
        fail.append("LHV_ROOT_INCONSISTENT")
    if ghv != b.ghv:
        fail.append("GHV_INCONSISTENT")
    if (b.challenge.state_version, b.challenge.prev_ghv) != tuple(expected_state):
        inc.append("STATE_ADVANCED")

    # Deep-scan findings (S2)
    if b.unlisted_files:
        (fail if opts.strict_unlisted else warn).append(f"UNLISTED_FILES:{len(b.unlisted_files)}")

    # Telemetry freshness (S10)
    if b.telemetry is None:
        if opts.require_telemetry:
            inc.append("TELEMETRY_MISSING")
    else:
        if b.telemetry_digest != digest(b.telemetry.model_dump(mode="json")):
            fail.append("TELEMETRY_DIGEST")
        elif b.measured_at_ms - b.telemetry.ts_ms > opts.telemetry_max_age_ms:
            inc.append("TELEMETRY_STALE")

    v.lhvs, v.lhv_root, v.ghv = lhvs, root, ghv
    if fail:
        v.status = "FAIL"
    elif inc:
        v.status = "INCONCLUSIVE"
    else:
        v.status = "PASS"
    v.reasons = fail + inc + [f"WARN:{w}" for w in warn]
    return v
