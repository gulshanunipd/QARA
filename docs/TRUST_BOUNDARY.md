# Trust boundary and security claims

This document records what QARA does and does not guarantee. Every claim below has an automated test or a formal check behind it.

## Assumptions

* **Cryptography.** Ed25519 is EUF-CMA secure and SHA-256 is collision and
  second-preimage resistant. Every signature carries a domain-separation context
  (`AISEMES/1|<context>|`), so a signature made for one message type never
  verifies as another.
* **Verifier and baseline authority.** Both are trusted. The baseline authority
  (administrator key) signs manifests. The verifier key signs challenges and
  proposals.
* **Validators.** There are `n >= 3f + 1` validators and at most `f` of them are
  Byzantine. Quorum is `q = ceil((n + f + 1) / 2)`, which equals `2f + 1` when
  `n = 3f + 1`. Validator identities and keys are fixed by the administrator in
  `trust.json`. This is not an open-membership or "majority" system.
* **Network.** The attacker controls it (Dolev-Yao). It can read, drop, delay,
  replay, reorder and inject messages. Liveness needs eventual delivery and
  `n - f >= q` responsive honest validators.
* **Nodes.** The agent and its key are honest **until** the node is reported
  compromised (key revocation).

## What is guaranteed (and how it is checked)

| Property | Mechanism | Evidence |
|---|---|---|
| Evidence authenticity (INV-1) | Ed25519 over canonical JSON, registry key status | ProVerif Q1; TLC `INV1_Authentication`; `test_at01_*`, `test_at05_*` |
| Freshness / no replay (INV-2) | 256-bit CSPRNG nonce, expiry, atomic single-use consumption | ProVerif Q2 (injective); TLC `INV2_Freshness`; `test_s4_at04_*`, `test_concurrent_double_submission_single_use` |
| Baseline conformance (INV-3) | Per-artefact SHA-256 versus admin-signed manifest; LHV/GHV recomputation | TLC `INV3_Baseline`; integrity campaign (all 88 files × 7 tamper types) |
| AI non-authority (INV-4) | `policy.evaluate` has no AI argument; the risk engine only schedules | TLC `INV4_AINonAuthority`; `test_at07_*` |
| Version continuity (INV-5) | Validators and ledgers accept only `version = height + 1` with matching `prev_ghv` | TLC `INV5_Continuity`; `test_ledger_rejects_discontinuous_commit` |
| No conflicting finality (INV-6) | One ACCEPT per (node, version) slot per honest validator; quorum intersection | TLC `INV6_NoConflict` (n = 4, 7, 10); `test_s9_*`, `test_randomised_safety_*` |
| Conditional liveness (LIV-1) | Honest proposer, weak fairness, `n - f >= q` | TLC `LIV1_Finalisation` |
| Challenge authenticity | Verifier signs challenges; the agent verifies before answering | ProVerif Q3 |
| Launch-time integrity (AT-06) | Launch gate re-hashes a private staged copy and executes that copy | `test_at06_*` |

## What is **not** guaranteed

1. **A root-level attacker on the node.** If the attacker controls the agent
   process or its key, it can report the expected hashes. The attack campaign
   includes this case on purpose (`OUT_OF_SCOPE_compromised_agent_consistent_lie`):
   0 of 50 such lies are detected. Without a hardware root of trust this
   cannot be fixed. Mitigations are limited to raising the cost of the attack:
   key revocation, launch gating, file events and AI-driven re-attestation.
2. **Run-time memory attacks.** AI-SEMES measures files, not process memory or
   control flow.
3. **TOCTOU in general.** The launch gate closes the check-to-exec window for
   managed services only. A file can still be changed after launch and before
   the next attestation; event-driven and risk-driven scheduling shorten that
   window but do not close it.
4. **Detection by the AI.** The detectors are advisory. Their accuracy varies by
   dataset. No accuracy figure is used as a security claim.
5. **Availability under a majority of faulty validators.** With more than `f`
   faulty validators, finality may stall (reported as `pending`). Safety is
   preserved; liveness is not.

## Operational requirements

* Keep `deploy/` (private keys, tokens) on encrypted storage readable only by
  the service account. Key files are refused if group- or world-readable.
* TLS 1.3 is required on the broker. The verifier refuses to serve plain HTTP
  except on loopback with `--insecure-dev`.
* Rotate agent tokens and node keys when a node changes owner.
  `POST /api/v1/nodes/{id}/revoke-key` broadcasts an admin-signed revocation
  notice to every validator.
