"""AI-SEMES: AI-enabled, software-based, semi-decentralised remote attestation.

Software-only trust boundary
----------------------------
AI-SEMES attests software artefacts and software-observable runtime state on
commodity hosts. It does NOT provide hardware-rooted attestation (no TPM,
TrustZone, PUF, SGX or secure element). Every guarantee assumes that the host
operating system running the prover agent, and the enrolment/baseline
authority, are honest. A privileged attacker controlling the kernel or the
agent can falsify measurements; this limitation is documented in
docs/TRUST_BOUNDARY.md and is reflected in the evaluation.
"""

__version__ = "1.0.0"
PROTOCOL_VERSION = "aisemes/1"
