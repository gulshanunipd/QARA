# QARA

QARA (Quorum-certified, Anomaly-guided Remote Attestation) is a software-only remote attestation platform for IoT and edge
Linux nodes. A verifier challenges each node with a fresh nonce. The node's
agent hashes its authorised software, signs the result, and the verifier
checks it against an administrator-signed manifest. A Byzantine-fault-tolerant
committee of validators then finalises every state change in replicated,
hash-chained ledgers. A machine-learning risk engine decides *when* and *how
deeply* to attest, but it has no say in the verdict itself.

The Python package and command-line tool are named `aisemes`.

> **Trust boundary.** QARA does not use a TPM, TEE or secure boot. It
> detects tampering by attackers who do not control the measuring agent. An
> attacker with root on the node can make the agent lie consistently, and no
> software-only scheme can rule that out. See [docs/TRUST_BOUNDARY.md](docs/TRUST_BOUNDARY.md).

## What is in the box

| Component | Where | Purpose |
|---|---|---|
| Verifier API + dashboard | `aisemes/api/app.py` | REST API (`/api/v1`), RBAC, rate limiting, Prometheus metrics, web dashboard |
| Policy engine | `aisemes/policy.py` | Pure, deterministic PASS/FAIL/INCONCLUSIVE decision (no AI input) |
| Prover agent | `aisemes/agent/` | Measurement, signing, file watcher, launch gate (TOCTOU), HTTP/MQTT daemon |
| PoRA consensus | `aisemes/consensus/` | Proposals, votes, commit certificates, `n >= 3f+1`, replicated ledgers |
| AI risk engine | `aisemes/ai/`, `aisemes/scheduler.py` | Detectors, calibration, risk `R = w1 A + w2 F + w3 N + w4 H`, adaptive scheduler |
| Formal models | `formal/` | TLA+ (TLC) and ProVerif models with deliberately broken variants |
| Deployment | `docker-compose.yml`, `Dockerfile` | PostgreSQL, Mosquitto (TLS 1.3 mTLS), 4 validators, verifier, 2 agents |

## Quick start (local, 5 minutes)

```bash
uv venv --python 3.12 .venv && source .venv/bin/activate
uv pip install -e ".[dev,postgres]"
scripts/fetch_data.sh alpine          # real Alpine 3.21 rootfs used as measured software
python -m pytest -q -m "not slow"     # full test-suite (integration tests need Docker)
```

Full multi-container deployment:

```bash
python scripts/bootstrap_deployment.py --out deploy --validators 4 --nodes node-1 node-2
docker compose up -d --build
open https://127.0.0.1:8443/          # dashboard; CA at deploy/certs/ca.crt, token in deploy/verifier-data/admin.token
```

See the [user guide](docs/USER_GUIDE.md) for operator workflows: enrolment, manifests,
agents, alerts, containment release, model governance, exports and troubleshooting.

## Formal models

```bash
formal/tools/run_all_tlc.sh     # TLC model checking (Docker; downloads tla2tools.jar on first use)
formal/proverif/run.sh          # ProVerif (Docker)
```

## Licence and data

The code is released under the Apache-2.0 licence (see `pyproject.toml`). Each
third-party dataset keeps its own licence; [data/README.md](data/README.md) lists the sources,
licences and SHA-256 checksums. The repository contains no synthetic data.
