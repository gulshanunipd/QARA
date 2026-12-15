# AI-SEMES user guide

This guide is for the people who run AI-SEMES: administrators, security analysts,
evaluators and auditors. Read [TRUST_BOUNDARY.md](TRUST_BOUNDARY.md) first; it
explains what a PASS does and does not mean.

## 1. Concepts in one page

* **Node.** A Linux device running the AI-SEMES *agent*. Each node has an
  Ed25519 key that is enrolled with the verifier.
* **Manifest.** The administrator-signed list of authorised files (*artefacts*),
  grouped into *services*. Each artefact has an expected SHA-256 and a
  criticality (`mandatory` or `optional`).
* **Attestation.** The verifier sends a signed challenge with a fresh nonce. The
  agent hashes the artefacts and returns signed *evidence*. The policy engine
  then returns **PASS**, **FAIL** or **INCONCLUSIVE**, each with reason codes.
* **LHV / GHV.** The per-service hash (Local Hash Value) and the chained
  node-state hash (Global Hash Value). When the GHV changes, the change is
  proposed to the validators.
* **Validators.** Independent services that re-check each proposal and vote.
  A transition is *final* once a quorum of valid votes forms a commit
  certificate. With 4 validators the quorum is 3 and one faulty validator is
  tolerated.
* **Risk.** `R = 0.30 A + 0.35 F + 0.20 N + 0.15 H` (host anomaly, file events,
  network anomaly, verdict history). Risk only changes *when* and *how deep* the
  next attestation is. It never changes a verdict.

Roles: `admin` (everything), `analyst` (read, challenge, re-check, release
containment), `evaluator` (read, export), `auditor` (read, audit log), `agent`
(one node's own endpoints only).

## 2. Install

Requirements: Linux or macOS, Python 3.12, and Docker 24+ for the containerised
deployment.

```bash
uv venv --python 3.12 .venv && source .venv/bin/activate
uv pip install -e ".[postgres]"          # add ,dev for tests and experiments
aisemes --help
```

## 3. Deploy with Docker Compose (recommended)

```bash
python scripts/bootstrap_deployment.py --out deploy --validators 4 --nodes node-1 node-2
docker compose up -d --build
docker compose ps                         # postgres, mosquitto, validator-0..3, verifier, agents
```

* Dashboard: `https://127.0.0.1:8443/`. Trust `deploy/certs/ca.crt` in your
  browser or pass it to `curl --cacert`.
* Admin token: `deploy/verifier-data/admin.token`. Paste it into the "API token"
  box and press Connect; it is kept in session storage only.
* The `enroller` container enrols `node-1` and `node-2` and pushes their
  manifests from `docker/services.yaml`.

To add validators, rerun the bootstrap with `--validators 7` and add matching
services to `docker-compose.yml`. Quorum and fault tolerance adjust automatically.

## 4. Run without Docker (single host)

```bash
aisemes init --data-dir var                         # keys, database, admin token (var/admin.token, 0600)
aisemes tls --out pki --leaf verifier=localhost,127.0.0.1
aisemes serve --data-dir var --host 0.0.0.0 --port 8443 \
              --tls-cert pki/verifier.crt --tls-key pki/verifier.key
```

`init` without `--validator-endpoints` runs the validators in-process (fine for a
lab). For production, run each validator separately with `aisemes validator` and
pass the endpoint file to `init`/`serve`. Use PostgreSQL by setting
`AISEMES_DB_URL=postgresql+psycopg://user:pass@host/db`.

## 5. Enrol a node and push its manifest

On an admin workstation:

```bash
export AISEMES_TOKEN=$(cat var/admin.token)
aisemes keygen --out node.key                       # copy node.key to the node (0600)
aisemes enrol --server https://verifier:8443 --ca pki/ca.crt --node-id edge-01 \
              --root / --key node.key --owner plant-3 --platform alpine-3.21 --config agent.yaml
aisemes manifest --server https://verifier:8443 --ca pki/ca.crt --node-id edge-01 \
                 --root /srv/golden-image --services services.yaml --version 1
```

`services.yaml` lists what is measured:

```yaml
services:
  busybox:   {files: [bin/busybox]}
  libc:      {files: [lib/ld-musl-x86_64.so.1]}
  config:    {files: [etc/passwd, etc/group, etc/shadow, etc/hostname]}
  motd:      {files: [etc/motd], criticality: optional}
```

Hash the manifest from a **known-good image**, not from a node that may already
be compromised. Each software update needs a new manifest with a higher
`--version`; the verifier and agents refuse rollbacks.

## 6. Run the agent

```bash
aisemes agent --config agent.yaml --poll 2          # agent.token sits next to agent.yaml (0600)
```

The agent polls for challenges, answers them, watches the measured files
(inotify/FSEvents) and sends signed change events, so a modified file triggers
an attestation within about a second. Add an `mqtt:` block to `agent.yaml` to
publish events over the broker with mutual TLS.

**Launch gate.** Start managed services through the gate so that a modified
binary never runs:

```bash
aisemes launch --config agent.yaml --service busybox --executable bin/busybox -- --help
```

## 7. Daily operation (dashboard or API)

| Task | Dashboard | API |
|---|---|---|
| Inventory and status | Inventory / Nodes table (click a node for details) | `GET /api/v1/nodes`, `GET /api/v1/nodes/{id}/status` |
| Attest now | - | `POST /api/v1/challenges {"node_id": ...}` |
| Deep re-check | node details, "Deep re-attest" | `POST /api/v1/attestations/{id}/recheck` |
| Alerts | Open alerts panel, "Ack" | `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/ack` |
| Pending/final proposals | Consensus proposals, Finalised commitments | `GET /api/v1/proposals`, `GET /api/v1/ledger` |
| Release containment | node details, "Release containment" (after a fresh PASS) | `POST /api/v1/nodes/{id}/release` |
| Revoke a node key | - | `POST /api/v1/nodes/{id}/revoke-key` |
| Export results | - | `GET /api/v1/experiments/export?table=decisions&fmt=csv` |
| Audit log | Audit history, Audit chain | `GET /api/v1/audit`; offline: `aisemes audit-verify --data-dir var` |

**Containment.** When risk reaches *critical*, the node is marked contained, a
deep attestation is scheduled and an alert is raised. Containment can only be
released after a fresh PASS, and the release is attributed to the analyst in the
audit log.

### Reading a verdict

| Reason code | Meaning | Typical action |
|---|---|---|
| `HASH_MISMATCH:<artefact>` | A mandatory file differs from the manifest | Investigate; restore or re-image; push a new manifest only for authorised updates |
| `MISSING_ARTEFACT:<artefact>` | Mandatory file absent (or a symlink escapes the root) | As above |
| `OPTIONAL_DRIFT:<artefact>` (warning) | Optional file changed | Review |
| `UNLISTED_FILES:<n>` (warning) | Deep scan found files not in the manifest | Review; strict mode turns this into FAIL |
| `KEY_REVOKED`, `KEY_UNKNOWN`, `KEY_SUSPENDED`, `KEY_EXPIRED` | Evidence signed by a key that is not active | Check enrolment/rotation |
| `BAD_SIGNATURE` | Evidence altered in transit or forged | Check the network path; possible MITM |
| `REPLAY`, `STALE`, `UNKNOWN_CHALLENGE`, `CHALLENGE_MISMATCH` | Freshness violation | Possible replay attack or clock problem (NTP) |
| `LHV_INCONSISTENT`, `GHV_INCONSISTENT`, `NOT_MEASURED:<artefact>` | Agent's summary does not match its own measurements | Agent malfunction or tampering; re-image |
| `NO_RESPONSE` (INCONCLUSIVE) | Challenge expired unanswered | Node offline or agent stopped |
| `TELEMETRY_MISSING/STALE` (INCONCLUSIVE) | No recent host telemetry | Check the agent |
| `STATE_ADVANCED` (INCONCLUSIVE) | Another transition finalised first | Re-attest |

## 8. AI models (advisory)

```bash
aisemes train --data-dir var --dataset nbaiot --model Autoencoder --seed 0   # registers a candidate
```

A model is registered with its hash, dataset version and threshold. It has to be
**approved** and then **deployed** by an admin (`POST /api/v1/models/{id}/approve`,
then `/deploy?role=network` or `role=host`) before it scores telemetry.
Deployment re-checks the model hash. Each score returned by
`POST /api/v1/telemetry` includes the model id, the threshold and the top
feature contributions.

## 9. Configuration

All settings are environment variables with the prefix `AISEMES_`.

| Variable | Default | Meaning |
|---|---|---|
| `DATA_DIR` | `./var` | keys, SQLite DB, ledgers |
| `DB_URL` | SQLite in `DATA_DIR` | SQLAlchemy URL (PostgreSQL recommended) |
| `CHALLENGE_TTL_S` / `CLOCK_SKEW_S` | 30 / 5 | challenge validity and tolerated skew |
| `VALIDATORS` / `VOTE_TIMEOUT_S` | 4 / 5.0 | committee size (in-process) and vote timeout |
| `COMMIT_POLICY` | `on_change` | commit only state changes (`every` commits each attestation) |
| `BASE_INTERVAL_S` / `MIN_INTERVAL_S` / `MAX_INTERVAL_S` | 300 / 15 / 900 | scheduling bounds |
| `RISK_WEIGHTS` | `[0.30,0.35,0.20,0.15]` | A, F, N, H weights (sum 1) |
| `RISK_MEDIUM` / `RISK_HIGH` / `RISK_CRITICAL` | 0.35 / 0.60 / 0.85 | band thresholds |
| `RATE_PER_CLIENT` / `BURST_PER_CLIENT` | 50 / 100 | token bucket per valid token (otherwise per IP) |
| `MAX_BODY_BYTES` | 262144 | request size bound (HTTP 413 above) |
| `MQTT_HOST` | unset | enable the MQTT event subscriber |

With the default weights, network anomalies alone (`0.20 x N`) cannot leave the
*low* band. In our N-BaIoT evaluation a network weight of 0.85 gave the best
delay/cost trade-off; tune the weights on your own validation traffic before
relying on them.

## 10. Troubleshooting

* `401` on every call: the token is wrong or revoked. Create a new one with
  `aisemes token --data-dir var --name ops --role analyst`.
* `429`: rate limit. Agents get their own bucket per valid token; raise
  `AISEMES_RATE_PER_CLIENT` for very large fleets behind one token.
* `finality: pending`: fewer than a quorum of validators answered. Check
  `docker compose logs validator-N`. Safety is unaffected.
* `key file ... must not be readable by group/other`: run `chmod 600` on the key.
* `audit chain BROKEN at seq N`: the audit table was modified outside the
  application. Preserve the database for forensics.
