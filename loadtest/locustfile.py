"""Locust load test of the verifier API (NFR-01 performance, NFR-05 availability).

Each simulated user is one prover agent: it enrols itself (admin token), pushes
a manifest for the real Alpine rootfs subset, then loops challenge -> measure
-> sign -> submit evidence over HTTPS. A separate 'Flooder' user class sends
unauthenticated garbage to exercise the per-client rate limiter (HTTP 429).

  AISEMES_ADMIN_TOKEN=... AISEMES_CA=deploy/certs/ca.crt \
  locust -f loadtest/locustfile.py --headless -u 50 -r 10 -t 60s -H https://localhost:8443
"""

import itertools
import os
import uuid
from pathlib import Path

from locust import HttpUser, between, task

from aisemes.agent.prover import ProverAgent
from aisemes.artefacts import ALPINE_ROOT
from aisemes.crypto import SigningKey, hash_file
from aisemes.manifest import SignedManifest
from aisemes.protocol import SignedChallenge

ADMIN = os.environ.get("AISEMES_ADMIN_TOKEN", "")
CA = os.environ.get("AISEMES_CA")
FILES = {"config": ["etc/passwd", "etc/group", "etc/hostname", "etc/profile"],
         "busybox": ["bin/busybox"], "libc": ["lib/ld-musl-x86_64.so.1"]}
_ids = itertools.count()


class Agent(HttpUser):
    wait_time = between(0.5, 1.5)
    weight = 10

    def on_start(self):
        self.client.verify = CA or True
        self.node = f"load-{os.getpid()}-{next(_ids)}-{uuid.uuid4().hex[:6]}"
        self.key = SigningKey.generate()
        adm = {"Authorization": f"Bearer {ADMIN}"}
        r = self.client.post("/api/v1/nodes", headers=adm, name="enrol",
                             json={"node_id": self.node, "public_key": self.key.public_b64, "owner": "load",
                                   "platform": "alpine"}).json()
        arts = [{"path": p, "service_id": s, "expected_hash": hash_file(ALPINE_ROOT / p)}
                for s, ps in FILES.items() for p in ps]
        sm = SignedManifest.model_validate(self.client.post("/api/v1/manifests", headers=adm, name="manifest",
                                                            json={"node_id": self.node, "version": 1,
                                                                  "artefacts": arts}).json())
        self.agent = ProverAgent(self.node, self.key, ALPINE_ROOT, sm,
                                 {r["baseline_authority"]["key_id"]: r["baseline_authority"]["public_key"]},
                                 {r["verifier"]["key_id"]: r["verifier"]["public_key"]})
        self.adm = adm
        self.tok = {"Authorization": f"Bearer {r['agent_token']}"}

    @task
    def attest(self):
        ch = self.client.post("/api/v1/challenges", headers=self.adm, name="challenge",
                              json={"node_id": self.node}).json()
        ev = self.agent.answer(SignedChallenge.model_validate(ch))
        with self.client.post("/api/v1/evidence", headers={**self.tok, "Content-Type": "application/json"},
                              name="evidence", data=ev.model_dump_json(), catch_response=True) as resp:
            if resp.status_code != 200 or resp.json().get("status") != "PASS":
                resp.failure(f"{resp.status_code} {resp.text[:200]}")


class Flooder(HttpUser):
    """Unauthenticated client hammering the API: must receive 401/429, never 5xx."""
    wait_time = between(0, 0.01)
    weight = 1

    def on_start(self):
        self.client.verify = CA or True

    @task
    def flood(self):
        with self.client.post("/api/v1/evidence", name="flood", json={"x": 1}, catch_response=True) as r:
            if r.status_code in (401, 422, 429):
                r.success()
            else:
                r.failure(str(r.status_code))
