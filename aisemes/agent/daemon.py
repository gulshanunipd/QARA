"""Agent daemon: talks to the verifier REST API (pull model, works behind NAT).

Loop: poll pending challenges -> answer with signed evidence; watch manifest
artefacts and publish signed change events; periodic host telemetry.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path

import httpx

from ..crypto import SigningKey
from ..tlsutil import verify_param
from ..manifest import SignedManifest
from ..protocol import SignedChallenge, SignedEvent
from .measure import host_telemetry
from .prover import AgentError, ProverAgent
from .watcher import ArtefactWatcher

log = logging.getLogger("aisemes.agent")


class AgentDaemon:
    def __init__(self, server: str, token: str, node_id: str, key: SigningKey, root: str | Path,
                 admin_keys: dict[str, str], verifier_keys: dict[str, str], verify_tls: str | bool = True,
                 poll_s: float = 1.0, telemetry_s: float = 30.0, client: httpx.Client | None = None,
                 mqtt=None):
        self.http = client or httpx.Client(base_url=server, headers={"Authorization": f"Bearer {token}"},
                                           verify=verify_param(verify_tls), timeout=15)
        self.node_id = node_id
        self.mqtt = mqtt
        self.poll_s = poll_s
        self.telemetry_s = telemetry_s
        r = self.http.get(f"/api/v1/nodes/{node_id}/manifest")
        r.raise_for_status()
        manifest = SignedManifest.model_validate(r.json())
        self.agent = ProverAgent(node_id, key, root, manifest, admin_keys, verifier_keys, publish=self._publish)
        self.watcher = ArtefactWatcher(root, manifest.body, self._on_change)
        self._stop = threading.Event()
        self.answered = 0

    def _publish(self, ev: SignedEvent) -> None:
        if self.mqtt is not None:  # authenticated pub-sub path (mTLS broker + signed payload)
            from ..pubsub import TOPIC_EVENTS
            self.mqtt.publish(self.node_id, TOPIC_EVENTS.format(node_id=self.node_id), ev.model_dump_json().encode())
            return
        r = self.http.post("/api/v1/events", content=ev.model_dump_json(),
                           headers={"Content-Type": "application/json"})
        if r.status_code != 200:
            log.warning("event rejected: %s %s", r.status_code, r.text)

    def _on_change(self, kind: str, detail: dict) -> None:
        log.info("artefact %s: %s", kind, detail.get("path"))
        self.agent.emit(kind if kind != "file_restored" else "file_restored", detail)

    def refresh_manifest(self) -> None:
        r = self.http.get(f"/api/v1/nodes/{self.node_id}/manifest")
        if r.status_code == 200:
            m = SignedManifest.model_validate(r.json())
            if m.body.version > self.agent.manifest.body.version:
                self.agent.install_manifest(m)
                self.watcher.stop()
                self.watcher = ArtefactWatcher(self.agent.root, m.body, self._on_change)
                self.watcher.start()

    def poll_once(self) -> int:
        r = self.http.get(f"/api/v1/agents/{self.node_id}/challenges")
        r.raise_for_status()
        n = 0
        for c in r.json():
            ch = SignedChallenge.model_validate(c)
            if ch.body.manifest_version != self.agent.manifest.body.version:
                self.refresh_manifest()
            try:
                ev = self.agent.answer(ch)
            except AgentError as e:
                log.warning("challenge refused: %s", e)
                continue
            rr = self.http.post("/api/v1/evidence", content=ev.model_dump_json(),
                                headers={"Content-Type": "application/json"})
            if rr.status_code == 200:
                d = rr.json()
                log.info("attestation %s %s", d["status"], ",".join(d["reason_codes"][:3]))
            n += 1
        self.answered += n
        return n

    def send_telemetry(self) -> None:
        t = host_telemetry()
        feats = {k: float(v) for k, v in t.values.items()}
        self.http.post("/api/v1/telemetry", json={"node_id": self.node_id, "kind": "host", "ts": t.ts_ms / 1000,
                                                  "features": feats})

    def run(self) -> None:
        self.watcher.start()
        last_tel = 0.0
        try:
            while not self._stop.is_set():
                try:
                    self.poll_once()
                    if time.time() - last_tel > self.telemetry_s:
                        self.send_telemetry()
                        last_tel = time.time()
                except httpx.HTTPError as e:
                    log.warning("verifier unreachable: %s", e)
                self._stop.wait(self.poll_s)
        finally:
            self.watcher.stop()

    def stop(self) -> None:
        self._stop.set()
