"""Server runtime: key material, service wiring and the scheduling loop."""

from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select

from .ai.governance import ModelRegistry
from .ai.risk import RiskEngine
from .analytics import AnalyticsService
from .audit import AuditLog
from .config import Settings
from .consensus.coordinator import Coordinator, HttpTransport, LocalTransport
from .consensus.validator import Trust, Validator
from .crypto import SigningKey, sha256_hex
from .db import ApiToken, Database, Node
from .scheduler import AdaptiveScheduler, SchedulerBounds
from .verifier import Verifier, VerifierError

log = logging.getLogger("aisemes.runtime")
ROLES = ("admin", "analyst", "evaluator", "auditor", "agent", "validator", "verifier")


def load_or_create_key(path: Path) -> SigningKey:
    if path.exists():
        return SigningKey.load(path)
    k = SigningKey.generate()
    k.save(path)
    return k


def create_token(db: Database, audit: AuditLog, name: str, role: str, subject: str | None = None,
                 actor: str = "system") -> str:
    if role not in ROLES:
        raise ValueError("unknown role")
    tok = "ais_" + secrets.token_urlsafe(32)
    with db.session() as s:
        s.add(ApiToken(token_hash=sha256_hex(tok.encode()), name=name, role=role, subject=subject))
    audit.append(actor, "token.create", name, {"role": role, "subject": subject})
    return tok


def lookup_token(db: Database, tok: str) -> ApiToken | None:
    with db.session() as s:
        t = s.get(ApiToken, sha256_hex(tok.encode()))
    return None if t is None or t.revoked else t


@dataclass
class Context:
    settings: Settings
    db: Database
    admin: SigningKey
    vkey: SigningKey
    verifier: Verifier
    risk: RiskEngine
    scheduler: AdaptiveScheduler
    models: ModelRegistry
    analytics: AnalyticsService
    trust: Trust
    local_validators: list[Validator] = field(default_factory=list)
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None

    # ------------------------------------------------------------- loop
    def tick(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        issued = []
        for r in self.verifier.expire_challenges():
            self.scheduler.on_attested(r.node_id, now, r.status, r.reason_codes)
        for d in self.scheduler.due(now):
            node = self.verifier.registry.get_node(d.node_id)
            if node is None or node.status == "revoked":
                continue
            try:
                ch = self.verifier.issue_challenge(d.node_id, depth=d.depth, actor="scheduler")
                issued.append(ch.body.challenge_id)
            except VerifierError as e:
                log.warning("cannot challenge %s: %s", d.node_id, e)
                self.scheduler.on_attested(d.node_id, now, "INCONCLUSIVE", ["NO_MANIFEST"])
            if d.band == "critical" and node.status == "active":
                self.verifier.registry.set_node_status(d.node_id, "quarantined", actor="policy",
                                                       reason=f"risk {d.risk:.2f} critical")
                self.verifier.raise_alert(d.node_id, "risk", "critical", d.risk, {"action": "quarantine"})
        with self.db.session() as s:
            for n in s.execute(select(Node)).scalars():
                p = self.scheduler.planned(n.node_id)
                n.next_attestation_at = p[0] if p else None
        return issued

    def on_event(self, ev) -> tuple[bool, str]:
        """Shared handler for events arriving over HTTPS or MQTT (FR-11, SRS 14.4)."""
        ok, why = self.verifier.handle_event(ev)
        now = time.time()
        if not ok:
            self.risk.observe_auth_failure(ev.body.node_id, now)
            self.scheduler.on_event(ev.body.node_id, now, "auth_failure")
            return ok, why
        self.scheduler.on_event(ev.body.node_id, now, ev.body.kind, ev.body.detail.get("criticality", "mandatory"))
        return ok, why

    def attach_mqtt(self, broker) -> None:
        from .pubsub import event_subscriber
        event_subscriber(broker, self.on_event,
                         on_error=lambda topic, e: log.warning("dropped malformed event on %s: %s", topic, e))

    def start(self, period_s: float = 1.0) -> None:
        for n in self.verifier.registry.list_nodes():
            if self.scheduler.planned(n.node_id) is None:
                self.scheduler.register(n.node_id, time.time(), offset=1.0)

        def run():
            while not self._stop.wait(period_s):
                try:
                    self.tick()
                except Exception:  # pragma: no cover - keep the loop alive, log the failure
                    log.exception("scheduler tick failed")
        self._thread = threading.Thread(target=run, daemon=True, name="aisemes-scheduler")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)


def build_context(settings: Settings, validator_endpoints: dict[str, str] | None = None,
                  validator_token: str | None = None, verify_tls: str | bool = True) -> Context:
    """Create (or reopen) a deployment under settings.data_dir.

    Without ``validator_endpoints`` the validators run in-process with their
    ledgers under data_dir/ledgers (single-host profile)."""
    d = settings.data_dir
    d.mkdir(parents=True, exist_ok=True)
    (d / "keys").mkdir(exist_ok=True, mode=0o700)
    db = Database(settings.resolved_db_url)
    admin = load_or_create_key(d / "keys" / "baseline-authority.key")
    vkey = load_or_create_key(d / "keys" / "verifier.key")
    local: list[Validator] = []
    if validator_endpoints:
        vpub = json.loads((d / "validators.json").read_text())
        trust = Trust({admin.key_id: admin.public_b64}, {vkey.key_id: vkey.public_b64},
                      {vid: (v["key_id"], v["public_key"]) for vid, v in vpub.items()})
        transport = HttpTransport(validator_endpoints, token=validator_token, verify_tls=verify_tls)
    else:
        vkeys = {f"validator-{i}": load_or_create_key(d / "keys" / f"validator-{i}.key")
                 for i in range(settings.validators)}
        trust = Trust({admin.key_id: admin.public_b64}, {vkey.key_id: vkey.public_b64},
                      {vid: (k.key_id, k.public_b64) for vid, k in vkeys.items()})
        local = [Validator(vid, k, trust, ledger_path=d / "ledgers" / f"{vid}.jsonl") for vid, k in vkeys.items()]
        transport = LocalTransport(local)
    coord = Coordinator(transport, trust, vote_timeout_s=settings.vote_timeout_s)
    ver = Verifier(db, settings, vkey, {admin.key_id: admin.public_b64}, admin_key=admin, coordinator=coord)
    ver.registry.register_key("baseline-authority", "admin", admin.public_b64, actor="system")
    risk = RiskEngine(settings.risk_weights, settings.risk_medium, settings.risk_high, settings.risk_critical)
    sched = AdaptiveScheduler(risk, SchedulerBounds(settings.base_interval_s, settings.min_interval_s,
                                                    settings.max_interval_s))
    models = ModelRegistry(db, ver.audit, d / "models")
    analytics = AnalyticsService(db, models, risk)
    return Context(settings, db, admin, vkey, ver, risk, sched, models, analytics, trust, local)
