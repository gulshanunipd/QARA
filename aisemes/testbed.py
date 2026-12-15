"""In-process deployment builder used by the test-suite, experiments and the demo.

It wires the same production classes (Verifier, Validator, Coordinator,
ProverAgent) together on one host; only the transport differs from the Docker
Compose profile (direct calls instead of HTTPS/MQTT).
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path

from .agent.prover import ProverAgent
from .config import Settings
from .consensus.coordinator import Coordinator, LocalTransport
from .consensus.validator import ByzantineValidator, Trust, Validator
from .crypto import SigningKey
from .db import Database
from .manifest import SignedManifest, build_manifest
from .verifier import Verifier


@dataclass
class Testbed:
    settings: Settings
    db: Database
    admin: SigningKey
    vkey: SigningKey
    verifier: Verifier
    validators: list[Validator]
    trust: Trust
    agents: dict[str, ProverAgent] = field(default_factory=dict)
    roots: dict[str, Path] = field(default_factory=dict)

    @property
    def admin_pub(self) -> dict[str, str]:
        return {self.admin.key_id: self.admin.public_b64}

    @property
    def verifier_pub(self) -> dict[str, str]:
        return {self.vkey.key_id: self.vkey.public_b64}

    def add_node(self, node_id: str, source_root: Path, services: dict[str, list[str]], workdir: Path,
                 copy: bool = True, telemetry_fn="default", criticality=None) -> ProverAgent:
        root = workdir / node_id
        if copy:
            if root.exists():
                shutil.rmtree(root)
            root.mkdir(parents=True)
            for paths in services.values():
                for rel in paths:
                    dst = root / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source_root / rel, dst)
        else:
            root = source_root
        nkey = SigningKey.generate()
        self.verifier.registry.enrol_node(node_id, nkey.public_b64, owner="testbed", platform="sim")
        sm: SignedManifest = build_manifest(node_id, root, services, self.admin, criticality=criticality)
        self.verifier.store_manifest(sm)
        kw = {}
        if telemetry_fn != "default":
            kw["telemetry_fn"] = telemetry_fn
        agent = ProverAgent(node_id, nkey, root, sm, self.admin_pub, self.verifier_pub, **kw)
        self.agents[node_id] = agent
        self.roots[node_id] = root
        return agent

    def attest(self, node_id: str, depth: str = "standard", finalise: bool = True):
        ch = self.verifier.issue_challenge(node_id, depth=depth)
        ev = self.agents[node_id].answer(ch)
        return self.verifier.submit_evidence(ev, finalise=finalise)


def build_testbed(data_dir: Path, n_validators: int = 4, byzantine: dict[int, str] | None = None,
                  db_url: str | None = None, ledger_dir: Path | None = None, **settings_kw) -> Testbed:
    data_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(data_dir=data_dir, db_url=db_url or f"sqlite:///{data_dir / 'aisemes.db'}",
                        validators=n_validators, **settings_kw)
    db = Database(settings.resolved_db_url)
    admin = SigningKey.generate()
    vkey = SigningKey.generate()
    vkeys = {f"validator-{i}": SigningKey.generate() for i in range(n_validators)}
    trust = Trust({admin.key_id: admin.public_b64}, {vkey.key_id: vkey.public_b64},
                  {vid: (k.key_id, k.public_b64) for vid, k in vkeys.items()})
    byzantine = byzantine or {}
    vals: list[Validator] = []
    for i, (vid, k) in enumerate(vkeys.items()):
        lp = (ledger_dir / f"{vid}.jsonl") if ledger_dir else None
        if i in byzantine:
            vals.append(ByzantineValidator(vid, k, trust, ledger_path=lp, behaviour=byzantine[i]))
        else:
            vals.append(Validator(vid, k, trust, ledger_path=lp))
    coord = Coordinator(LocalTransport(vals), trust, vote_timeout_s=settings.vote_timeout_s)
    ver = Verifier(db, settings, vkey, {admin.key_id: admin.public_b64}, admin_key=admin, coordinator=coord)
    for vid, k in vkeys.items():
        ver.registry.register_key(vid, "validator", k.public_b64, actor="system")
    ver.registry.register_key("baseline-authority", "admin", admin.public_b64, actor="system")
    return Testbed(settings, db, admin, vkey, ver, vals, trust)
