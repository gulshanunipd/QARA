"""Model governance (FR-24, SRS 10.5): versioned, hashed, approved models.

A model can be used for scoring only after an authenticated administrator
approves it; the stored artefact is re-hashed at load time and refused if it
does not match the registered hash (protects against silent model swaps).
Approval, deployment and retirement are audited.
"""

from __future__ import annotations

import pickle
import time
from pathlib import Path

from sqlalchemy import select

from ..audit import AuditLog
from ..crypto import sha256_hex
from ..db import Database, ModelRecord
from .models import Detector


class GovernanceError(Exception):
    pass


class ModelRegistry:
    def __init__(self, db: Database, audit: AuditLog, store_dir: str | Path):
        self.db = db
        self.audit = audit
        self.dir = Path(store_dir)
        self.dir.mkdir(parents=True, exist_ok=True)

    def register(self, det: Detector, version: str, dataset_version: str, actor: str = "evaluator",
                 calibrator=None) -> str:
        blob = pickle.dumps({"detector": det, "calibrator": calibrator}, protocol=pickle.HIGHEST_PROTOCOL)
        h = sha256_hex(blob)
        model_id = f"{det.name}-{version}-{h[:12]}"
        (self.dir / f"{model_id}.pkl").write_bytes(blob)
        with self.db.session() as s:
            if s.get(ModelRecord, model_id) is None:
                s.add(ModelRecord(model_id=model_id, version=version, model_hash=h, dataset_version=dataset_version,
                                  features=list(det.features), threshold=float(det.threshold),
                                  params={**det.params, "target_fpr": repr(det.target_fpr)}, seed=det.seed))
        self.audit.append(actor, "model.register", model_id, {"hash": h, "dataset": dataset_version})
        return model_id

    def approve(self, model_id: str, actor: str) -> None:
        with self.db.session() as s:
            m = s.get(ModelRecord, model_id)
            if m is None:
                raise GovernanceError("unknown model")
            m.status, m.approved_by, m.approved_at = "approved", actor, time.time()
        self.audit.append(actor, "model.approve", model_id, {})

    def deploy(self, model_id: str, actor: str, role: str = "network") -> None:
        with self.db.session() as s:
            m = s.get(ModelRecord, model_id)
            if m is None or m.status not in ("approved", "deployed"):
                raise GovernanceError("model must be approved before deployment")
            for other in s.execute(select(ModelRecord).where(ModelRecord.status == "deployed")).scalars():
                if other.params.get("role") == role and other.model_id != model_id:
                    other.status = "retired"
            m.status = "deployed"
            m.params = {**m.params, "role": role}
        self.audit.append(actor, "model.deploy", model_id, {"role": role})

    def load(self, model_id: str):
        with self.db.session() as s:
            m = s.get(ModelRecord, model_id)
        if m is None:
            raise GovernanceError("unknown model")
        if m.status not in ("approved", "deployed"):
            raise GovernanceError("model not approved")
        blob = (self.dir / f"{model_id}.pkl").read_bytes()
        if sha256_hex(blob) != m.model_hash:
            raise GovernanceError("model artefact hash mismatch")
        obj = pickle.loads(blob)  # noqa: S301 - integrity verified against the registered hash above
        return obj["detector"], obj["calibrator"]

    def deployed(self, role: str) -> str | None:
        with self.db.session() as s:
            for m in s.execute(select(ModelRecord).where(ModelRecord.status == "deployed")).scalars():
                if m.params.get("role") == role:
                    return m.model_id
        return None

    def list(self) -> list[ModelRecord]:
        with self.db.session() as s:
            return list(s.execute(select(ModelRecord).order_by(ModelRecord.created_at.desc())).scalars())
