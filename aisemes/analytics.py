"""AI analytics service (FR-16, FR-17): validates telemetry, scores it with the
deployed models and feeds the risk engine. Advisory only (SRS 10.1)."""

from __future__ import annotations

import time
from dataclasses import dataclass

import numpy as np

from .ai.governance import ModelRegistry
from .ai.risk import RiskEngine
from .db import Database, Node, TelemetryRecord


class TelemetryRejected(ValueError):
    pass


@dataclass
class Score:
    node_id: str
    kind: str
    raw: float
    calibrated: float
    model_id: str
    threshold: float
    anomalous: bool
    explanation: list[tuple[str, float]]
    feature_ts: float


class AnalyticsService:
    def __init__(self, db: Database, models: ModelRegistry, risk: RiskEngine, max_age_s: float = 300.0):
        self.db = db
        self.models = models
        self.risk = risk
        self.max_age_s = max_age_s
        self._cache: dict[str, tuple] = {}

    def _model(self, role: str):
        mid = self.models.deployed(role)
        if mid is None:
            return None
        if mid not in self._cache:
            self._cache = {k: v for k, v in self._cache.items() if k == mid}
            self._cache[mid] = self.models.load(mid)
        return mid, *self._cache[mid]

    def validate(self, features: dict[str, float], expected: list[str], ts: float) -> np.ndarray:
        """Schema, range and timestamp validation (SRS 10.5 last bullet)."""
        missing = [f for f in expected if f not in features]
        if missing:
            raise TelemetryRejected(f"missing features: {missing[:5]}")
        extra = set(features) - set(expected)
        if extra:
            raise TelemetryRejected(f"unexpected features: {sorted(extra)[:5]}")
        x = np.array([features[f] for f in expected], dtype=np.float64)
        if not np.all(np.isfinite(x)):
            raise TelemetryRejected("non-finite feature values")
        if np.any(np.abs(x) > 1e15):
            raise TelemetryRejected("feature value out of range")
        now = time.time()
        if ts > now + 30 or now - ts > self.max_age_s:
            raise TelemetryRejected("telemetry timestamp outside freshness window")
        return x

    def score(self, node_id: str, kind: str, features: dict[str, float], ts: float) -> Score | None:
        m = self._model(kind)
        if m is None:
            return None
        mid, det, cal = m
        x = self.validate(features, det.features, ts)
        raw = float(det.score(x.reshape(1, -1))[0])
        c = float(cal(raw)) if cal is not None else float(raw > det.threshold)
        if kind == "host":
            self.risk.observe_host(node_id, c)
        else:
            self.risk.observe_network(node_id, c)
        r = self.risk.score(node_id, time.time())
        with self.db.session() as s:
            s.add(TelemetryRecord(node_id=node_id, ts=ts, kind=kind, features={"n": len(features)}, anomaly=c))
            n = s.get(Node, node_id)
            if n is not None:
                n.risk_score, n.risk_band = r, self.risk.band(r)
        return Score(node_id, kind, raw, c, mid, det.threshold, raw > det.threshold, det.explain(x, 5), ts)
