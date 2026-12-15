"""Risk score and risk bands (SRS 10.4, FR-17, FR-18).

R = w1*A + w2*F + w3*N + w4*H,  with A, F, N, H in [0, 1] and sum(w) = 1.

* A - host anomaly, N - network anomaly: detector scores mapped to [0, 1]
  by a percentile calibrator fitted on benign validation scores;
* F - file / manifest deviation severity (watcher events, last verdict);
* H - attestation-history risk.

Cryptographic failures are NOT risk inputs: they are hard policy failures
handled by the deterministic verdict. The risk only drives scheduling and alert
priority (FR-19).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

import numpy as np


class PercentileCalibrator:
    """Maps a raw anomaly score to [0, 1]: 0 below the ``lo`` benign quantile,
    1 above the ``hi`` benign quantile, piecewise-linear in the empirical
    benign CDF in between."""

    def __init__(self, lo: float = 0.90, hi: float = 0.999):
        if not 0 < lo < hi < 1:
            raise ValueError("need 0 < lo < hi < 1")
        self.lo, self.hi = lo, hi
        self.qs: np.ndarray | None = None

    def fit(self, benign_scores: np.ndarray) -> "PercentileCalibrator":
        self.grid = np.linspace(self.lo, self.hi, 101)
        self.qs = np.quantile(np.asarray(benign_scores, dtype=np.float64), self.grid)
        self.qs = np.maximum.accumulate(self.qs)
        return self

    def __call__(self, s) -> np.ndarray:
        assert self.qs is not None, "calibrator not fitted"
        s = np.asarray(s, dtype=np.float64)
        # position of s on the benign-quantile grid, mapped to [0, 1]
        u = np.interp(s, self.qs, np.linspace(0, 1, len(self.qs)), left=0.0, right=1.0)
        return np.clip(u, 0.0, 1.0)


FILE_SEVERITY = {"mandatory": 1.0, "optional": 0.4, "unlisted": 0.3, "restored": 0.0}


@dataclass
class NodeRiskState:
    a: float = 0.0
    n: float = 0.0
    f: float = 0.0
    fails: list[float] = field(default_factory=list)        # timestamps of FAIL verdicts
    inconclusive: list[float] = field(default_factory=list)
    auth_errors: list[float] = field(default_factory=list)  # bad signatures / replays / nonce errors
    last_pass: float | None = None


class RiskEngine:
    BANDS = ("low", "medium", "high", "critical")

    def __init__(self, weights=(0.30, 0.35, 0.20, 0.15), medium=0.35, high=0.60, critical=0.85,
                 history_window_s: float = 3600.0, ewma: float = 0.5):
        if abs(sum(weights) - 1) > 1e-6 or min(weights) < 0:
            raise ValueError("weights must be non-negative and sum to 1")
        if not 0 < medium < high < critical <= 1:
            raise ValueError("thresholds must increase")
        self.w = tuple(float(x) for x in weights)
        self.th = (medium, high, critical)
        self.window = history_window_s
        self.alpha = ewma
        self.nodes: dict[str, NodeRiskState] = {}

    def state(self, node_id: str) -> NodeRiskState:
        return self.nodes.setdefault(node_id, NodeRiskState())

    # ------------------------------------------------------------- inputs
    def observe_host(self, node_id: str, a: float) -> None:
        st = self.state(node_id)
        st.a = self.alpha * float(a) + (1 - self.alpha) * st.a

    def observe_network(self, node_id: str, n: float) -> None:
        st = self.state(node_id)
        st.n = self.alpha * float(n) + (1 - self.alpha) * st.n

    def observe_file_event(self, node_id: str, criticality: str) -> None:
        st = self.state(node_id)
        st.f = max(st.f, FILE_SEVERITY.get(criticality, 0.3))

    def observe_verdict(self, node_id: str, status: str, t: float, reasons: list[str] | None = None) -> None:
        st = self.state(node_id)
        reasons = reasons or []
        if status == "PASS":
            st.last_pass = t
            st.f = 0.0  # the deviation was re-measured and found authorised
        elif status == "FAIL":
            st.fails.append(t)
            st.f = 1.0
            if any(r in ("BAD_SIGNATURE", "REPLAY", "STALE", "CHALLENGE_MISMATCH") for r in reasons):
                st.auth_errors.append(t)
        else:
            st.inconclusive.append(t)

    def observe_auth_failure(self, node_id: str, t: float) -> None:
        """Bad signature / replayed event / nonce error: feeds H only."""
        self.state(node_id).auth_errors.append(t)

    # ------------------------------------------------------------- output
    def history_risk(self, node_id: str, t: float) -> float:
        st = self.state(node_id)
        lo = t - self.window
        st.fails = [x for x in st.fails if x >= lo]
        st.inconclusive = [x for x in st.inconclusive if x >= lo]
        st.auth_errors = [x for x in st.auth_errors if x >= lo]
        k = len(st.fails) + 0.5 * len(st.inconclusive) + 0.5 * len(st.auth_errors)
        return 1.0 - math.exp(-k)

    def components(self, node_id: str, t: float) -> tuple[float, float, float, float]:
        st = self.state(node_id)
        return st.a, st.f, st.n, self.history_risk(node_id, t)

    def score(self, node_id: str, t: float) -> float:
        a, f, n, h = self.components(node_id, t)
        return float(np.clip(self.w[0] * a + self.w[1] * f + self.w[2] * n + self.w[3] * h, 0.0, 1.0))

    def band(self, r: float) -> str:
        m, h, c = self.th
        if r >= c:
            return "critical"
        if r >= h:
            return "high"
        if r >= m:
            return "medium"
        return "low"
