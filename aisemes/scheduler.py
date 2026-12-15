"""Risk-adaptive attestation scheduler (FR-18, FR-20, SRS 14.4, AT-08).

Band -> action (all intervals clamped to the administrator bounds):

  low       routine interval (base)                      never skips mandatory checks
  medium    interval shortened to base / medium_factor
  high      immediate standard attestation, then min interval
  critical  immediate DEEP attestation + preconfigured containment + analyst alert

Event-driven triggers (authenticated file-change events, failed source
authentication) schedule an immediate attestation regardless of risk.
The scheduler only decides *when* and *how deep* to attest; it can never mark
a node as passing (INV-4).
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field

from .ai.risk import RiskEngine


@dataclass
class ScheduleDecision:
    node_id: str
    at: float
    depth: str
    reason: str
    band: str
    risk: float


@dataclass
class SchedulerBounds:
    base_interval_s: float = 300.0
    min_interval_s: float = 15.0
    max_interval_s: float = 900.0
    medium_factor: float = 4.0

    def __post_init__(self):
        if not 0 < self.min_interval_s <= self.base_interval_s <= self.max_interval_s:
            raise ValueError("require 0 < min <= base <= max")
        if self.medium_factor < 1:
            raise ValueError("medium_factor must be >= 1")


@dataclass(order=True)
class _Item:
    at: float
    seq: int
    node_id: str = field(compare=False)
    depth: str = field(compare=False)
    reason: str = field(compare=False)


class AdaptiveScheduler:
    def __init__(self, risk: RiskEngine, bounds: SchedulerBounds | None = None, adaptive: bool = True,
                 event_driven: bool = True):
        self.risk = risk
        self.b = bounds or SchedulerBounds()
        self.adaptive = adaptive
        self.event_driven = event_driven
        self._heap: list[_Item] = []
        self._next: dict[str, _Item] = {}
        self._seq = 0
        self.containment: set[str] = set()
        self.alerts: list[tuple[float, str, str, float]] = []
        # escalation state: risk-triggered attestations fire on a band *increase*
        # and at most once per min_interval, so sustained (possibly attacker-induced)
        # anomalous telemetry cannot force continuous attestation (cost/DoS bound)
        self._band: dict[str, int] = {}
        self._last_trigger: dict[str, float] = {}

    def _push(self, node_id: str, at: float, depth: str, reason: str) -> None:
        cur = self._next.get(node_id)
        if cur is not None and cur.at <= at and not (depth == "deep" and cur.depth != "deep"):
            return  # an earlier (or equally deep) attestation is already planned
        self._seq += 1
        it = _Item(at, self._seq, node_id, depth, reason)
        self._next[node_id] = it
        heapq.heappush(self._heap, it)

    def register(self, node_id: str, t: float, offset: float = 0.0) -> None:
        self._push(node_id, t + offset, "standard", "initial")

    def interval_for(self, band: str) -> float:
        if not self.adaptive:
            return self.b.base_interval_s
        if band == "low":
            iv = self.b.base_interval_s
        elif band == "medium":
            iv = self.b.base_interval_s / self.b.medium_factor
        else:
            iv = self.b.min_interval_s
        return min(self.b.max_interval_s, max(self.b.min_interval_s, iv))

    def on_attested(self, node_id: str, t: float, status: str, reasons: list[str] | None = None) -> None:
        """Called after each verdict: record it and plan the next routine attestation."""
        self.risk.observe_verdict(node_id, status, t, reasons)
        r = self.risk.score(node_id, t)
        self._next.pop(node_id, None)
        self._push(node_id, t + self.interval_for(self.risk.band(r)), "standard", "routine")

    def on_risk_update(self, node_id: str, t: float) -> ScheduleDecision | None:
        """Re-evaluate risk after new telemetry; may pull the next attestation forward.

        high/critical trigger an immediate attestation only when the band rises above
        the previously observed band and no risk-triggered attestation fired within
        min_interval; while the band persists, on_attested keeps the min-interval cadence."""
        if not self.adaptive:
            return None
        r = self.risk.score(node_id, t)
        band = self.risk.band(r)
        rank = self.risk.BANDS.index(band)
        prev = self._band.get(node_id, 0)
        self._band[node_id] = rank
        rising = rank > prev
        cooled = t - self._last_trigger.get(node_id, float("-inf")) >= self.b.min_interval_s
        if band == "critical":
            if node_id not in self.containment:
                self.containment.add(node_id)
                self.alerts.append((t, node_id, "critical", r))
            if rising and cooled:
                self._last_trigger[node_id] = t
                self._push(node_id, t, "deep", "risk_critical")
                return ScheduleDecision(node_id, t, "deep", "risk_critical", band, r)
            return None
        if band == "high":
            if rising and cooled:
                self.alerts.append((t, node_id, "high", r))
                self._last_trigger[node_id] = t
                self._push(node_id, t, "standard", "risk_high")
                return ScheduleDecision(node_id, t, "standard", "risk_high", band, r)
            return None
        if band == "medium":
            cur = self._next.get(node_id)
            target = t + self.interval_for("medium")
            if cur is None or cur.at > target:
                self._push(node_id, target, "standard", "risk_medium")
        return None

    def on_event(self, node_id: str, t: float, kind: str, criticality: str = "mandatory") -> None:
        if kind in ("file_changed", "file_deleted", "file_created"):
            self.risk.observe_file_event(node_id, criticality)
        if self.event_driven:
            self._push(node_id, t, "standard", f"event:{kind}")

    def release_containment(self, node_id: str, analyst: str) -> None:
        """Containment is reversible only by an analyst after a fresh PASS."""
        self.containment.discard(node_id)

    def due(self, t: float) -> list[ScheduleDecision]:
        out = []
        while self._heap and self._heap[0].at <= t:
            it = heapq.heappop(self._heap)
            if self._next.get(it.node_id) is not it:
                continue  # superseded entry
            del self._next[it.node_id]
            r = self.risk.score(it.node_id, t)
            out.append(ScheduleDecision(it.node_id, it.at, it.depth, it.reason, self.risk.band(r), r))
        return out

    def next_time(self) -> float | None:
        while self._heap and self._next.get(self._heap[0].node_id) is not self._heap[0]:
            heapq.heappop(self._heap)
        return self._heap[0].at if self._heap else None

    def planned(self, node_id: str) -> tuple[float, str] | None:
        it = self._next.get(node_id)
        return (it.at, it.depth) if it else None
