"""Admission control primitives (SRS 12.3 DoS controls, AV-1, NFR-12)."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict


class TokenBucket:
    def __init__(self, rate: float, burst: int, clock=time.monotonic):
        if rate <= 0 or burst <= 0:
            raise ValueError("rate and burst must be positive")
        self.rate = float(rate)
        self.burst = float(burst)
        self.tokens = float(burst)
        self.clock = clock
        self.t = clock()
        self._lock = threading.Lock()

    def allow(self, cost: float = 1.0) -> bool:
        with self._lock:
            now = self.clock()
            self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
            self.t = now
            if self.tokens >= cost:
                self.tokens -= cost
                return True
            return False


class KeyedRateLimiter:
    """One token bucket per client, with a bounded number of tracked clients
    (LRU eviction) so that the limiter itself cannot be exhausted."""

    def __init__(self, rate: float, burst: int, max_clients: int = 100_000, clock=time.monotonic):
        self.rate, self.burst, self.max_clients, self.clock = rate, burst, max_clients, clock
        self._b: OrderedDict[str, TokenBucket] = OrderedDict()
        self._lock = threading.Lock()
        self.rejected = 0
        self.accepted = 0

    def allow(self, key: str, cost: float = 1.0) -> bool:
        with self._lock:
            b = self._b.get(key)
            if b is None:
                b = TokenBucket(self.rate, self.burst, self.clock)
                self._b[key] = b
                if len(self._b) > self.max_clients:
                    self._b.popitem(last=False)
            else:
                self._b.move_to_end(key)
        ok = b.allow(cost)
        with self._lock:
            if ok:
                self.accepted += 1
            else:
                self.rejected += 1
        return ok
