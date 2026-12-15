"""Append-only, hash-chained audit history (FR-15, NFR-11, AT-12).

entry_hash_i = H(Canonical({seq, ts, actor, action, subject, detail, prev_hash}))
prev_hash_i  = entry_hash_{i-1}

Any in-place edit or deletion of a past row breaks the chain and is reported by
:meth:`AuditLog.verify_chain`. Writers are serialised with a process lock; in a
multi-process deployment the unique primary key on ``seq`` makes a concurrent
duplicate append fail instead of forking the chain.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from sqlalchemy import select

from .crypto import digest
from .db import AuditEntry, Database

GENESIS = "0" * 64


def _jsonable(detail: dict) -> dict:
    """Audit details may contain floats (latencies); store them as strings so the
    canonical hash stays exact."""
    out: dict[str, Any] = {}
    for k, v in detail.items():
        if isinstance(v, float):
            out[k] = repr(v)
        elif isinstance(v, dict):
            out[k] = _jsonable(v)
        elif isinstance(v, (list, tuple)):
            out[k] = [repr(x) if isinstance(x, float) else x for x in v]
        else:
            out[k] = v
    return out


class AuditLog:
    def __init__(self, db: Database):
        self.db = db
        self._lock = threading.Lock()

    def append(self, actor: str, action: str, subject: str, detail: dict | None = None) -> AuditEntry:
        detail = _jsonable(detail or {})
        with self._lock, self.db.session() as s:
            last = s.execute(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).scalar_one_or_none()
            seq = 0 if last is None else last.seq + 1
            prev = GENESIS if last is None else last.entry_hash
            ts_ms = int(time.time() * 1000)
            body = {"seq": seq, "ts_ms": ts_ms, "actor": actor, "action": action,
                    "subject": subject, "detail": detail, "prev_hash": prev}
            e = AuditEntry(seq=seq, ts=ts_ms / 1000.0, actor=actor, action=action, subject=subject,
                           detail=detail, prev_hash=prev, entry_hash=digest(body))
            s.add(e)
            return e

    def query(self, subject: str | None = None, action: str | None = None,
              since: float | None = None, limit: int = 500) -> list[AuditEntry]:
        with self.db.session() as s:
            q = select(AuditEntry)
            if subject:
                q = q.where(AuditEntry.subject == subject)
            if action:
                q = q.where(AuditEntry.action == action)
            if since:
                q = q.where(AuditEntry.ts >= since)
            return list(s.execute(q.order_by(AuditEntry.seq.desc()).limit(limit)).scalars())

    def verify_chain(self) -> tuple[bool, int | None]:
        """Return (ok, first_bad_seq)."""
        prev = GENESIS
        expected_seq = 0
        with self.db.session() as s:
            for e in s.execute(select(AuditEntry).order_by(AuditEntry.seq)).scalars():
                body = {"seq": e.seq, "ts_ms": int(round(e.ts * 1000)), "actor": e.actor,
                        "action": e.action, "subject": e.subject, "detail": e.detail,
                        "prev_hash": e.prev_hash}
                if e.seq != expected_seq or e.prev_hash != prev or digest(body) != e.entry_hash:
                    return False, e.seq
                prev = e.entry_hash
                expected_seq += 1
        return True, None

    def head(self) -> str:
        with self.db.session() as s:
            last = s.execute(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).scalar_one_or_none()
            return GENESIS if last is None else last.entry_hash
