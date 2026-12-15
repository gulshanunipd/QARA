"""Permissioned, hash-chained append-only ledger (one replica per validator).

block_hash_h = H(Canonical({height, prev_hash, ts_ms, commit}))

Blocks are written as JSON lines and fsync-ed before the append is
acknowledged. On restart the replica replays the file and re-verifies the hash
chain and every commit certificate; a truncated trailing line (crash during
write) is discarded, any other inconsistency aborts loading (NFR-03).
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Callable

from ..crypto import digest
from .messages import CommitCertificate

GENESIS = "0" * 64


class LedgerCorrupt(Exception):
    pass


class Ledger:
    def __init__(self, path: str | os.PathLike | None = None,
                 cert_check: Callable[[CommitCertificate, dict], tuple[bool, str]] | None = None):
        self.path = Path(path) if path else None
        self.blocks: list[dict] = []
        self.state: dict[str, tuple[int, str]] = {}  # node -> (version, ghv)
        self.status: dict[str, str] = {}
        self.used_challenges: set[str] = set()
        self.manifest_versions: dict[str, int] = {}  # node -> highest committed manifest version
        self._by_pid: dict[str, dict] = {}
        self._lock = threading.RLock()
        self._cert_check = cert_check
        if self.path and self.path.exists():
            self._load()

    # ------------------------------------------------------------ queries
    @property
    def height(self) -> int:
        return len(self.blocks)

    @property
    def head(self) -> str:
        return self.blocks[-1]["block_hash"] if self.blocks else GENESIS

    def node_state(self, node_id: str) -> tuple[int, str]:
        return self.state.get(node_id, (0, "0" * 64))

    # ------------------------------------------------------------- append
    def _apply(self, cert: CommitCertificate) -> None:
        p = cert.proposal.body
        self.state[p.node_id] = (p.version, p.ghv)
        self.status[p.node_id] = p.status
        self.used_challenges.add(p.challenge_id)
        self.manifest_versions[p.node_id] = max(self.manifest_versions.get(p.node_id, 0), p.manifest_version)

    def can_extend(self, cert: CommitCertificate) -> tuple[bool, str]:
        p = cert.proposal.body
        v, g = self.node_state(p.node_id)
        if p.version != v + 1:
            return False, "VERSION_DISCONTINUITY"
        if p.prev_ghv != g:
            return False, "PREV_GHV_MISMATCH"
        if p.challenge_id in self.used_challenges:
            return False, "CHALLENGE_ALREADY_FINAL"
        if p.manifest_version < self.manifest_versions.get(p.node_id, 0):
            return False, "MANIFEST_ROLLBACK"
        return True, "OK"

    def append(self, cert: CommitCertificate) -> dict:
        with self._lock:
            ok, why = self.can_extend(cert)
            if not ok:
                # idempotent re-delivery of an already-final certificate is fine
                if self._is_final(cert):
                    return self._find(cert)
                raise LedgerCorrupt(why)
            blk = {"height": self.height, "prev_hash": self.head, "ts_ms": int(time.time() * 1000),
                   "commit": cert.model_dump(mode="json")}
            blk["block_hash"] = digest({k: blk[k] for k in ("height", "prev_hash", "ts_ms", "commit")})
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                line = json.dumps(blk, separators=(",", ":")) + "\n"
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
            self.blocks.append(blk)
            self._by_pid[cert.proposal.proposal_id] = blk
            self._apply(cert)
            return blk

    def _is_final(self, cert: CommitCertificate) -> bool:
        return self._find(cert) is not None

    def _find(self, cert: CommitCertificate) -> dict | None:
        return self._by_pid.get(cert.proposal.proposal_id)

    def commits(self, from_height: int = 0) -> list[dict]:
        """Commit certificates from ``from_height`` on, for state transfer to a lagging replica."""
        with self._lock:
            return [b["commit"] for b in self.blocks[from_height:]]

    # ------------------------------------------------------------- loading
    def _load(self) -> None:
        assert self.path is not None
        lines = self.path.read_text(encoding="utf-8").split("\n")
        good: list[str] = []
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                blk = json.loads(line)
            except json.JSONDecodeError:
                if i >= len(lines) - 2:  # torn final write
                    break
                raise LedgerCorrupt(f"undecodable block at line {i}")
            self._verify_block(blk)
            good.append(line)
        # rewrite without a torn tail
        if len(good) != sum(1 for x in lines if x.strip()):
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text("".join(g + "\n" for g in good), encoding="utf-8")
            os.replace(tmp, self.path)

    def _verify_block(self, blk: dict) -> None:
        if blk.get("height") != self.height or blk.get("prev_hash") != self.head:
            raise LedgerCorrupt(f"chain broken at height {self.height}")
        if digest({k: blk[k] for k in ("height", "prev_hash", "ts_ms", "commit")}) != blk.get("block_hash"):
            raise LedgerCorrupt(f"block hash mismatch at height {self.height}")
        cert = CommitCertificate.model_validate(blk["commit"])
        if self._cert_check:
            ok, why = self._cert_check(cert, {})
            if not ok:
                raise LedgerCorrupt(f"invalid certificate at height {self.height}: {why}")
        ok, why = self.can_extend(cert)
        if not ok:
            raise LedgerCorrupt(f"non-extending commit at height {self.height}: {why}")
        self.blocks.append(blk)
        self._by_pid[cert.proposal.proposal_id] = blk
        self._apply(cert)

    def verify_chain(self) -> bool:
        try:
            Ledger(self.path, self._cert_check) if self.path else None
            return True
        except LedgerCorrupt:
            return False

    def history(self, node_id: str) -> list[dict]:
        return [b for b in self.blocks if b["commit"]["proposal"]["body"]["node_id"] == node_id]
