"""Node enrolment and key lifecycle (FR-01, FR-02, AT-01)."""

from __future__ import annotations

import re
import time

from sqlalchemy import select

from .audit import AuditLog
from .crypto import b64d, key_id_of
from .db import Database, KeyRecord, Node

NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class RegistryError(ValueError):
    pass


class KeyStatus:
    ACTIVE = "active"
    UNKNOWN = "unknown"
    REVOKED = "revoked"
    SUSPENDED = "suspended"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    WRONG_OWNER = "wrong_owner"


class Registry:
    def __init__(self, db: Database, audit: AuditLog):
        self.db = db
        self.audit = audit

    # ------------------------------------------------------------------ nodes
    def enrol_node(self, node_id: str, public_key_b64: str, owner: str, *, platform: str = "",
                   agent_version: str = "", policy_id: str = "default", actor: str = "admin",
                   key_ttl_s: float | None = None) -> str:
        if not NODE_ID_RE.match(node_id):
            raise RegistryError("invalid node id")
        raw = b64d(public_key_b64)
        if len(raw) != 32:
            raise RegistryError("Ed25519 public key must be 32 bytes")
        kid = key_id_of(raw)
        t = time.time()
        with self.db.session() as s:
            if s.get(Node, node_id) is not None:
                raise RegistryError(f"node {node_id} already enrolled")
            if s.get(KeyRecord, kid) is not None:
                raise RegistryError("public key already registered to another identity")
            s.add(Node(node_id=node_id, owner=owner, platform=platform, agent_version=agent_version,
                       policy_id=policy_id, enrolled_at=t, status="active"))
            s.add(KeyRecord(key_id=kid, owner_id=node_id, owner_kind="node", public_key=public_key_b64,
                            valid_from=t, expires_at=(t + key_ttl_s) if key_ttl_s else None))
        self.audit.append(actor, "node.enrol", node_id, {"key_id": kid, "owner": owner, "platform": platform,
                                                        "policy_id": policy_id})
        return kid

    def register_key(self, owner_id: str, owner_kind: str, public_key_b64: str, actor: str = "admin",
                     key_ttl_s: float | None = None) -> str:
        raw = b64d(public_key_b64)
        if len(raw) != 32:
            raise RegistryError("Ed25519 public key must be 32 bytes")
        kid = key_id_of(raw)
        t = time.time()
        with self.db.session() as s:
            existing = s.get(KeyRecord, kid)
            if existing is not None:
                if existing.owner_id != owner_id:
                    raise RegistryError("public key already registered to another identity")
                return kid
            s.add(KeyRecord(key_id=kid, owner_id=owner_id, owner_kind=owner_kind, public_key=public_key_b64,
                            valid_from=t, expires_at=(t + key_ttl_s) if key_ttl_s else None))
        self.audit.append(actor, "key.register", owner_id, {"key_id": kid, "kind": owner_kind})
        return kid

    def rotate_key(self, node_id: str, new_public_key_b64: str, actor: str = "admin",
                   overlap_s: float = 0.0) -> str:
        """Register a new key and revoke the old one(s) after ``overlap_s`` seconds."""
        with self.db.session() as s:
            if s.get(Node, node_id) is None:
                raise RegistryError("unknown node")
            olds = list(s.execute(select(KeyRecord).where(KeyRecord.owner_id == node_id,
                                                          KeyRecord.revoked_at.is_(None))).scalars())
        kid = self.register_key(node_id, "node", new_public_key_b64, actor=actor)
        t = time.time() + overlap_s
        with self.db.session() as s:
            for k in olds:
                if k.key_id != kid:
                    s.get(KeyRecord, k.key_id).revoked_at = t
        self.audit.append(actor, "key.rotate", node_id, {"new_key_id": kid,
                                                        "revoked": [k.key_id for k in olds if k.key_id != kid]})
        return kid

    def revoke_key(self, key_id: str, actor: str = "admin", reason: str = "") -> None:
        with self.db.session() as s:
            k = s.get(KeyRecord, key_id)
            if k is None:
                raise RegistryError("unknown key")
            if k.revoked_at is None:
                k.revoked_at = time.time()
            owner = k.owner_id
        self.audit.append(actor, "key.revoke", owner, {"key_id": key_id, "reason": reason})

    def revoke_node_keys(self, node_id: str, actor: str = "admin", reason: str = "") -> list[str]:
        with self.db.session() as s:
            keys = [k.key_id for k in s.execute(select(KeyRecord).where(
                KeyRecord.owner_id == node_id, KeyRecord.revoked_at.is_(None))).scalars()]
        for kid in keys:
            self.revoke_key(kid, actor=actor, reason=reason)
        return keys

    def set_key_suspended(self, key_id: str, suspended: bool, actor: str = "admin") -> None:
        with self.db.session() as s:
            k = s.get(KeyRecord, key_id)
            if k is None:
                raise RegistryError("unknown key")
            k.suspended = suspended
            owner = k.owner_id
        self.audit.append(actor, "key.suspend" if suspended else "key.resume", owner, {"key_id": key_id})

    def set_node_status(self, node_id: str, status: str, actor: str = "admin", reason: str = "") -> None:
        if status not in ("active", "suspended", "quarantined", "revoked"):
            raise RegistryError("bad status")
        with self.db.session() as s:
            n = s.get(Node, node_id)
            if n is None:
                raise RegistryError("unknown node")
            old = n.status
            n.status = status
        self.audit.append(actor, "node.status", node_id, {"from": old, "to": status, "reason": reason})

    # ---------------------------------------------------------------- queries
    def key_status(self, key_id: str, owner_id: str | None = None, at: float | None = None) -> tuple[str, KeyRecord | None]:
        at = time.time() if at is None else at
        with self.db.session() as s:
            k = s.get(KeyRecord, key_id)
        if k is None:
            return KeyStatus.UNKNOWN, None
        if owner_id is not None and k.owner_id != owner_id:
            return KeyStatus.WRONG_OWNER, k
        if k.revoked_at is not None and k.revoked_at <= at:
            return KeyStatus.REVOKED, k
        if k.suspended:
            return KeyStatus.SUSPENDED, k
        if at < k.valid_from - 1e-6:
            return KeyStatus.NOT_YET_VALID, k
        if k.expires_at is not None and at > k.expires_at:
            return KeyStatus.EXPIRED, k
        return KeyStatus.ACTIVE, k

    def get_node(self, node_id: str) -> Node | None:
        with self.db.session() as s:
            return s.get(Node, node_id)

    def list_nodes(self) -> list[Node]:
        with self.db.session() as s:
            return list(s.execute(select(Node).order_by(Node.node_id)).scalars())

    def active_key(self, owner_id: str) -> KeyRecord | None:
        t = time.time()
        with self.db.session() as s:
            for k in s.execute(select(KeyRecord).where(KeyRecord.owner_id == owner_id)
                               .order_by(KeyRecord.valid_from.desc())).scalars():
                if (k.revoked_at is None or k.revoked_at > t) and not k.suspended and \
                        (k.expires_at is None or k.expires_at > t):
                    return k
        return None

    def keys_of_kind(self, kind: str) -> list[KeyRecord]:
        with self.db.session() as s:
            return list(s.execute(select(KeyRecord).where(KeyRecord.owner_kind == kind)).scalars())
