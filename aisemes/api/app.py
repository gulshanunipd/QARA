"""Versioned REST API and dashboard (SRS 15.2, FR-21, FR-22, FR-23, NFR-07, NFR-11).

Authentication: bearer tokens (stored as SHA-256 hashes) with role-based access.
Agent tokens are bound to one node id. Every state-changing request is audited
with the authenticated actor. Admission control: per-client token bucket and a
request-body bound (HTTP 429 / 413). Serve over TLS 1.2+ (``aisemes serve``
refuses to start without a certificate unless --insecure-dev is given).
"""


import csv
import io
import json
import time
from collections import OrderedDict
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.templating import Jinja2Templates
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select

from .. import __version__
from ..db import (
    Alert,
    AuditEntry,
    Decision,
    EvidenceRecord,
    Node,
    Proposal,
    StateCommitment,
    TelemetryRecord,
)
from ..crypto import sha256_hex
from ..manifest import Artefact, ManifestBody, SignedManifest, sign_manifest
from ..protocol import SignedEvent, SignedEvidence
from ..ratelimit import KeyedRateLimiter
from ..registry import RegistryError
from ..runtime import Context, create_token, lookup_token
from ..verifier import VerifierError

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

PERMS = {
    "node.write": {"admin"},
    "manifest.write": {"admin"},
    "manifest.read": {"admin", "agent", "analyst"},
    "challenge.issue": {"admin", "analyst"},
    "agent": {"agent"},
    "read": {"admin", "analyst", "evaluator", "auditor"},
    "audit.read": {"admin", "analyst", "auditor"},
    "recheck": {"admin", "analyst"},
    "export": {"admin", "evaluator"},
    "model.write": {"admin"},
    "retention": {"admin"},
}


class Principal(BaseModel):
    name: str
    role: str
    subject: str | None = None


# ------------------------------------------------------------------ schemas
class EnrolRequest(BaseModel):
    node_id: str
    public_key: str
    owner: str
    platform: str = ""
    agent_version: str = ""
    policy_id: str = "default"


class RevokeRequest(BaseModel):
    reason: str = ""
    new_public_key: str | None = None  # rotate when given


class ArtefactIn(BaseModel):
    path: str
    service_id: str
    expected_hash: str
    criticality: Literal["mandatory", "optional"] = "mandatory"
    permitted_version: str = ""


class ManifestRequest(BaseModel):
    node_id: str
    version: int = Field(ge=1)
    validity_days: int = Field(default=365, ge=1, le=3650)
    artefacts: list[ArtefactIn] = Field(max_length=10_000)


class ChallengeRequest(BaseModel):
    node_id: str
    depth: Literal["standard", "deep"] = "standard"


class TelemetryIn(BaseModel):
    node_id: str
    kind: Literal["host", "network"]
    ts: float
    features: dict[str, float] = Field(max_length=512)


class RetentionRequest(BaseModel):
    telemetry_days: float = Field(ge=0)
    evidence_days: float = Field(ge=0)


class TokenRequest(BaseModel):
    name: str
    role: Literal["admin", "analyst", "evaluator", "auditor", "agent"]
    subject: str | None = None


def create_app(ctx: Context) -> FastAPI:
    app = FastAPI(title="AI-SEMES", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json")
    limiter = KeyedRateLimiter(ctx.settings.rate_per_client, ctx.settings.burst_per_client)
    reg = CollectorRegistry()
    m_req = Counter("aisemes_http_requests_total", "HTTP requests", ["path", "code"], registry=reg)
    m_lat = Histogram("aisemes_http_latency_seconds", "Request latency", ["path"], registry=reg,
                      buckets=(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5))
    m_dec = Counter("aisemes_decisions_total", "Attestation decisions", ["status"], registry=reg)
    app.state.ctx = ctx
    app.state.limiter = limiter
    # token -> (valid, expiry) cache used only to choose the rate-limit key; authorisation
    # itself always re-checks the database. Invalid or absent tokens are keyed by client
    # address, so random bearer strings cannot mint fresh buckets (limiter bypass).
    tok_cache: OrderedDict[str, tuple[bool, float]] = OrderedDict()

    def limit_key(request: Request) -> str:
        host = request.client.host if request.client else "?"
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer ") or len(auth) > 512:
            return "ip:" + host
        h = sha256_hex(auth[7:].strip().encode())
        now = time.monotonic()
        hit = tok_cache.get(h)
        if hit is None or hit[1] < now:
            hit = (lookup_token(ctx.db, auth[7:].strip()) is not None, now + 30.0)
            tok_cache[h] = hit
            if len(tok_cache) > 10_000:
                tok_cache.popitem(last=False)
        return ("tok:" + h[:32]) if hit[0] else ("ip:" + host)

    # ------------------------------------------------ admission control
    @app.middleware("http")
    async def admission(request: Request, call_next):
        t0 = time.perf_counter()
        cl = request.headers.get("content-length")
        if cl is not None and (not cl.isdigit() or int(cl) > ctx.settings.max_body_bytes):
            return JSONResponse({"detail": "request body too large"}, status_code=413)
        if request.method in ("POST", "PUT", "PATCH") and cl is None:
            body = await request.body()
            if len(body) > ctx.settings.max_body_bytes:
                return JSONResponse({"detail": "request body too large"}, status_code=413)
        if not request.url.path.startswith(("/healthz", "/static")) and not limiter.allow(limit_key(request)):
            m_req.labels(request.url.path.split("/")[3] if request.url.path.count("/") > 2 else "/", "429").inc()
            return JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "1"})
        resp = await call_next(request)
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")
        m_req.labels(path, str(resp.status_code)).inc()
        m_lat.labels(path).observe(time.perf_counter() - t0)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
        return resp

    # ------------------------------------------------------------- auth
    def principal(authorization: Annotated[str | None, Header()] = None) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing bearer token", headers={"WWW-Authenticate": "Bearer"})
        t = lookup_token(ctx.db, authorization[7:].strip())
        if t is None:
            raise HTTPException(401, "invalid token", headers={"WWW-Authenticate": "Bearer"})
        return Principal(name=t.name, role=t.role, subject=t.subject)

    def need(perm: str):
        def dep(p: Annotated[Principal, Depends(principal)]) -> Principal:
            if p.role not in PERMS[perm]:
                raise HTTPException(403, f"role {p.role} lacks permission {perm}")
            return p
        return dep

    def own_node(p: Principal, node_id: str) -> None:
        if p.role == "agent" and p.subject != node_id:
            raise HTTPException(403, "agent token is bound to another node")

    V = ctx.verifier

    # ------------------------------------------------------------ health
    @app.get("/healthz")
    def healthz():
        ok, bad = V.audit.verify_chain()
        return {"status": "ok" if ok else "degraded", "version": __version__, "audit_chain_ok": ok,
                "validators": len(ctx.trust.validator_keys), "quorum": ctx.trust.quorum}

    @app.get("/metrics")
    def metrics(_: Annotated[Principal, Depends(need("read"))]):
        return Response(generate_latest(reg), media_type=CONTENT_TYPE_LATEST)

    # ------------------------------------------------------------- nodes
    @app.post("/api/v1/nodes", status_code=201)
    def enrol(req: EnrolRequest, p: Annotated[Principal, Depends(need("node.write"))]):
        try:
            kid = V.registry.enrol_node(req.node_id, req.public_key, req.owner, platform=req.platform,
                                        agent_version=req.agent_version, policy_id=req.policy_id, actor=p.name)
        except (RegistryError, ValueError) as e:
            raise HTTPException(400, str(e))
        tok = create_token(ctx.db, V.audit, f"agent:{req.node_id}", "agent", req.node_id, actor=p.name)
        ctx.scheduler.register(req.node_id, time.time(), offset=2.0)
        return {"node_id": req.node_id, "key_id": kid, "agent_token": tok,
                "baseline_authority": {"key_id": ctx.admin.key_id, "public_key": ctx.admin.public_b64},
                "verifier": {"key_id": ctx.vkey.key_id, "public_key": ctx.vkey.public_b64}}

    @app.get("/api/v1/nodes")
    def list_nodes(_: Annotated[Principal, Depends(need("read"))]):
        return [_node_json(n) for n in V.registry.list_nodes()]

    @app.get("/api/v1/nodes/{node_id}/status")
    def node_status(node_id: str, _: Annotated[Principal, Depends(need("read"))]):
        n = V.registry.get_node(node_id)
        if n is None:
            raise HTTPException(404, "unknown node")
        version, ghv = V.current_state(node_id)
        with ctx.db.session() as s:
            last = s.execute(select(Decision).where(Decision.node_id == node_id)
                             .order_by(Decision.created_at.desc()).limit(10)).scalars().all()
        comps = ctx.risk.components(node_id, time.time())
        m = V.active_manifest(node_id)
        return {**_node_json(n), "state_version": version, "ghv": ghv,
                "manifest": {"id": m.body.manifest_id, "version": m.body.version} if m else None,
                "risk_components": dict(zip(("A_host", "F_file", "N_network", "H_history"), comps)),
                "contained": node_id in ctx.scheduler.containment,
                "recent_decisions": [_decision_json(d) for d in last]}

    @app.post("/api/v1/nodes/{node_id}/revoke-key")
    def revoke_key(node_id: str, req: RevokeRequest, p: Annotated[Principal, Depends(need("node.write"))]):
        try:
            if req.new_public_key:
                kid = V.registry.rotate_key(node_id, req.new_public_key, actor=p.name)
                return {"rotated": True, "new_key_id": kid}
            return {"revoked": V.revoke_node_key(node_id, actor=p.name, reason=req.reason)}
        except (RegistryError, ValueError) as e:
            raise HTTPException(400, str(e))

    @app.post("/api/v1/nodes/{node_id}/release")
    def release(node_id: str, p: Annotated[Principal, Depends(need("recheck"))]):
        n = V.registry.get_node(node_id)
        if n is None:
            raise HTTPException(404, "unknown node")
        if n.last_status != "PASS":
            raise HTTPException(409, "containment can be released only after a fresh PASS")
        ctx.scheduler.release_containment(node_id, p.name)
        V.registry.set_node_status(node_id, "active", actor=p.name, reason="analyst release after PASS")
        return {"released": True}

    # --------------------------------------------------------- manifests
    @app.post("/api/v1/manifests", status_code=201)
    def create_manifest(req: ManifestRequest, p: Annotated[Principal, Depends(need("manifest.write"))]):
        t = int(time.time())
        try:
            arts = [Artefact(artefact_id=f"{a.service_id}:{a.path}", **a.model_dump()) for a in req.artefacts]
            body = ManifestBody(manifest_id=f"m-{req.node_id}-v{req.version}-{t}", node_id=req.node_id,
                                version=req.version, issued_at=t, expires_at=t + req.validity_days * 86400,
                                signer_key_id=ctx.admin.key_id, artefacts=arts)
            sm = sign_manifest(body, ctx.admin)
            V.store_manifest(sm, actor=p.name)
        except (VerifierError, ValueError) as e:
            raise HTTPException(400, str(e))
        return sm.model_dump(mode="json")

    @app.post("/api/v1/manifests/signed", status_code=201)
    def upload_signed_manifest(sm: SignedManifest, p: Annotated[Principal, Depends(need("manifest.write"))]):
        try:
            V.store_manifest(sm, actor=p.name)
        except VerifierError as e:
            raise HTTPException(400, str(e))
        return {"manifest_id": sm.body.manifest_id, "digest": sm.digest}

    @app.get("/api/v1/manifests/{manifest_id}")
    def get_manifest(manifest_id: str, p: Annotated[Principal, Depends(need("manifest.read"))]):
        sm = V.get_manifest(manifest_id)
        if sm is None:
            raise HTTPException(404, "unknown manifest")
        own_node(p, sm.body.node_id)
        return sm.model_dump(mode="json")

    @app.get("/api/v1/nodes/{node_id}/manifest")
    def node_manifest(node_id: str, p: Annotated[Principal, Depends(need("manifest.read"))]):
        own_node(p, node_id)
        sm = V.active_manifest(node_id)
        if sm is None:
            raise HTTPException(404, "no active manifest")
        return sm.model_dump(mode="json")

    # -------------------------------------------------------- challenges
    @app.post("/api/v1/challenges", status_code=201)
    def issue(req: ChallengeRequest, p: Annotated[Principal, Depends(need("challenge.issue"))]):
        try:
            return V.issue_challenge(req.node_id, req.depth, actor=p.name).model_dump(mode="json")
        except VerifierError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/v1/agents/{node_id}/challenges")
    def pending_challenges(node_id: str, p: Annotated[Principal, Depends(need("agent"))]):
        own_node(p, node_id)
        from ..db import Challenge
        now = time.time()
        with ctx.db.session() as s:
            rows = s.execute(select(Challenge).where(Challenge.node_id == node_id, Challenge.status == "pending",
                                                     Challenge.expires_at > now).order_by(Challenge.issued_at)
                             .limit(5)).scalars().all()
        return [{"body": c.body, "signature": c.signature} for c in rows]

    @app.post("/api/v1/evidence")
    def evidence(ev: SignedEvidence, p: Annotated[Principal, Depends(need("agent"))]):
        own_node(p, ev.body.node_id)
        res = V.submit_evidence(ev)
        m_dec.labels(res.status).inc()
        ctx.scheduler.on_attested(res.node_id, time.time(), res.status, res.reason_codes)
        r = ctx.risk.score(res.node_id, time.time())
        with ctx.db.session() as s:
            n = s.get(Node, res.node_id)
            if n is not None:
                n.risk_score, n.risk_band = r, ctx.risk.band(r)
        res.risk_score = r  # advisory, attached after the verdict
        return res.model_dump(mode="json")

    @app.post("/api/v1/events")
    def events(ev: SignedEvent, p: Annotated[Principal, Depends(need("agent"))]):
        own_node(p, ev.body.node_id)
        ok, why = ctx.on_event(ev)  # failed authentication -> history risk + immediate attestation
        if not ok:
            raise HTTPException(400, why)
        return {"accepted": True, "event_id": ev.event_id}

    @app.post("/api/v1/telemetry")
    def telemetry(t: TelemetryIn, p: Annotated[Principal, Depends(need("agent"))]):
        own_node(p, t.node_id)
        from ..analytics import TelemetryRejected
        try:
            sc = ctx.analytics.score(t.node_id, t.kind, t.features, t.ts)
        except TelemetryRejected as e:
            raise HTTPException(422, str(e))
        d = ctx.scheduler.on_risk_update(t.node_id, time.time())
        if sc is None:
            return {"scored": False, "reason": f"no deployed {t.kind} model"}
        return {"scored": True, "model_id": sc.model_id, "anomaly": sc.calibrated, "threshold": sc.threshold,
                "anomalous": sc.anomalous, "explanation": sc.explanation, "feature_ts": sc.feature_ts,
                "risk": ctx.risk.score(t.node_id, time.time()), "action": d.reason if d else None}

    # ------------------------------------------------- analyst actions
    @app.post("/api/v1/attestations/{node_id}/recheck", status_code=201)
    def recheck(node_id: str, p: Annotated[Principal, Depends(need("recheck"))]):
        try:
            ch = V.issue_challenge(node_id, "deep", actor=p.name)
        except VerifierError as e:
            raise HTTPException(400, str(e))
        return {"challenge_id": ch.body.challenge_id, "depth": "deep"}

    @app.get("/api/v1/alerts")
    def alerts(_: Annotated[Principal, Depends(need("read"))], status: str | None = None,
               limit: int = Query(200, le=5000)):
        with ctx.db.session() as s:
            q = select(Alert)
            if status:
                q = q.where(Alert.status == status)
            rows = s.execute(q.order_by(Alert.created_at.desc()).limit(limit)).scalars().all()
        return [{"alert_id": a.alert_id, "node_id": a.node_id, "category": a.category, "severity": a.severity,
                 "score": a.score, "evidence_ref": a.evidence_ref, "detail": a.detail, "status": a.status,
                 "created_at": a.created_at} for a in rows]

    @app.post("/api/v1/alerts/{alert_id}/ack")
    def ack(alert_id: str, p: Annotated[Principal, Depends(need("recheck"))]):
        with ctx.db.session() as s:
            a = s.get(Alert, alert_id)
            if a is None:
                raise HTTPException(404, "unknown alert")
            a.status = "acknowledged"
            node = a.node_id
        V.audit.append(p.name, "alert.ack", node, {"alert_id": alert_id})
        return {"ok": True}

    @app.get("/api/v1/audit")
    def audit(_: Annotated[Principal, Depends(need("audit.read"))], subject: str | None = None,
              action: str | None = None, limit: int = Query(200, le=10000)):
        rows = V.audit.query(subject, action, limit=limit)
        ok, bad = V.audit.verify_chain()
        return {"chain_ok": ok, "first_bad_seq": bad,
                "entries": [{"seq": e.seq, "ts": e.ts, "actor": e.actor, "action": e.action, "subject": e.subject,
                             "detail": e.detail, "entry_hash": e.entry_hash} for e in rows]}

    @app.get("/api/v1/proposals")
    def proposals(_: Annotated[Principal, Depends(need("read"))], status: str | None = None,
                  limit: int = Query(100, le=5000)):
        with ctx.db.session() as s:
            q = select(Proposal)
            if status:
                q = q.where(Proposal.status == status)
            rows = s.execute(q.order_by(Proposal.created_at.desc()).limit(limit)).scalars().all()
        return [{"proposal_id": x.proposal_id, "node_id": x.node_id, "version": x.version, "status": x.status,
                 "verdict": x.body.get("status"), "created_at": x.created_at, "finalised_at": x.finalised_at}
                for x in rows]

    @app.get("/api/v1/ledger")
    def ledger(_: Annotated[Principal, Depends(need("read"))]):
        reps = [{"validator": v.id, "height": v.ledger.height, "head": v.ledger.head} for v in ctx.local_validators]
        with ctx.db.session() as s:
            n = s.execute(select(func.count()).select_from(StateCommitment)).scalar()
        return {"commitments": n, "replicas": reps, "quorum": ctx.trust.quorum, "validators": ctx.trust.n}

    # ------------------------------------------------------------ export
    @app.get("/api/v1/experiments/export")
    def export(_: Annotated[Principal, Depends(need("export"))],
               table: Literal["decisions", "alerts", "audit", "commitments"] = "decisions",
               fmt: Literal["json", "csv"] = "json", limit: int = Query(100000, le=1_000_000)):
        model = {"decisions": Decision, "alerts": Alert, "audit": AuditEntry, "commitments": StateCommitment}[table]
        with ctx.db.session() as s:
            rows = s.execute(select(model).limit(limit)).scalars().all()
            cols = [c.name for c in model.__table__.columns]
            data = [{c: getattr(r, c) for c in cols} for r in rows]
        if fmt == "json":
            return data
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=cols)
        w.writeheader()
        for d in data:
            w.writerow({k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in d.items()})
        return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="{table}.csv"'})

    # ------------------------------------------------------------ models
    @app.get("/api/v1/models")
    def models(_: Annotated[Principal, Depends(need("read"))]):
        return [{"model_id": m.model_id, "version": m.version, "hash": m.model_hash, "dataset": m.dataset_version,
                 "threshold": m.threshold, "status": m.status, "role": m.params.get("role"),
                 "approved_by": m.approved_by} for m in ctx.models.list()]

    @app.post("/api/v1/models/{model_id}/approve")
    def approve(model_id: str, p: Annotated[Principal, Depends(need("model.write"))]):
        ctx.models.approve(model_id, p.name)
        return {"ok": True}

    @app.post("/api/v1/models/{model_id}/deploy")
    def deploy(model_id: str, p: Annotated[Principal, Depends(need("model.write"))],
               role: Literal["host", "network"] = "network"):
        from ..ai.governance import GovernanceError
        try:
            ctx.models.deploy(model_id, p.name, role)
        except GovernanceError as e:
            raise HTTPException(409, str(e))
        return {"ok": True}

    # --------------------------------------------------------- retention
    @app.post("/api/v1/admin/retention")
    def retention(req: RetentionRequest, p: Annotated[Principal, Depends(need("retention"))]):
        """Purge raw telemetry / evidence bodies; decisions, audit chain and
        state commitments are always preserved (FR-23)."""
        now = time.time()
        with ctx.db.session() as s:
            t = s.execute(delete(TelemetryRecord).where(TelemetryRecord.ts < now - req.telemetry_days * 86400))
            e = s.execute(delete(EvidenceRecord).where(EvidenceRecord.received_at < now - req.evidence_days * 86400))
            nt, ne = t.rowcount, e.rowcount
        V.audit.append(p.name, "retention.purge", "system", {"telemetry_rows": nt, "evidence_rows": ne,
                                                             "telemetry_days": req.telemetry_days,
                                                             "evidence_days": req.evidence_days})
        return {"telemetry_deleted": nt, "evidence_deleted": ne}

    @app.post("/api/v1/tokens", status_code=201)
    def tokens(req: TokenRequest, p: Annotated[Principal, Depends(need("node.write"))]):
        return {"token": create_token(ctx.db, V.audit, req.name, req.role, req.subject, actor=p.name)}

    # --------------------------------------------------------- dashboard
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        return TEMPLATES.TemplateResponse(request, "dashboard.html", {"version": __version__})

    from fastapi.staticfiles import StaticFiles
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    return app


def _node_json(n: Node) -> dict:
    return {"node_id": n.node_id, "owner": n.owner, "platform": n.platform, "status": n.status,
            "policy_id": n.policy_id, "enrolled_at": n.enrolled_at, "last_status": n.last_status,
            "last_attested_at": n.last_attested_at, "risk_score": round(n.risk_score or 0.0, 4),
            "risk_band": n.risk_band, "next_attestation_at": n.next_attestation_at}


def _decision_json(d: Decision) -> dict:
    return {"decision_id": d.decision_id, "status": d.status, "reasons": d.reason_codes, "risk_score": d.risk_score,
            "created_at": d.created_at, "latency_ms": d.latency_ms, "challenge_id": d.challenge_id}
