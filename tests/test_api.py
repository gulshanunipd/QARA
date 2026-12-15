"""REST API: RBAC, end-to-end agent flow over HTTP, governance, admission control, export, retention."""

import time

import pytest
from fastapi.testclient import TestClient

from aisemes.agent.daemon import AgentDaemon
from aisemes.ai.models import Detector
from aisemes.ai.risk import PercentileCalibrator
from aisemes.api.app import create_app
from aisemes.config import Settings
from aisemes.crypto import SigningKey, hash_file
from aisemes.runtime import build_context, create_token

from .conftest import tamper


@pytest.fixture
def api(tmp_path):
    s = Settings(data_dir=tmp_path / "d", rate_per_client=1000, burst_per_client=2000)
    ctx = build_context(s)
    app = create_app(ctx)
    admin = create_token(ctx.db, ctx.verifier.audit, "alice", "admin")
    analyst = create_token(ctx.db, ctx.verifier.audit, "bob", "analyst")
    evaluator = create_token(ctx.db, ctx.verifier.audit, "eve", "evaluator")
    c = TestClient(app)
    return ctx, c, {"admin": admin, "analyst": analyst, "evaluator": evaluator}


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def enrol(c, tok, node_id, root, files):
    k = SigningKey.generate()
    r = c.post("/api/v1/nodes", headers=H(tok), json={"node_id": node_id, "public_key": k.public_b64, "owner": "lab"})
    assert r.status_code == 201, r.text
    d = r.json()
    arts = [{"path": f, "service_id": f.split("/")[0], "expected_hash": hash_file(root / f)} for f in files]
    r = c.post("/api/v1/manifests", headers=H(tok), json={"node_id": node_id, "version": 1, "artefacts": arts})
    assert r.status_code == 201, r.text
    return k, d


FILES = ["bin/busybox", "etc/passwd", "etc/group", "lib/ld-musl-x86_64.so.1"]


def test_authn_and_rbac(api, alpine):
    ctx, c, t = api
    assert c.get("/api/v1/nodes").status_code == 401
    assert c.get("/api/v1/nodes", headers=H("ais_bogus")).status_code == 401
    k = SigningKey.generate()
    body = {"node_id": "n1", "public_key": k.public_b64, "owner": "x"}
    assert c.post("/api/v1/nodes", headers=H(t["analyst"]), json=body).status_code == 403
    assert c.post("/api/v1/nodes", headers=H(t["admin"]), json=body).status_code == 201
    assert c.get("/api/v1/experiments/export", headers=H(t["analyst"])).status_code == 403
    assert c.get("/api/v1/experiments/export", headers=H(t["evaluator"])).status_code == 200
    assert c.post("/api/v1/nodes", headers=H(t["admin"]), json=body).status_code == 400  # duplicate


def test_agent_token_bound_to_node(api, alpine):
    ctx, c, t = api
    _, d1 = enrol(c, t["admin"], "n1", alpine, FILES)
    enrol(c, t["admin"], "n2", alpine, FILES)
    a1 = d1["agent_token"]
    assert c.get("/api/v1/nodes/n1/manifest", headers=H(a1)).status_code == 200
    assert c.get("/api/v1/nodes/n2/manifest", headers=H(a1)).status_code == 403
    assert c.get("/api/v1/agents/n2/challenges", headers=H(a1)).status_code == 403
    assert c.get("/api/v1/nodes", headers=H(a1)).status_code == 403


def test_end_to_end_agent_daemon_over_http(api, alpine, copytree):
    ctx, c, t = api
    root = copytree(alpine, "node-root")
    k, d = enrol(c, t["admin"], "edge-1", root, FILES)
    agent_client = TestClient(c.app, headers=H(d["agent_token"]))
    dm = AgentDaemon("http://testserver", d["agent_token"], "edge-1", k, root,
                     {d["baseline_authority"]["key_id"]: d["baseline_authority"]["public_key"]},
                     {d["verifier"]["key_id"]: d["verifier"]["public_key"]}, client=agent_client)
    r = c.post("/api/v1/challenges", headers=H(t["analyst"]), json={"node_id": "edge-1"})
    assert r.status_code == 201
    assert dm.poll_once() == 1
    st = c.get("/api/v1/nodes/edge-1/status", headers=H(t["analyst"])).json()
    assert st["last_status"] == "PASS" and st["state_version"] == 1
    # tamper -> event published by watcher scan -> scheduler wants immediate attestation
    tamper(root / "etc" / "passwd")
    dm.watcher.scan()
    assert ctx.scheduler.planned("edge-1")[1] == "standard"
    ctx.tick(time.time() + 1)  # scheduler issues the challenge
    assert dm.poll_once() == 1
    st = c.get("/api/v1/nodes/edge-1/status", headers=H(t["analyst"])).json()
    assert st["last_status"] == "FAIL"
    assert st["recent_decisions"][0]["reasons"] == ["HASH_MISMATCH:etc:etc/passwd"]
    al = c.get("/api/v1/alerts", headers=H(t["analyst"])).json()
    assert any(a["category"] == "integrity" and a["severity"] == "high" for a in al)
    # deep re-attestation by an analyst (FR-20)
    r = c.post("/api/v1/attestations/edge-1/recheck", headers=H(t["analyst"]))
    assert r.status_code == 201 and r.json()["depth"] == "deep"
    assert dm.poll_once() == 1
    led = c.get("/api/v1/ledger", headers=H(t["analyst"])).json()
    assert led["commitments"] == 2 and all(rep["height"] == 2 for rep in led["replicas"])
    pr = c.get("/api/v1/proposals", headers=H(t["analyst"])).json()
    assert {p["status"] for p in pr} == {"final"}
    au = c.get("/api/v1/audit", headers=H(t["analyst"])).json()
    assert au["chain_ok"] and any(e["action"] == "event.file_changed" for e in au["entries"])


def test_release_requires_fresh_pass(api, alpine, copytree):
    ctx, c, t = api
    root = copytree(alpine, "r")
    k, d = enrol(c, t["admin"], "n1", root, FILES)
    ctx.verifier.registry.set_node_status("n1", "quarantined", actor="policy")
    assert c.post("/api/v1/nodes/n1/release", headers=H(t["analyst"])).status_code == 409
    from aisemes.agent.prover import ProverAgent
    ag = ProverAgent("n1", k, root, ctx.verifier.active_manifest("n1"), {ctx.admin.key_id: ctx.admin.public_b64},
                     {ctx.vkey.key_id: ctx.vkey.public_b64})
    ev = ag.answer(ctx.verifier.issue_challenge("n1"))
    r = c.post("/api/v1/evidence", headers=H(d["agent_token"]), json=ev.model_dump(mode="json"))
    assert r.json()["status"] == "PASS"
    assert c.post("/api/v1/nodes/n1/release", headers=H(t["analyst"])).status_code == 200
    assert c.get("/api/v1/nodes/n1/status", headers=H(t["analyst"])).json()["status"] == "active"


def test_key_rotation_and_revocation_endpoint(api, alpine):
    ctx, c, t = api
    enrol(c, t["admin"], "n1", alpine, FILES)
    nk = SigningKey.generate()
    r = c.post("/api/v1/nodes/n1/revoke-key", headers=H(t["admin"]), json={"new_public_key": nk.public_b64})
    assert r.json()["rotated"]
    r = c.post("/api/v1/nodes/n1/revoke-key", headers=H(t["admin"]), json={"reason": "decommission"})
    assert len(r.json()["revoked"]) == 1


def test_admission_control_413_and_429(tmp_path):
    s = Settings(data_dir=tmp_path / "d", rate_per_client=1, burst_per_client=5, max_body_bytes=1024)
    ctx = build_context(s)
    c = TestClient(create_app(ctx))
    tok = create_token(ctx.db, ctx.verifier.audit, "a", "admin")
    r = c.post("/api/v1/nodes", headers=H(tok), content=b"x" * 5000)
    assert r.status_code == 413
    codes = [c.get("/api/v1/nodes", headers=H(tok)).status_code for _ in range(20)]
    assert codes.count(429) >= 13 and codes[0] == 200
    assert c.get("/healthz").status_code == 200  # health is not rate limited


def test_random_bearer_tokens_cannot_bypass_rate_limit(tmp_path):
    """Regression: invalid tokens are keyed by client address, not by the token string."""
    import secrets
    s = Settings(data_dir=tmp_path / "d", rate_per_client=1, burst_per_client=5)
    ctx = build_context(s)
    c = TestClient(create_app(ctx))
    codes = [c.get("/api/v1/nodes", headers=H(secrets.token_urlsafe(24))).status_code for _ in range(30)]
    assert codes.count(429) >= 20 and set(codes) <= {401, 429}
    # a valid token has its own bucket and is not starved by the flood from the same address
    tok = create_token(ctx.db, ctx.verifier.audit, "a", "admin")
    assert c.get("/api/v1/nodes", headers=H(tok)).status_code == 200


def test_export_csv_json_and_retention(api, alpine, copytree):
    ctx, c, t = api
    root = copytree(alpine, "r")
    k, d = enrol(c, t["admin"], "n1", root, FILES)
    from aisemes.agent.prover import ProverAgent
    ag = ProverAgent("n1", k, root, ctx.verifier.active_manifest("n1"), {ctx.admin.key_id: ctx.admin.public_b64},
                     {ctx.vkey.key_id: ctx.vkey.public_b64})
    c.post("/api/v1/evidence", headers=H(d["agent_token"]),
           json=ag.answer(ctx.verifier.issue_challenge("n1")).model_dump(mode="json"))
    js = c.get("/api/v1/experiments/export?table=decisions", headers=H(t["evaluator"])).json()
    assert len(js) == 1 and js[0]["status"] == "PASS"
    csv = c.get("/api/v1/experiments/export?table=audit&fmt=csv", headers=H(t["evaluator"]))
    assert csv.headers["content-type"].startswith("text/csv") and "entry_hash" in csv.text.splitlines()[0]
    r = c.post("/api/v1/admin/retention", headers=H(t["admin"]), json={"telemetry_days": 0, "evidence_days": 0})
    assert r.json()["evidence_deleted"] == 1
    assert len(c.get("/api/v1/experiments/export?table=decisions", headers=H(t["evaluator"])).json()) == 1
    assert c.get("/api/v1/audit", headers=H(t["admin"])).json()["chain_ok"]


def test_model_governance_and_telemetry_scoring(api, alpine):
    ctx, c, t = api
    from aisemes.ai.datasets import load_toniot_linux
    ds = load_toniot_linux("memory", seed=0)
    det = Detector("XGBoost", seed=0, params={"n_estimators": 50}).fit(
        ds.train.X.values, ds.train.y, ds.val.X.values, ds.val.y, features=ds.features)
    cal = PercentileCalibrator().fit(det.score(ds.val.X.values[ds.val.y == 0]))
    mid = ctx.models.register(det, "t1", ds.version(), calibrator=cal)
    enrol(c, t["admin"], "n1", alpine, FILES)
    atok = create_token(ctx.db, ctx.verifier.audit, "agent:n1", "agent", "n1")
    assert c.post(f"/api/v1/models/{mid}/deploy?role=host", headers=H(t["admin"])).status_code == 409
    assert c.post(f"/api/v1/models/{mid}/approve", headers=H(t["analyst"])).status_code == 403
    assert c.post(f"/api/v1/models/{mid}/approve", headers=H(t["admin"])).status_code == 200
    assert c.post(f"/api/v1/models/{mid}/deploy?role=host", headers=H(t["admin"])).status_code == 200
    atk = ds.test.X[ds.test.y == 1].iloc[0].to_dict()
    r = c.post("/api/v1/telemetry", headers=H(atok), json={"node_id": "n1", "kind": "host", "ts": time.time(),
                                                           "features": atk})
    j = r.json()
    assert r.status_code == 200 and j["scored"] and j["model_id"] == mid and len(j["explanation"]) == 5
    # validation failures
    bad = dict(atk)
    bad.pop(next(iter(bad)))
    assert c.post("/api/v1/telemetry", headers=H(atok), json={"node_id": "n1", "kind": "host", "ts": time.time(),
                                                              "features": bad}).status_code == 422
    assert c.post("/api/v1/telemetry", headers=H(atok), json={"node_id": "n1", "kind": "host", "ts": time.time() - 9999,
                                                              "features": atk}).status_code == 422
    # tampered model artefact refused at load
    (ctx.settings.data_dir / "models" / f"{mid}.pkl").write_bytes(b"tampered")
    ctx.analytics._cache.clear()
    from aisemes.ai.governance import GovernanceError
    with pytest.raises(GovernanceError, match="hash mismatch"):
        ctx.models.load(mid)


def test_dashboard_metrics_health(api):
    ctx, c, t = api
    r = c.get("/")
    assert r.status_code == 200 and "AI-SEMES" in r.text and "Content-Security-Policy" in r.headers
    assert c.get("/static/app.js").status_code == 200
    assert c.get("/metrics", headers=H(t["analyst"])).status_code == 200
    h = c.get("/healthz").json()
    assert h["audit_chain_ok"] and h["quorum"] == 3


def test_openapi_documents_versioned_endpoints(api):
    ctx, c, t = api
    paths = c.get("/api/openapi.json").json()["paths"]
    for p in ["/api/v1/nodes", "/api/v1/nodes/{node_id}/revoke-key", "/api/v1/manifests", "/api/v1/manifests/{manifest_id}",
              "/api/v1/challenges", "/api/v1/evidence", "/api/v1/nodes/{node_id}/status", "/api/v1/events",
              "/api/v1/alerts", "/api/v1/attestations/{node_id}/recheck", "/api/v1/audit",
              "/api/v1/experiments/export"]:
        assert p in paths, p
