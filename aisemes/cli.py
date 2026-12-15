"""Command-line interface: ``aisemes <command>``. Run ``aisemes -h`` for help."""

from __future__ import annotations

import argparse
import json
import logging
import os
import ssl
import sys
from pathlib import Path

import yaml

from .tlsutil import verify_param


def _settings(args):
    from .config import Settings
    kw = {"data_dir": Path(args.data_dir)}
    if getattr(args, "validators", None):
        kw["validators"] = args.validators
    return Settings(**kw)


def _write_secret(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text + "\n")


# ------------------------------------------------------------------ server
def cmd_init(args):
    from .runtime import build_context, create_token
    s = _settings(args)
    endpoints = json.loads(Path(args.validator_endpoints).read_text()) if args.validator_endpoints else None
    ctx = build_context(s, endpoints)
    tok_file = s.data_dir / "admin.token"
    if tok_file.exists():
        print(f"Already initialised: {s.data_dir} (admin token in {tok_file})")
        return 0
    tok = create_token(ctx.db, ctx.verifier.audit, "admin", "admin", actor="init")
    _write_secret(tok_file, tok)
    trust = {"baseline_authority": {ctx.admin.key_id: ctx.admin.public_b64},
             "verifier": {ctx.vkey.key_id: ctx.vkey.public_b64}}
    (s.data_dir / "trust.json").write_text(json.dumps(trust, indent=2))
    print(f"Initialised AI-SEMES in {s.data_dir.resolve()}")
    where = "external services" if endpoints else "in-process"
    print(f"  validators ({where}): {ctx.trust.n}, quorum {ctx.trust.quorum}")
    print(f"  admin token written to {tok_file} (mode 0600)")
    print(f"  public trust anchors for agents: {s.data_dir / 'trust.json'}")
    return 0


def cmd_serve(args):
    import uvicorn

    from .api.app import create_app
    from .runtime import build_context
    s = _settings(args)
    if not (s.data_dir / "admin.token").exists():
        print("Not initialised. Run: aisemes init --data-dir", s.data_dir, file=sys.stderr)
        return 2
    endpoints = json.loads(Path(args.validator_endpoints).read_text()) if args.validator_endpoints else None
    vtoken = os.environ.get("AISEMES_VALIDATOR_TOKEN")
    ctx = build_context(s, endpoints, vtoken, verify_tls=args.ca or True)
    app = create_app(ctx)
    if os.environ.get("AISEMES_MQTT_HOST"):
        from .pubsub import MqttBroker
        broker = MqttBroker(os.environ["AISEMES_MQTT_HOST"], int(os.environ.get("AISEMES_MQTT_PORT", "8883")),
                            "verifier", ca=args.ca, cert=os.environ.get("AISEMES_MQTT_CERT"),
                            key=os.environ.get("AISEMES_MQTT_KEY"))
        ctx.attach_mqtt(broker)
        print("subscribed to node events over MQTT/TLS")
    ctx.start()
    ssl_kw = {}
    if args.tls_cert and args.tls_key:
        ssl_kw = {"ssl_certfile": args.tls_cert, "ssl_keyfile": args.tls_key}
        if args.ca:
            ssl_kw["ssl_ca_certs"] = args.ca
    elif not args.insecure_dev:
        print("Refusing to serve without TLS. Provide --tls-cert/--tls-key or --insecure-dev (localhost only).",
              file=sys.stderr)
        return 2
    elif args.host not in ("127.0.0.1", "localhost", "::1"):
        print("--insecure-dev is only allowed on a loopback address.", file=sys.stderr)
        return 2
    print(f"AI-SEMES verifier on {'https' if ssl_kw else 'http'}://{args.host}:{args.port}  (dashboard at /)")
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level.lower(), **ssl_kw)
    ctx.stop()
    return 0


def cmd_validator(args):
    import uvicorn

    from .api.validator_app import create_validator_app
    from .consensus.validator import ByzantineValidator, Trust, Validator
    from .crypto import SigningKey
    trust_doc = json.loads(Path(args.trust).read_text())
    trust = Trust(trust_doc["admin_keys"], trust_doc["proposer_keys"],
                  {k: tuple(v) for k, v in trust_doc["validator_keys"].items()})
    key = SigningKey.load(args.key)
    if args.byzantine:  # fault-injection experiments only
        v = ByzantineValidator(args.id, key, trust, ledger_path=args.ledger, behaviour=args.byzantine)
    else:
        v = Validator(args.id, key, trust, ledger_path=args.ledger)
    token = os.environ.get("AISEMES_VALIDATOR_TOKEN", "")
    app = create_validator_app(v, token)
    ssl_kw = {"ssl_certfile": args.tls_cert, "ssl_keyfile": args.tls_key} if args.tls_cert else {}
    if args.ca and ssl_kw:
        ssl_kw.update(ssl_ca_certs=args.ca, ssl_cert_reqs=ssl.CERT_OPTIONAL)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning", **ssl_kw)
    return 0


def cmd_token(args):
    from .runtime import build_context, create_token
    ctx = build_context(_settings(args))
    tok = create_token(ctx.db, ctx.verifier.audit, args.name, args.role, args.subject, actor="cli")
    print(tok)
    return 0


def cmd_audit_verify(args):
    from .audit import AuditLog
    from .db import Database
    s = _settings(args)
    ok, bad = AuditLog(Database(s.resolved_db_url)).verify_chain()
    print("audit chain intact" if ok else f"audit chain BROKEN at seq {bad}")
    return 0 if ok else 1


# ------------------------------------------------------------------- keys
def cmd_keygen(args):
    from .crypto import SigningKey
    k = SigningKey.generate()
    k.save(args.out)
    print(json.dumps({"key_file": str(args.out), "key_id": k.key_id, "public_key": k.public_b64}, indent=2))
    return 0


def cmd_tls(args):
    from .tlsutil import make_ca, make_leaf
    out = Path(args.out)
    ca_key, ca_cert = make_ca(out)
    for spec in args.leaf:
        name, _, hosts = spec.partition("=")
        make_leaf(out, name, (hosts or name).split(","), ca_key, ca_cert)
    print(f"Dev CA and {len(args.leaf)} certificate(s) written to {out}")
    return 0


# ---------------------------------------------------------- node / manifest
def _client(args):
    import httpx
    tok = args.token or os.environ.get("AISEMES_TOKEN")
    if not tok:
        raise SystemExit("token required (--token or AISEMES_TOKEN)")
    return httpx.Client(base_url=args.server, headers={"Authorization": f"Bearer {tok}"},
                        verify=verify_param(args.ca or True), timeout=30)


def cmd_node_enrol(args):
    from .crypto import SigningKey
    key = SigningKey.load(args.key)
    c = _client(args)
    r = c.post("/api/v1/nodes", json={"node_id": args.node_id, "public_key": key.public_b64, "owner": args.owner,
                                      "platform": args.platform})
    if r.status_code != 201:
        print(f"enrolment failed: {r.status_code} {r.text}", file=sys.stderr)
        return 1
    d = r.json()
    cfg = {"server": args.server, "node_id": args.node_id, "key": str(Path(args.key).resolve()),
           "root": str(Path(args.root).resolve()), "ca": args.ca,
           "trusted_admin_keys": {d["baseline_authority"]["key_id"]: d["baseline_authority"]["public_key"]},
           "trusted_verifier_keys": {d["verifier"]["key_id"]: d["verifier"]["public_key"]}}
    Path(args.config).write_text(yaml.safe_dump(cfg, sort_keys=False))
    _write_secret(Path(args.config).with_suffix(".token"), d["agent_token"])
    print(f"Enrolled {args.node_id} (key {d['key_id']}). Agent config: {args.config}")
    return 0


def cmd_manifest_push(args):
    from .crypto import hash_file
    spec = yaml.safe_load(Path(args.services).read_text())
    root = Path(args.root)
    arts = []
    for sid, sv in spec["services"].items():
        crit = sv.get("criticality", "mandatory")
        for rel in sv["files"]:
            fp = root / rel
            if not fp.is_file():
                print(f"missing artefact: {fp}", file=sys.stderr)
                return 1
            arts.append({"path": rel, "service_id": sid, "expected_hash": hash_file(fp), "criticality": crit,
                         "permitted_version": str(sv.get("version", ""))})
    c = _client(args)
    r = c.post("/api/v1/manifests", json={"node_id": args.node_id, "version": args.version, "artefacts": arts})
    if r.status_code != 201:
        print(f"manifest rejected: {r.status_code} {r.text}", file=sys.stderr)
        return 1
    m = r.json()
    print(f"Signed manifest {m['body']['manifest_id']} v{m['body']['version']} with {len(arts)} artefacts")
    return 0


def cmd_agent_run(args):
    from .agent.daemon import AgentDaemon
    from .crypto import SigningKey
    cfg = yaml.safe_load(Path(args.config).read_text())
    token = Path(args.config).with_suffix(".token").read_text().strip()
    mqtt = None
    if cfg.get("mqtt"):
        from .pubsub import MqttBroker
        m = cfg["mqtt"]
        mqtt = MqttBroker(m["host"], int(m.get("port", 8883)), cfg["node_id"], ca=cfg.get("ca"), cert=m["cert"],
                          key=m["key"])
    d = AgentDaemon(cfg["server"], token, cfg["node_id"], SigningKey.load(cfg["key"]), cfg["root"],
                    cfg["trusted_admin_keys"], cfg["trusted_verifier_keys"], verify_tls=cfg.get("ca") or True,
                    poll_s=args.poll, mqtt=mqtt)
    print(f"agent {cfg['node_id']} running; measuring {len(d.agent.manifest.body.artefacts)} artefacts")
    try:
        d.run()
    except KeyboardInterrupt:
        d.stop()
    return 0


def cmd_launch(args):
    from .agent.launcher import LaunchBlocked, LaunchGate
    from .manifest import SignedManifest
    import httpx
    cfg = yaml.safe_load(Path(args.config).read_text())
    token = Path(args.config).with_suffix(".token").read_text().strip()
    c = httpx.Client(base_url=cfg["server"], headers={"Authorization": f"Bearer {token}"},
                     verify=verify_param(cfg.get("ca") or True))
    m = SignedManifest.model_validate(c.get(f"/api/v1/nodes/{cfg['node_id']}/manifest").json())
    gate = LaunchGate(cfg["root"], m, cfg["trusted_admin_keys"], cfg["node_id"])
    try:
        r = gate.launch(args.service, args.executable, args.args, timeout=None, capture=False,
                        interpreter=args.interpreter.split() if args.interpreter else None)
    except LaunchBlocked as e:
        print(f"BLOCKED: {e.reasons}", file=sys.stderr)
        return 3
    return r.returncode


def cmd_models_train(args):
    from .ai.datasets import LOADERS
    from .ai.governance import ModelRegistry
    from .ai.models import Detector
    from .ai.risk import PercentileCalibrator
    from .audit import AuditLog
    from .db import Database
    s = _settings(args)
    db = Database(s.resolved_db_url)
    ds = LOADERS[args.dataset](seed=args.seed)
    det = Detector(args.model, seed=args.seed).fit(ds.train.X.values, ds.train.y, ds.val.X.values, ds.val.y,
                                                   features=ds.features)
    cal = PercentileCalibrator().fit(det.score(ds.val.X.values[ds.val.y == 0]))
    reg = ModelRegistry(db, AuditLog(db), s.data_dir / "models")
    mid = reg.register(det, args.version, ds.version(), actor="cli", calibrator=cal)
    print(f"registered {mid} (threshold {det.threshold:.5g}); approve and deploy it via the API or dashboard")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aisemes", description="AI-SEMES software remote attestation")
    ap.add_argument("--log-level", default="INFO")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def dd(p):
        p.add_argument("--data-dir", default=os.environ.get("AISEMES_DATA_DIR", "./var"))

    p = sub.add_parser("init", help="create keys, database and admin token")
    dd(p)
    p.add_argument("--validators", type=int, default=4)
    p.add_argument("--validator-endpoints", help="JSON file {validator_id: https://host:port} (external validators)")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("serve", help="run the verifier API, scheduler and dashboard")
    dd(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--ca", help="CA bundle for mutual TLS / validator connections")
    p.add_argument("--validator-endpoints", help="JSON file {validator_id: https://host:port}")
    p.add_argument("--insecure-dev", action="store_true", help="plain HTTP on loopback for local development")
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("validator", help="run one validator service")
    p.add_argument("--id", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--trust", required=True, help="trust.json with admin/proposer/validator keys")
    p.add_argument("--ledger", required=True)
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=9443)
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--ca")
    p.add_argument("--byzantine", choices=["accept_all", "reject_all", "silent", "bad_sig", "wrong_id"],
                   help="fault injection for experiments (never in production)")
    p.set_defaults(fn=cmd_validator)

    p = sub.add_parser("token", help="create an API token")
    dd(p)
    p.add_argument("--name", required=True)
    p.add_argument("--role", required=True, choices=["admin", "analyst", "evaluator", "auditor", "agent"])
    p.add_argument("--subject")
    p.set_defaults(fn=cmd_token)

    p = sub.add_parser("audit-verify", help="verify the hash chain of the audit log")
    dd(p)
    p.set_defaults(fn=cmd_audit_verify)

    p = sub.add_parser("keygen", help="generate an Ed25519 signing key (0600)")
    p.add_argument("--out", required=True, type=Path)
    p.set_defaults(fn=cmd_keygen)

    p = sub.add_parser("tls", help="create a development CA and certificates")
    p.add_argument("--out", required=True)
    p.add_argument("--leaf", nargs="+", default=[], help="name=host1,host2 ...")
    p.set_defaults(fn=cmd_tls)

    for name, fn, extra in (("enrol", cmd_node_enrol, True), ("manifest", cmd_manifest_push, False)):
        p = sub.add_parser(name, help="enrol a node" if extra else "hash files and push a signed manifest")
        p.add_argument("--server", required=True)
        p.add_argument("--token")
        p.add_argument("--ca")
        p.add_argument("--node-id", required=True)
        p.add_argument("--root", required=True)
        if extra:
            p.add_argument("--key", required=True)
            p.add_argument("--owner", required=True)
            p.add_argument("--platform", default="")
            p.add_argument("--config", default="agent.yaml")
        else:
            p.add_argument("--services", required=True, help="YAML: services: {id: {files: [...]}}")
            p.add_argument("--version", type=int, required=True)
        p.set_defaults(fn=fn)

    p = sub.add_parser("agent", help="run the prover agent")
    p.add_argument("--config", default="agent.yaml")
    p.add_argument("--poll", type=float, default=1.0)
    p.set_defaults(fn=cmd_agent_run)

    p = sub.add_parser("launch", help="start a managed service through the launch gate")
    p.add_argument("--config", default="agent.yaml")
    p.add_argument("--service", required=True)
    p.add_argument("--executable", required=True, help="manifest-listed path relative to the node root")
    p.add_argument("--interpreter", help='e.g. "python3" for scripts')
    p.add_argument("args", nargs="*")
    p.set_defaults(fn=cmd_launch)

    p = sub.add_parser("train", help="train and register an anomaly model on a public dataset")
    dd(p)
    p.add_argument("--dataset", required=True,
                   choices=["nbaiot", "ciciot2023", "toniot_network", "toniot_process", "toniot_memory"])
    p.add_argument("--model", required=True,
                   choices=["IsolationForest", "OneClassSVM", "Autoencoder", "RandomForest", "XGBoost"])
    p.add_argument("--version", default="1.0")
    p.add_argument("--seed", type=int, default=0)
    p.set_defaults(fn=cmd_models_train)

    args = ap.parse_args(argv)
    args.log_level = args.log_level.upper()
    logging.basicConfig(level=args.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return args.fn(args) or 0


if __name__ == "__main__":
    sys.exit(main())
