"""Generate PKI, signing keys and trust anchors for the Docker Compose deployment.

Usage:  python scripts/bootstrap_deployment.py --out deploy --validators 4 --nodes node-1 node-2
Creates (all private keys 0600):
  deploy/certs/            CA, verifier, validator-i, node-i certificates (TLS 1.3 / mTLS)
  deploy/certs-broker/     broker certificate for the Mosquitto container
  deploy/validators/       validator Ed25519 signing keys
  deploy/verifier-data/    verifier data dir: baseline-authority + verifier keys, validators.json
  deploy/trust.json        trust anchors loaded by every validator
  deploy/endpoints.json    validator HTTPS endpoints for the verifier
  .env                     random POSTGRES_PASSWORD and AISEMES_VALIDATOR_TOKEN
"""

import argparse
import json
import os
import secrets
import shutil
from pathlib import Path

from aisemes.crypto import SigningKey
from aisemes.tlsutil import make_ca, make_leaf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="deploy")
    ap.add_argument("--validators", type=int, default=4)
    ap.add_argument("--nodes", nargs="+", default=["node-1", "node-2"])
    a = ap.parse_args()
    out = Path(a.out)
    if out.exists():
        raise SystemExit(f"{out} exists; remove it to re-bootstrap")
    certs = out / "certs"
    ca_key, ca_cert = make_ca(certs)
    make_leaf(certs, "verifier", ["verifier", "localhost", "127.0.0.1"], ca_key, ca_cert)
    vids = [f"validator-{i}" for i in range(a.validators)]
    for v in vids:
        make_leaf(certs, v, [v, "localhost"], ca_key, ca_cert)
    for n in a.nodes:
        make_leaf(certs, n, [n], ca_key, ca_cert)
    bc = out / "certs-broker"
    bc.mkdir(parents=True)
    make_leaf(bc, "broker", ["mosquitto", "localhost", "127.0.0.1"], ca_key, ca_cert, client=False)
    shutil.copy(certs / "ca.crt", bc / "ca.crt")
    for f in bc.iterdir():  # read by the unprivileged mosquitto user inside its container
        os.chmod(f, 0o644)
    vd = out / "verifier-data"
    (vd / "keys").mkdir(parents=True)
    admin = SigningKey.generate()
    admin.save(vd / "keys" / "baseline-authority.key")
    verifier = SigningKey.generate()
    verifier.save(vd / "keys" / "verifier.key")
    (out / "validators").mkdir()
    vpub = {}
    for v in vids:
        k = SigningKey.generate()
        k.save(out / "validators" / f"{v}.key")
        vpub[v] = {"key_id": k.key_id, "public_key": k.public_b64}
    (vd / "validators.json").write_text(json.dumps(vpub, indent=2))
    trust = {"admin_keys": {admin.key_id: admin.public_b64},
             "proposer_keys": {verifier.key_id: verifier.public_b64},
             "validator_keys": {v: [p["key_id"], p["public_key"]] for v, p in vpub.items()}}
    (out / "trust.json").write_text(json.dumps(trust, indent=2))
    (out / "endpoints.json").write_text(json.dumps({v: f"https://{v}:9443" for v in vids}, indent=2))
    (out / "nodes").mkdir()
    env = Path(".env")
    fd = os.open(env, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(f"POSTGRES_PASSWORD={secrets.token_hex(16)}\nAISEMES_VALIDATOR_TOKEN={secrets.token_hex(32)}\n")
    print(f"bootstrapped {out}: {len(vids)} validators, nodes {a.nodes}; secrets in .env")


if __name__ == "__main__":
    main()
