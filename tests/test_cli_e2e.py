"""End-to-end CLI test with real processes (operator workflow of the user guide).

init -> tls -> serve (HTTPS) -> keygen -> enrol -> manifest -> agent daemon ->
PASS -> tamper -> FAIL -> audit-verify.  Marked integration (spawns servers).
"""

import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from aisemes.artefacts import ALPINE_ROOT
from aisemes.tlsutil import verify_param

pytestmark = pytest.mark.integration
EXE = [sys.executable, "-m", "aisemes.cli"]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(*args, env=None):
    r = subprocess.run(EXE + list(args), capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


def wait_decision(c, node, status, timeout=60):
    t0 = time.time()
    while time.time() - t0 < timeout:
        items = c.get(f"/api/v1/nodes/{node}/status").json()["recent_decisions"]
        if any(x["status"] == status for x in items):
            return items
        time.sleep(0.5)
    raise AssertionError(f"no {status} decision for {node}")


def test_cli_operator_workflow(tmp_path):
    env = {**os.environ, "AISEMES_BASE_INTERVAL_S": "20", "AISEMES_MIN_INTERVAL_S": "2",
           "AISEMES_DATA_DIR": str(tmp_path / "srv")}
    data = tmp_path / "srv"
    run("init", "--data-dir", str(data), env=env)
    run("tls", "--out", str(tmp_path / "pki"), "--leaf", "verifier=localhost,127.0.0.1", env=env)
    port = free_port()
    srv = subprocess.Popen(EXE + ["serve", "--data-dir", str(data), "--host", "127.0.0.1", "--port", str(port),
                                  "--tls-cert", str(tmp_path / "pki" / "verifier.crt"),
                                  "--tls-key", str(tmp_path / "pki" / "verifier.key")],
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    agent = None
    try:
        url = f"https://127.0.0.1:{port}"
        ca = str(tmp_path / "pki" / "ca.crt")
        tok = (data / "admin.token").read_text().strip()
        c = httpx.Client(base_url=url, verify=verify_param(ca), headers={"Authorization": f"Bearer {tok}"})
        for _ in range(100):
            try:
                if c.get("/healthz").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        else:
            raise AssertionError(srv.stdout.read() if srv.poll() is not None else "server not up")
        root = tmp_path / "node"
        shutil.copytree(ALPINE_ROOT, root, symlinks=True)
        (tmp_path / "services.yaml").write_text(
            "services:\n  config:\n    files: [etc/passwd, etc/group, etc/hostname]\n"
            "  busybox:\n    files: [bin/busybox]\n")
        run("keygen", "--out", str(tmp_path / "node.key"), env=env)
        run("enrol", "--server", url, "--ca", ca, "--token", tok, "--node-id", "edge-01", "--root", str(root),
            "--key", str(tmp_path / "node.key"), "--owner", "lab", "--platform", "alpine",
            "--config", str(tmp_path / "agent.yaml"), env=env)
        out = run("manifest", "--server", url, "--ca", ca, "--token", tok, "--node-id", "edge-01",
                  "--root", str(root), "--services", str(tmp_path / "services.yaml"), "--version", "1", env=env)
        assert "4 artefacts" in out
        agent = subprocess.Popen(EXE + ["agent", "--config", str(tmp_path / "agent.yaml"), "--poll", "0.5"],
                                 env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        c.post("/api/v1/challenges", json={"node_id": "edge-01"})
        wait_decision(c, "edge-01", "PASS")
        with open(root / "etc" / "passwd", "a") as fh:
            fh.write("backdoor:x:0:0::/root:/bin/sh\n")
        c.post("/api/v1/challenges", json={"node_id": "edge-01"})
        items = wait_decision(c, "edge-01", "FAIL")
        fail = next(x for x in items if x["status"] == "FAIL")
        assert any("etc/passwd" in r for r in fail["reasons"])
        # an analyst token cannot enrol nodes (RBAC)
        atok = run("token", "--data-dir", str(data), "--name", "ana", "--role", "analyst", env=env).strip().split()[-1]
        r = httpx.post(f"{url}/api/v1/nodes", verify=verify_param(ca), headers={"Authorization": f"Bearer {atok}"},
                       json={"node_id": "x", "public_key": "A" * 43 + "=", "owner": "o", "platform": "p"})
        assert r.status_code == 403
    finally:
        for p in (agent, srv):
            if p is not None:
                p.send_signal(signal.SIGINT)
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
    assert "audit chain intact" in run("audit-verify", "--data-dir", str(data), env=env)
