"""Integration with real infrastructure: Mosquitto (mTLS + ACL), PostgreSQL, validators over HTTPS."""

import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
import uuid
from pathlib import Path

import pytest

from aisemes.config import Settings
from aisemes.crypto import SigningKey
from aisemes.testbed import build_testbed

pytestmark = pytest.mark.integration
DOCKER = shutil.which("docker")
REPO = Path(__file__).resolve().parents[1]


def docker_ok() -> bool:
    if not DOCKER:
        return False
    return subprocess.run([DOCKER, "info"], capture_output=True).returncode == 0


needs_docker = pytest.mark.skipif(not docker_ok(), reason="Docker daemon not available")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ------------------------------------------------------------- Mosquitto
@pytest.fixture(scope="module")
def mosquitto(tmp_path_factory):
    from aisemes.tlsutil import make_ca, make_leaf
    d = tmp_path_factory.mktemp("mqtt")
    certs = d / "certs"
    ca_key, ca_cert = make_ca(certs)
    make_leaf(certs, "broker", ["localhost", "127.0.0.1"], ca_key, ca_cert)
    for n in ("verifier", "node-1", "node-2"):
        make_leaf(certs, n, [n], ca_key, ca_cert)
    for f in certs.iterdir():  # test-only copy readable by the container's mosquitto user
        os.chmod(f, 0o644)
    port = free_port()
    name = f"aisemes-mqtt-{uuid.uuid4().hex[:8]}"
    subprocess.run([DOCKER, "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:8883",
                    "-v", f"{certs}:/mosquitto/certs:ro",
                    "-v", f"{REPO / 'docker' / 'mosquitto'}:/mosquitto/config:ro",
                    "eclipse-mosquitto:2.0"], check=True, capture_output=True)
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.1)
    time.sleep(0.5)
    yield {"port": port, "certs": certs, "name": name}
    subprocess.run([DOCKER, "rm", "-f", name], capture_output=True)


def mqtt_client(m, who):
    from aisemes.pubsub import MqttBroker
    c = m["certs"]
    return MqttBroker("127.0.0.1", m["port"], f"{who}-{uuid.uuid4().hex[:6]}", ca=str(c / "ca.crt"),
                      cert=str(c / f"{who}.crt"), key=str(c / f"{who}.key"))


@needs_docker
def test_mqtt_signed_events_over_mutual_tls(mosquitto, tb, node):
    from aisemes.pubsub import event_publisher, event_subscriber
    received = []
    ver = mqtt_client(mosquitto, "verifier")
    event_subscriber(ver, lambda ev: received.append(tb.verifier.handle_event(ev)))
    time.sleep(0.3)
    pub = mqtt_client(mosquitto, "node-1")
    ag = tb.agents[node]
    ag.publish = event_publisher(pub, "node-1")
    ag.emit("file_changed", {"path": "etc/passwd", "criticality": "mandatory"})
    ag.emit("heartbeat")
    t0 = time.time()
    while len(received) < 2 and time.time() - t0 < 5:
        time.sleep(0.05)
    assert received == [(True, "OK"), (True, "OK")]
    pub.close()
    ver.close()


@needs_docker
def test_mqtt_acl_blocks_cross_node_publication(mosquitto, tb, node):
    from aisemes.pubsub import event_subscriber
    received = []
    ver = mqtt_client(mosquitto, "verifier")
    event_subscriber(ver, lambda ev: received.append(ev))
    time.sleep(0.3)
    intruder = mqtt_client(mosquitto, "node-2")  # authenticated, but publishes on node-1's topic
    ev = tb.agents[node].make_event("heartbeat")
    try:
        intruder.publish("node-2", "aisemes/v1/events/node-1", ev.model_dump_json().encode())
    except Exception:
        pass  # MQTT 3.1.1 brokers silently drop ACL-denied publishes
    time.sleep(1.0)
    assert received == []
    intruder.close()
    ver.close()


@needs_docker
def test_mqtt_rejects_client_without_certificate(mosquitto):
    import paho.mqtt.client as mqtt
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="anon")
    c.tls_set(ca_certs=str(mosquitto["certs"] / "ca.crt"), cert_reqs=ssl.CERT_REQUIRED)
    with pytest.raises((ssl.SSLError, OSError, ConnectionError)):
        c.connect("127.0.0.1", mosquitto["port"], keepalive=5)
        c.loop_start()
        time.sleep(1)
        c.loop_stop()
        if not c.is_connected():
            raise ConnectionError("rejected")


@needs_docker
def test_mqtt_rejects_tls12_client(mosquitto):
    ctx = ssl.create_default_context(cafile=str(mosquitto["certs"] / "ca.crt"))
    ctx.load_cert_chain(str(mosquitto["certs"] / "node-1.crt"), str(mosquitto["certs"] / "node-1.key"))
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ssl.SSLError):
        with socket.create_connection(("127.0.0.1", mosquitto["port"]), timeout=3) as s:
            with ctx.wrap_socket(s, server_hostname="localhost"):
                pass


# ------------------------------------------------------------ PostgreSQL
@pytest.fixture(scope="module")
def postgres():
    port = free_port()
    pw = uuid.uuid4().hex
    name = f"aisemes-pg-{uuid.uuid4().hex[:8]}"
    subprocess.run([DOCKER, "run", "-d", "--rm", "--name", name, "-e", f"POSTGRES_PASSWORD={pw}",
                    "-e", "POSTGRES_DB=aisemes", "-p", f"127.0.0.1:{port}:5432",
                    "--tmpfs", "/var/lib/postgresql/data:rw,size=512m", "postgres:16-alpine"],
                   check=True, capture_output=True)
    url = f"postgresql+psycopg://postgres:{pw}@127.0.0.1:{port}/aisemes"
    import sqlalchemy
    for _ in range(120):
        try:
            sqlalchemy.create_engine(url).connect().close()
            break
        except Exception:
            time.sleep(0.5)
    yield url
    subprocess.run([DOCKER, "rm", "-f", name], capture_output=True)


@needs_docker
def test_full_protocol_on_postgresql(postgres, tmp_path, alpine, small_services):
    tb = build_testbed(tmp_path / "s", n_validators=4, db_url=postgres)
    tb.add_node("pg-node", alpine, small_services, tmp_path / "nodes")
    r = tb.attest("pg-node")
    assert r.status == "PASS" and r.finality == "final"
    ch = tb.verifier.issue_challenge("pg-node")
    ev = tb.agents["pg-node"].answer(ch)
    results = []
    ths = [threading.Thread(target=lambda: results.append(tb.verifier.submit_evidence(ev, finalise=False).status))
           for _ in range(6)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert results.count("PASS") == 1  # atomic nonce consumption on PostgreSQL too
    assert tb.verifier.audit.verify_chain()[0]


# ---------------------------------------------------- validators over TLS
def _serve(app, port, cert, key):
    import uvicorn
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", ssl_certfile=str(cert),
                         ssl_keyfile=str(key))
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    return srv, th


def test_validators_as_https_services(tmp_path, alpine, small_services):
    from aisemes.api.validator_app import create_validator_app
    from aisemes.consensus.coordinator import Coordinator, HttpTransport
    from aisemes.consensus.validator import Trust, Validator
    from aisemes.tlsutil import make_ca, make_leaf

    certs = tmp_path / "certs"
    ca_key, ca_cert = make_ca(certs)
    cert, key = make_leaf(certs, "validators", ["localhost", "127.0.0.1"], ca_key, ca_cert)
    tb = build_testbed(tmp_path / "s", n_validators=4)
    token = uuid.uuid4().hex + uuid.uuid4().hex
    servers, endpoints = [], {}
    for v in tb.validators:
        port = free_port()
        servers.append(_serve(create_validator_app(v, token), port, cert, key))
        endpoints[v.id] = f"https://127.0.0.1:{port}"
    tr = HttpTransport(endpoints, token=token, verify_tls=str(certs / "ca.crt"))
    tb.verifier.coordinator = Coordinator(tr, tb.trust, vote_timeout_s=3)
    tb.add_node("n", alpine, small_services, tmp_path / "nodes")
    r = tb.attest("n")
    assert r.status == "PASS" and r.finality == "final"
    assert all(v.ledger.height == 1 for v in tb.validators)
    # wrong bearer token is refused by every validator
    bad = HttpTransport(endpoints, token="x" * 32, verify_tls=str(certs / "ca.crt"))
    with pytest.raises(Exception):
        bad.request_vote("validator-0", None or _dummy_bundle(tb), 2)
    # one validator down: still final (f = 1)
    servers[0][0].should_exit = True
    servers[0][1].join(5)
    (tb.roots["n"] / "etc" / "group").write_text("tampered\n")
    r = tb.attest("n")
    assert r.status == "FAIL" and r.finality == "final"
    # two validators down: no quorum
    servers[1][0].should_exit = True
    servers[1][1].join(5)
    (tb.roots["n"] / "etc" / "hostname").write_text("tampered\n")
    r = tb.attest("n")
    assert r.finality == "pending"
    for s, th in servers[2:]:
        s.should_exit = True
        th.join(5)


def _dummy_bundle(tb):
    from tests.test_consensus import make_bundle
    return make_bundle(tb, "n")
