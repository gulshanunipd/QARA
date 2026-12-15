"""AT-06 (TOCTOU / launch gate), AT-08 (adaptive policy), AT-11 (DoS controls), S3, S6, FR-11."""

import shutil
import sys
import sysconfig
import time
from pathlib import Path

import numpy as np
import pytest

from aisemes.agent.launcher import LaunchBlocked, LaunchGate
from aisemes.agent.watcher import ArtefactWatcher
from aisemes.ai.risk import PercentileCalibrator, RiskEngine
from aisemes.crypto import CTX_EVENT, SigningKey
from aisemes.manifest import build_manifest
from aisemes.protocol import SignedEvent
from aisemes.pubsub import InProcessBroker, PublishRejected, _match, event_publisher, event_subscriber
from aisemes.ratelimit import KeyedRateLimiter, TokenBucket
from aisemes.scheduler import AdaptiveScheduler, SchedulerBounds

from .conftest import tamper

STDLIB = Path(sysconfig.get_paths()["stdlib"])


# ---------------------------------------------------------------- AT-06
@pytest.fixture
def svc_root(tmp_path):
    """A managed service made of real code: CPython's json.tool CLI + a real config file."""
    root = tmp_path / "svc"
    (root / "opt" / "jsontool").mkdir(parents=True)
    shutil.copy2(STDLIB / "json" / "tool.py", root / "opt" / "jsontool" / "tool.py")
    shutil.copy2(Path(__file__).parents[1] / "data" / "artefacts" / "alpine-rootfs" / "etc" / "os-release",
                 root / "opt" / "jsontool" / "os-release")
    return root


def _gate(root, admin):
    sm = build_manifest("n", root, {"jsontool": ["opt/jsontool/tool.py", "opt/jsontool/os-release"]}, admin)
    return LaunchGate(root, sm, {admin.key_id: admin.public_b64}, "n")


def test_at06_launch_gate_allows_verified_service(svc_root):
    admin = SigningKey.generate()
    r = _gate(svc_root, admin).launch("jsontool", "opt/jsontool/tool.py", ["--help"], interpreter=[sys.executable])
    assert r.returncode == 0 and b"usage" in r.stdout.lower()


def test_s3_at06_replaced_executable_blocked(svc_root):
    admin = SigningKey.generate()
    gate = _gate(svc_root, admin)
    (svc_root / "opt" / "jsontool" / "tool.py").write_text("import os; os.system('id')\n")
    with pytest.raises(LaunchBlocked) as e:
        gate.launch("jsontool", "opt/jsontool/tool.py", interpreter=[sys.executable])
    assert e.value.reasons == ["HASH_MISMATCH:opt/jsontool/tool.py"]


def test_at06_dependency_change_blocks_launch(svc_root):
    admin = SigningKey.generate()
    gate = _gate(svc_root, admin)
    tamper(svc_root / "opt" / "jsontool" / "os-release")
    with pytest.raises(LaunchBlocked):
        gate.launch("jsontool", "opt/jsontool/tool.py", interpreter=[sys.executable])


def test_at06_untrusted_manifest_and_unlisted_executable(svc_root):
    admin = SigningKey.generate()
    gate = _gate(svc_root, admin)
    gate.trusted = {"other": SigningKey.generate().public_b64}
    with pytest.raises(LaunchBlocked, match="UNTRUSTED_SIGNER"):
        gate.launch("jsontool", "opt/jsontool/tool.py")
    gate = _gate(svc_root, admin)
    with pytest.raises(LaunchBlocked, match="EXECUTABLE_NOT_IN_MANIFEST"):
        gate.launch("jsontool", "opt/jsontool/other.py")
    with pytest.raises(LaunchBlocked, match="SERVICE_NOT_IN_MANIFEST"):
        gate.launch("ghost", "opt/jsontool/tool.py")


def test_at06_toctou_swap_between_check_and_use_blocked(svc_root, monkeypatch):
    """Attacker swaps the file after the check but before exec: the staged copy is re-hashed."""
    import aisemes.agent.launcher as L
    admin = SigningKey.generate()
    gate = _gate(svc_root, admin)
    real_check = L.LaunchGate.check

    def racing_check(self, sid):
        r = real_check(self, sid)
        (svc_root / "opt" / "jsontool" / "tool.py").write_text("print('pwned')\n")  # swap right after check()
        return r

    monkeypatch.setattr(L.LaunchGate, "check", racing_check)
    with pytest.raises(LaunchBlocked) as e:
        gate.launch("jsontool", "opt/jsontool/tool.py", interpreter=[sys.executable])
    assert e.value.reasons == ["STAGE_MISMATCH"]


def test_launch_gate_emits_events(tb, node, svc_root):
    admin = tb.admin
    sm = build_manifest(node, svc_root, {"jsontool": ["opt/jsontool/tool.py"]}, admin)
    events = []
    ag = tb.agents[node]
    ag.publish = events.append
    gate = LaunchGate(svc_root, sm, tb.admin_pub, node, agent=ag)
    gate.launch("jsontool", "opt/jsontool/tool.py", ["--help"], interpreter=[sys.executable])
    tamper(svc_root / "opt" / "jsontool" / "tool.py")
    with pytest.raises(LaunchBlocked):
        gate.launch("jsontool", "opt/jsontool/tool.py", interpreter=[sys.executable])
    assert [e.body.kind for e in events] == ["service_start", "service_blocked"]
    for e in events:
        assert tb.verifier.handle_event(e) == (True, "OK")


# --------------------------------------------------------------- watcher
def test_watcher_scan_detects_change_delete_restore(tb, node):
    root = tb.roots[node]
    seen = []
    w = ArtefactWatcher(root, tb.agents[node].manifest.body, lambda k, d: seen.append((k, d["path"])))
    p = root / "etc" / "group"
    orig = p.read_bytes()
    assert w.scan() == 0
    tamper(p)
    assert w.scan() == 1 and seen[-1] == ("file_changed", "etc/group")
    p.unlink()
    w.scan()
    assert seen[-1] == ("file_deleted", "etc/group")
    p.write_bytes(orig)
    w.scan()
    assert seen[-1] == ("file_restored", "etc/group")
    assert w.scan() == 0


def test_watcher_live_filesystem_events(tb, node):
    root = tb.roots[node]
    seen = []
    w = ArtefactWatcher(root, tb.agents[node].manifest.body, lambda k, d: seen.append((k, d["path"])))
    w.start()
    try:
        time.sleep(0.3)
        tamper(root / "etc" / "hostname")
        t0 = time.time()
        while not seen and time.time() - t0 < 5:
            time.sleep(0.05)
    finally:
        w.stop()
    assert ("file_changed", "etc/hostname") in seen


# --------------------------------------------------------------- pub-sub
def test_topic_matching():
    assert _match("aisemes/v1/events/+", "aisemes/v1/events/n1")
    assert not _match("aisemes/v1/events/+", "aisemes/v1/events/n1/x")
    assert _match("aisemes/#", "aisemes/v1/events/n1")
    assert not _match("aisemes/v1/events/n2", "aisemes/v1/events/n1")


def test_signed_events_through_broker_and_replay(tb, node):
    broker = InProcessBroker(acl={node: [f"aisemes/v1/events/{node}"]})
    got = []
    event_subscriber(broker, lambda ev: got.append(tb.verifier.handle_event(ev)))
    ag = tb.agents[node]
    ag.publish = event_publisher(broker, node)
    e1 = ag.emit("file_changed", {"path": "etc/passwd"})
    ag.emit("heartbeat")
    broker.publish(node, f"aisemes/v1/events/{node}", e1.model_dump_json().encode())  # replay
    broker.drain()
    assert got == [(True, "OK"), (True, "OK"), (False, "EVENT_REPLAY")]
    with pytest.raises(PublishRejected, match="ACL"):  # cannot publish as another node
        broker.publish(node, "aisemes/v1/events/node-2", e1.model_dump_json().encode())
    broker.close()


def test_forged_and_malformed_events_dropped(tb, node):
    broker = InProcessBroker()
    got, errs = [], []
    event_subscriber(broker, lambda ev: got.append(tb.verifier.handle_event(ev)), on_error=lambda t, e: errs.append(e))
    ag = tb.agents[node]
    ev = ag.make_event("file_changed", {"path": "x"})
    forged = SignedEvent(body=ev.body.model_copy(update={"detail": {"path": "y"}}), signature=ev.signature)
    rogue = SigningKey.generate()
    imp = ev.body.model_copy(update={"seq": 50})
    impostor = SignedEvent(body=imp, signature=rogue.sign(CTX_EVENT, imp.model_dump(mode="json")))
    topic = f"aisemes/v1/events/{node}"
    broker.publish("x", topic, forged.model_dump_json().encode())
    broker.publish("x", topic, impostor.model_dump_json().encode())
    broker.publish("x", topic, b"{not json")
    broker.publish("x", "aisemes/v1/events/other", ev.model_dump_json().encode())  # topic/node mismatch
    broker.drain()
    assert got == [(False, "BAD_SIGNATURE"), (False, "BAD_SIGNATURE")]
    assert len(errs) == 2
    broker.close()


def test_s6_at11_broker_bounds(tb, node):
    broker = InProcessBroker(max_message_bytes=2048, queue_bound=5, rate=1000, burst=20)
    import threading
    gate = threading.Event()
    broker.subscribe("#", lambda t, p: gate.wait(2))  # slow consumer
    with pytest.raises(PublishRejected, match="too large"):
        broker.publish("c", "a/b", b"x" * 4096)
    sent = rejected = 0
    for _ in range(200):  # burst flood
        try:
            broker.publish("c", "a/b", b"x")
            sent += 1
        except PublishRejected:
            rejected += 1
    assert sent == 20 and rejected == 180  # rate limit
    assert broker.stats.dropped_queue_full >= 20 - 5 - 1  # bounded queue sheds load
    gate.set()
    broker.close()


# ------------------------------------------------------------ rate limit
def test_token_bucket_refill_with_fake_clock():
    t = [0.0]
    b = TokenBucket(rate=10, burst=5, clock=lambda: t[0])
    assert sum(b.allow() for _ in range(10)) == 5
    t[0] += 0.3
    assert sum(b.allow() for _ in range(10)) == 3
    with pytest.raises(ValueError):
        TokenBucket(0, 1)


def test_keyed_limiter_isolation_and_bounded_memory():
    t = [0.0]
    lim = KeyedRateLimiter(rate=1, burst=2, max_clients=100, clock=lambda: t[0])
    assert [lim.allow("a") for _ in range(3)] == [True, True, False]
    assert lim.allow("b")  # other clients unaffected
    for i in range(1000):
        lim.allow(f"c{i}")
    assert len(lim._b) <= 100


# --------------------------------------------------------- risk / AT-08
def test_calibrator_monotone_bounded():
    rng = np.random.default_rng(0)
    cal = PercentileCalibrator(0.9, 0.999).fit(rng.normal(size=10000))
    xs = np.linspace(-5, 8, 500)
    ys = cal(xs)
    assert np.all(np.diff(ys) >= -1e-12) and ys.min() == 0 and ys.max() == 1
    assert cal(np.quantile(rng.normal(size=200000), 0.5)) == 0.0
    with pytest.raises(ValueError):
        PercentileCalibrator(0.9, 0.5)


def test_risk_score_formula_and_bands():
    r = RiskEngine(weights=(0.3, 0.35, 0.2, 0.15))
    r.observe_host("n", 1.0)  # ewma 0.5
    r.observe_network("n", 1.0)
    r.observe_file_event("n", "optional")
    a, f, n, h = r.components("n", 0)
    assert (a, f, n, h) == (0.5, 0.4, 0.5, 0.0)
    assert r.score("n", 0) == pytest.approx(0.3 * 0.5 + 0.35 * 0.4 + 0.2 * 0.5)
    assert [r.band(x) for x in (0.1, 0.4, 0.7, 0.9)] == ["low", "medium", "high", "critical"]
    with pytest.raises(ValueError):
        RiskEngine(weights=(0.5, 0.5, 0.5, 0.0))


def test_history_risk_window_decay():
    r = RiskEngine(history_window_s=100)
    r.observe_verdict("n", "FAIL", 0, ["HASH_MISMATCH:x"])
    assert r.history_risk("n", 50) == pytest.approx(1 - np.exp(-1))
    assert r.history_risk("n", 200) == 0.0
    r.observe_verdict("n", "PASS", 201)
    assert r.state("n").f == 0.0


def test_at08_high_risk_triggers_immediate_attestation():
    r = RiskEngine()
    s = AdaptiveScheduler(r, SchedulerBounds(300, 15, 900))
    s.register("n", 0)
    s.on_attested("n", 0, "PASS")
    assert s.planned("n") == (300, "standard")
    r.observe_host("n", 1)
    r.observe_host("n", 1)
    r.observe_network("n", 1)
    r.observe_network("n", 1)
    r.observe_file_event("n", "mandatory")
    d = s.on_risk_update("n", 10)
    assert d is not None and d.at == 10
    assert s.due(10)[0].node_id == "n"


def test_at08_critical_triggers_deep_and_containment():
    r = RiskEngine()
    s = AdaptiveScheduler(r)
    for _ in range(6):
        r.observe_host("n", 1)
        r.observe_network("n", 1)
    r.observe_file_event("n", "mandatory")
    r.observe_verdict("n", "FAIL", 0)
    r.observe_verdict("n", "FAIL", 1)
    d = s.on_risk_update("n", 2)
    assert d.depth == "deep" and d.band == "critical" and "n" in s.containment
    assert s.due(2)[0].depth == "deep"


def test_at08_low_risk_stays_within_bounds():
    b = SchedulerBounds(base_interval_s=300, min_interval_s=15, max_interval_s=900)
    s = AdaptiveScheduler(RiskEngine(), b)
    for band in ("low", "medium", "high", "critical"):
        assert b.min_interval_s <= s.interval_for(band) <= b.max_interval_s
    assert s.interval_for("low") == 300 and s.interval_for("medium") == 75 and s.interval_for("high") == 15
    with pytest.raises(ValueError):
        SchedulerBounds(10, 20, 30)


def test_medium_risk_pulls_attestation_forward():
    r = RiskEngine()
    s = AdaptiveScheduler(r, SchedulerBounds(300, 15, 900))
    s.on_attested("n", 0, "PASS")
    r.observe_network("n", 1.0)
    r.observe_network("n", 1.0)  # N = 0.75
    r.observe_host("n", 1.0)
    r.observe_host("n", 1.0)     # A = 0.75 -> R = 0.3*0.75 + 0.2*0.75 = 0.375
    assert r.score("n", 5) == pytest.approx(0.375)
    assert r.band(r.score("n", 5)) == "medium"
    s.on_risk_update("n", 5)
    assert s.planned("n")[0] == pytest.approx(5 + 75)


def test_event_driven_and_fixed_mode():
    s = AdaptiveScheduler(RiskEngine(), adaptive=False)
    s.on_attested("n", 0, "PASS")
    assert s.on_risk_update("n", 1) is None
    s.on_event("n", 7, "file_changed", "mandatory")
    assert s.planned("n") == (7, "standard")
    s2 = AdaptiveScheduler(RiskEngine(), event_driven=False)
    s2.on_attested("n", 0, "PASS")
    s2.on_event("n", 7, "file_changed")
    assert s2.planned("n")[0] == 300


def test_scheduler_never_produces_a_verdict():
    s = AdaptiveScheduler(RiskEngine())
    assert not any(hasattr(s, a) for a in ("set_status", "mark_pass", "verdict"))


def test_watcher_ignores_non_content_events(tb, node):
    """Regression: inotify open/close-no-write events must not trigger re-hashing (feedback loop)."""
    from watchdog.events import FileClosedNoWriteEvent, FileModifiedEvent, FileOpenedEvent

    from aisemes.agent.watcher import _Handler
    root = tb.roots[node]
    calls = []
    w = ArtefactWatcher(root, tb.agents[node].manifest.body, lambda k, d: calls.append(k))
    checked = []
    w._check_path = lambda p: checked.append(p)
    h = _Handler(w)
    p = str(root / "etc" / "passwd")
    h.on_any_event(FileOpenedEvent(p))
    h.on_any_event(FileClosedNoWriteEvent(p))
    assert checked == []
    h.on_any_event(FileModifiedEvent(p))
    assert len(checked) == 1


def test_sustained_high_risk_does_not_force_continuous_attestation():
    """Regression: persistent anomalous telemetry must not trigger an attestation every tick."""
    r = RiskEngine()
    s = AdaptiveScheduler(r, SchedulerBounds(300, 15, 900))
    s.register("n", 0)
    for d in s.due(0):
        s.on_attested("n", 0, "PASS")
    r.observe_file_event("n", "mandatory")
    count = 0
    for t in range(1, 121):
        r.observe_host("n", 1)
        r.observe_network("n", 1)
        s.on_risk_update("n", float(t))
        for _ in s.due(float(t)):
            count += 1
            s.on_attested("n", float(t), "PASS")
            r.observe_file_event("n", "mandatory")   # keep risk high
    assert count <= 120 // 15 + 1
    assert len([a for a in s.alerts if a[2] == "high"]) <= 2


def test_band_drop_and_rise_retriggers_after_cooldown():
    r = RiskEngine()
    s = AdaptiveScheduler(r, SchedulerBounds(300, 15, 900))
    s.on_attested("n", 0, "PASS")
    r.observe_file_event("n", "mandatory")
    r.observe_host("n", 1); r.observe_host("n", 1); r.observe_network("n", 1); r.observe_network("n", 1)
    assert s.on_risk_update("n", 1) is not None
    r.observe_verdict("n", "PASS", 2)          # f -> 0, risk falls
    r.state("n").a = r.state("n").n = 0.0
    assert s.on_risk_update("n", 3) is None
    r.observe_file_event("n", "mandatory")
    r.observe_host("n", 1); r.observe_host("n", 1); r.observe_network("n", 1); r.observe_network("n", 1)
    assert s.on_risk_update("n", 5) is None     # rising again but within min_interval of last trigger
    assert s.on_risk_update("n", 20) is None    # still high: no new rising edge
    r.state("n").a = r.state("n").n = 0.0; r.state("n").f = 0.0
    s.on_risk_update("n", 21)
    r.observe_file_event("n", "mandatory")
    r.observe_host("n", 1); r.observe_host("n", 1); r.observe_network("n", 1); r.observe_network("n", 1)
    assert s.on_risk_update("n", 30) is not None
