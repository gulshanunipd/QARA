"""Authenticated publish-subscribe for software-state-change events (FR-11).

Two interchangeable brokers implement the same interface:

* :class:`InProcessBroker` - bounded queues, per-client rate limits, topic ACLs
  and a message-size bound; used by experiments and the single-host profile.
* :class:`MqttBroker` - Eclipse Mosquitto over TLS (client certificates and
  ACLs are enforced by the broker configuration in docker/mosquitto/).

In both cases the payload is a :class:`SignedEvent`; subscribers verify the
node signature and the per-node sequence number, so the broker is trusted for
availability only, never for authenticity.
"""

from __future__ import annotations

import fnmatch
import queue
import ssl
import threading
from dataclasses import dataclass
from typing import Callable

from .protocol import SignedEvent
from .ratelimit import KeyedRateLimiter

TOPIC_EVENTS = "aisemes/v1/events/{node_id}"


class PublishRejected(Exception):
    pass


@dataclass
class BrokerStats:
    published: int = 0
    delivered: int = 0
    dropped_queue_full: int = 0
    rejected_rate: int = 0
    rejected_size: int = 0
    rejected_acl: int = 0


def _match(pattern: str, topic: str) -> bool:
    """MQTT-style wildcards: '+' one level, '#' remaining levels."""
    p, t = pattern.split("/"), topic.split("/")
    for i, seg in enumerate(p):
        if seg == "#":
            return True
        if i >= len(t):
            return False
        if seg != "+" and not fnmatch.fnmatchcase(t[i], seg):
            return False
    return len(p) == len(t)


class InProcessBroker:
    def __init__(self, *, max_message_bytes: int = 64 * 1024, queue_bound: int = 10_000,
                 rate: float = 50.0, burst: int = 100, acl: dict[str, list[str]] | None = None):
        self.max_message_bytes = max_message_bytes
        self.queue_bound = queue_bound
        self.limiter = KeyedRateLimiter(rate, burst)
        self.acl = acl  # client_id -> allowed publish patterns; None = allow all
        self._subs: list[tuple[str, queue.Queue, Callable[[str, bytes], None]]] = []
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self.stats = BrokerStats()
        self._lock = threading.Lock()

    def subscribe(self, pattern: str, callback: Callable[[str, bytes], None]) -> None:
        q: queue.Queue = queue.Queue(maxsize=self.queue_bound)
        self._subs.append((pattern, q, callback))
        th = threading.Thread(target=self._pump, args=(q, callback), daemon=True)
        th.start()
        self._threads.append(th)

    def _pump(self, q: queue.Queue, cb) -> None:
        while not self._stop.is_set():
            try:
                topic, payload = q.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                cb(topic, payload)
            finally:
                with self._lock:
                    self.stats.delivered += 1
                q.task_done()

    def publish(self, client_id: str, topic: str, payload: bytes) -> None:
        if len(payload) > self.max_message_bytes:
            self.stats.rejected_size += 1
            raise PublishRejected("message too large")
        if self.acl is not None and not any(_match(p, topic) for p in self.acl.get(client_id, [])):
            self.stats.rejected_acl += 1
            raise PublishRejected("ACL denies topic")
        if not self.limiter.allow(client_id):
            self.stats.rejected_rate += 1
            raise PublishRejected("rate limit")
        with self._lock:
            self.stats.published += 1
        for pattern, q, _ in self._subs:
            if _match(pattern, topic):
                try:
                    q.put_nowait((topic, payload))
                except queue.Full:  # bounded queue: shed load, never grow without bound
                    with self._lock:
                        self.stats.dropped_queue_full += 1

    def drain(self, timeout: float = 5.0) -> None:
        import time
        end = time.time() + timeout
        for _, q, _ in self._subs:
            while q.unfinished_tasks and time.time() < end:
                time.sleep(0.005)

    def close(self) -> None:
        self._stop.set()
        for th in self._threads:
            th.join(timeout=1)


class MqttBroker:
    """paho-mqtt client wrapper (MQTT 3.1.1/5 over TLS 1.2+)."""

    def __init__(self, host: str, port: int, client_id: str, *, ca: str | None = None, cert: str | None = None,
                 key: str | None = None, username: str | None = None, password: str | None = None,
                 tls_insecure_hostname: bool = False):
        import paho.mqtt.client as mqtt

        self._mqtt = mqtt
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv311)
        if ca:
            self.client.tls_set(ca_certs=ca, certfile=cert, keyfile=key, cert_reqs=ssl.CERT_REQUIRED,
                                tls_version=ssl.PROTOCOL_TLS_CLIENT)
            if tls_insecure_hostname:
                self.client.tls_insecure_set(True)
        if username:
            self.client.username_pw_set(username, password)
        self._subs: list[tuple[str, Callable[[str, bytes], None]]] = []
        self._connected = threading.Event()
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self.client.connect(host, port, keepalive=30)
        self.client.loop_start()
        if not self._connected.wait(10):
            raise ConnectionError("MQTT connect timeout")

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        if reason_code == 0 or getattr(reason_code, "is_failure", True) is False:
            for pattern, _ in self._subs:
                client.subscribe(pattern, qos=1)
            self._connected.set()

    def _on_message(self, client, userdata, msg):
        for pattern, cb in self._subs:
            if _match(pattern, msg.topic):
                cb(msg.topic, msg.payload)

    def subscribe(self, pattern: str, callback: Callable[[str, bytes], None]) -> None:
        self._subs.append((pattern, callback))
        r, _ = self.client.subscribe(pattern, qos=1)
        if r != 0:
            raise ConnectionError(f"subscribe failed: {r}")

    def publish(self, client_id: str, topic: str, payload: bytes) -> None:
        info = self.client.publish(topic, payload, qos=1)
        info.wait_for_publish(timeout=10)
        if not info.is_published():
            raise PublishRejected("publish not acknowledged")

    def close(self) -> None:
        self.client.loop_stop()
        self.client.disconnect()


def event_publisher(broker, client_id: str) -> Callable[[SignedEvent], None]:
    def _pub(ev: SignedEvent) -> None:
        broker.publish(client_id, TOPIC_EVENTS.format(node_id=ev.body.node_id), ev.model_dump_json().encode())
    return _pub


def event_subscriber(broker, handler: Callable[[SignedEvent], None], on_error=None) -> None:
    def _cb(topic: str, payload: bytes) -> None:
        try:
            ev = SignedEvent.model_validate_json(payload)
        except Exception as e:  # malformed input is dropped, never crashes the consumer
            if on_error:
                on_error(topic, e)
            return
        if topic != TOPIC_EVENTS.format(node_id=ev.body.node_id):
            if on_error:
                on_error(topic, ValueError("topic/node mismatch"))
            return
        handler(ev)
    broker.subscribe(TOPIC_EVENTS.format(node_id="+"), _cb)
