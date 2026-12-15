"""Runtime change detection: file-system watcher plus periodic scan (SRS 9.2).

Watchers narrow the TOCTOU window by turning a modification into an immediate
re-attestation request. They are not atomic protection: an attacker with root
can disable the agent. The periodic scan is a fallback for missed events
(e.g. inotify queue overflow).
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ..crypto import hash_file


# Only events that can change file content. inotify also reports "opened" and
# "closed_no_write"; reacting to those would create a feedback loop, because
# hashing the file opens it and emits further open/close events.
CONTENT_EVENTS = {"modified", "created", "deleted", "moved", "closed"}


class _Handler(FileSystemEventHandler):
    def __init__(self, watcher: "ArtefactWatcher"):
        self.w = watcher

    def on_any_event(self, event: FileSystemEvent) -> None:  # pragma: no cover - timing dependent
        if event.is_directory or event.event_type not in CONTENT_EVENTS:
            return
        for p in {event.src_path, getattr(event, "dest_path", "") or ""}:
            if p:
                self.w._check_path(Path(p))


class ArtefactWatcher:
    def __init__(self, root: str | Path, manifest_body, on_change: Callable[[str, dict], None]):
        self.root = Path(root).resolve()
        self.manifest = manifest_body
        self.on_change = on_change
        self._expected = {str((self.root / a.path).resolve()): a for a in manifest_body.artefacts}
        self._last: dict[str, str | None] = {}
        self._observer: Observer | None = None
        self._lock = threading.Lock()

    def _check_path(self, p: Path) -> None:
        key = str(p.resolve()) if p.exists() else str(p)
        a = self._expected.get(key)
        if a is None:
            return
        try:
            h = hash_file(p) if p.is_file() else None
        except OSError:
            h = None
        with self._lock:
            if self._last.get(key, a.expected_hash) == h:
                return
            self._last[key] = h
        kind = "file_deleted" if h is None else "file_changed"
        if h == a.expected_hash:
            kind = "file_restored"
        self.on_change(kind, {"artefact_id": a.artefact_id, "path": a.path, "service_id": a.service_id,
                              "criticality": a.criticality, "observed_hash": h})

    def scan(self) -> int:
        """Periodic full scan; returns number of artefacts whose state changed."""
        n = 0
        for key, a in self._expected.items():
            before = self._last.get(key, a.expected_hash)
            self._check_path(Path(key))
            if self._last.get(key, a.expected_hash) != before:
                n += 1
        return n

    def start(self) -> None:
        self._observer = Observer()
        dirs = sorted({str(Path(k).parent) for k in self._expected})
        for d in dirs:
            if Path(d).is_dir():
                self._observer.schedule(_Handler(self), d, recursive=False)
        self._observer.start()

    def stop(self) -> None:
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
