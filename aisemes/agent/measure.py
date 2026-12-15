"""Software measurement (FR-04): file hashing, host telemetry, deep-scan metadata."""

from __future__ import annotations

import os
import platform
import time
from pathlib import Path

import psutil

from .safeio import hash_fd, open_beneath
from ..manifest import ManifestBody
from ..protocol import Measurement, Telemetry

MAX_FILE_BYTES = 2 * 1024**3  # bounded collection: refuse to hash > 2 GiB


def measure_artefacts(manifest: ManifestBody, root: str | os.PathLike) -> list[Measurement]:
    """Hash every manifest artefact through a race-free descriptor opened beneath ``root``."""
    out: list[Measurement] = []
    for a in manifest.artefacts:
        try:
            fd = open_beneath(root, a.path)
            try:
                h, size = hash_fd(fd, limit=MAX_FILE_BYTES)
            finally:
                os.close(fd)
            out.append(Measurement(artefact_id=a.artefact_id, path=a.path, service_id=a.service_id,
                                   observed_hash=h, size=size))
        except FileNotFoundError:
            out.append(Measurement(artefact_id=a.artefact_id, path=a.path, service_id=a.service_id,
                                   error="missing"))
        except (PermissionError, OSError) as e:
            out.append(Measurement(artefact_id=a.artefact_id, path=a.path, service_id=a.service_id,
                                   error=type(e).__name__))
    return out


def scan_unlisted(manifest: ManifestBody, root: str | os.PathLike, limit: int = 10_000) -> list[str]:
    """Deep scan: regular files inside service directories that the manifest does not list (S2)."""
    rootp = Path(root)
    listed = {a.path for a in manifest.artefacts}
    dirs = sorted({str(Path(a.path).parent) for a in manifest.artefacts})
    found: list[str] = []
    for d in dirs:
        base = rootp / d
        if not base.is_dir():
            continue
        for entry in os.scandir(base):
            if entry.is_file(follow_symlinks=False):
                rel = str(Path(d) / entry.name) if d != "." else entry.name
                if rel not in listed:
                    found.append(rel)
                    if len(found) >= limit:
                        return sorted(found)
    return sorted(found)


def host_telemetry() -> Telemetry:
    vm = psutil.virtual_memory()
    try:
        la = os.getloadavg()[0]
    except OSError:  # pragma: no cover - Windows
        la = 0.0
    return Telemetry(ts_ms=int(time.time() * 1000), values={
        "cpu_permille": int(psutil.cpu_percent(interval=None) * 10),
        "mem_used_permille": int(vm.percent * 10),
        "proc_count": len(psutil.pids()),
        "load1_milli": int(la * 1000),
    })


def process_metadata() -> dict[str, int]:
    """Coarse process inventory used by deep attestation."""
    n_threads = 0
    n = 0
    for p in psutil.process_iter(attrs=["num_threads"]):
        n += 1
        n_threads += p.info.get("num_threads") or 0
    return {"processes": n, "threads": n_threads, "boot_time": int(psutil.boot_time())}


def os_meta() -> dict[str, str]:
    return {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
            "python": platform.python_version()}
