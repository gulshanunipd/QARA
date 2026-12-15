"""Real software artefacts used as measured node contents.

The experiments and tests measure the official Alpine Linux 3.21 minirootfs
(x86_64), downloaded from dl-cdn.alpinelinux.org and verified against the
published SHA-256 (scripts/fetch_data.sh). Its 88 regular files (BusyBox,
musl loader, apk-tools, OpenSSL 3 libraries, zlib, CA bundle, /etc config)
form a realistic embedded-Linux software baseline.
"""

from __future__ import annotations

import os
from pathlib import Path

ALPINE_ROOT = Path(os.environ.get("AISEMES_ARTEFACTS",
                                  Path(__file__).resolve().parents[1] / "data" / "artefacts" / "alpine-rootfs"))


def regular_files(root: Path = ALPINE_ROOT) -> list[str]:
    out = []
    for dp, _, fns in os.walk(root):
        for fn in fns:
            p = Path(dp) / fn
            if p.is_file() and not p.is_symlink():
                out.append(str(p.relative_to(root)))
    return sorted(out)


def partition_services(k: int, root: Path = ALPINE_ROOT) -> dict[str, list[str]]:
    """Deterministically split the rootfs files into ``k`` services (round-robin
    over the sorted path list, so every service gets real binaries/configs)."""
    files = regular_files(root)
    if not 1 <= k <= len(files):
        raise ValueError(f"k must be in [1, {len(files)}]")
    svc: dict[str, list[str]] = {f"svc-{i:02d}": [] for i in range(k)}
    for i, f in enumerate(files):
        svc[f"svc-{i % k:02d}"].append(f)
    return svc


def named_services(root: Path = ALPINE_ROOT) -> dict[str, list[str]]:
    """Semantically grouped services used in the demo and tests."""
    files = regular_files(root)
    groups = {
        "busybox": [f for f in files if f.startswith("bin/")],
        "libc": [f for f in files if f.startswith("lib/")],
        "pkg-manager": [f for f in files if f.startswith(("sbin/", "usr/lib/libapk", "etc/apk"))],
        "crypto": [f for f in files if "libssl" in f or "libcrypto" in f or "ossl-modules" in f or "engines-3" in f],
        "config": [f for f in files if f.startswith("etc/") and not f.startswith(("etc/apk", "etc/ssl"))],
        "tls-trust": [f for f in files if f.startswith("etc/ssl")],
    }
    used = {f for v in groups.values() for f in v}
    groups["userland"] = [f for f in files if f not in used]
    return {k: v for k, v in groups.items() if v}
