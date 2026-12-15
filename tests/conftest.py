import shutil
from pathlib import Path

import pytest

from aisemes.artefacts import ALPINE_ROOT, named_services
from aisemes.testbed import build_testbed

if not (ALPINE_ROOT / "bin" / "busybox").exists():  # pragma: no cover
    raise RuntimeError("Alpine artefacts missing: run scripts/fetch_data.sh first")


@pytest.fixture
def alpine():
    return ALPINE_ROOT


@pytest.fixture
def services():
    return named_services()


@pytest.fixture
def small_services():
    return {"busybox": ["bin/busybox"], "libc": ["lib/ld-musl-x86_64.so.1"],
            "config": ["etc/passwd", "etc/group", "etc/hostname"],
            "tls-trust": ["etc/ssl/certs/ca-certificates.crt"]}


@pytest.fixture
def tb(tmp_path):
    t = build_testbed(tmp_path / "srv", n_validators=4, ledger_dir=tmp_path / "ledgers")
    yield t
    t.verifier.coordinator.pool.shutdown(wait=False)


@pytest.fixture
def node(tb, tmp_path, alpine, small_services):
    tb.add_node("node-1", alpine, small_services, tmp_path / "nodes")
    return "node-1"


def tamper(path: Path, data: bytes = b"\x00malicious") -> None:
    with open(path, "ab") as fh:
        fh.write(data)


@pytest.fixture
def copytree(tmp_path):
    def _c(src: Path, name: str) -> Path:
        dst = tmp_path / name
        shutil.copytree(src, dst, symlinks=True)
        return dst
    return _c
