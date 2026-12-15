"""Software launch gate (TOCTOU-hardened).

The launch gate is NOT hardware secure boot. It verifies that (1) the manifest is
signed by a trusted baseline authority and (2) every manifest-listed artefact of
the managed service hashes to its expected value, immediately before starting the
service. On failure it refuses to start the service and reports a
``service_blocked`` event.

TOCTOU handling. Every artefact of the service (executable *and* configuration or
data files) is read once through a race-free descriptor (``open_beneath``), copied
into a private staging directory (mode 0700, owned by the agent) and hashed in the
same pass, so the bytes that are checked are the bytes that are staged. The
service runs from the staged copies (working directory = staging root). On Linux
the executable itself is additionally loaded into a sealed ``memfd``
(F_SEAL_WRITE/SHRINK/GROW) and executed through ``/proc/self/fd``, so not even a
process with the agent's uid can change it after hashing. What remains outside
the gate: files the service opens by absolute path outside the manifest (shared
libraries resolved by the dynamic loader, for example) and any attacker with
root or kernel privileges.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence

from ..manifest import SignedManifest, verify_manifest
from .safeio import hash_fd, open_beneath

_SEALS = None
if sys.platform.startswith("linux") and hasattr(os, "memfd_create"):
    import fcntl
    if hasattr(fcntl, "F_ADD_SEALS"):
        _SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE


class LaunchBlocked(Exception):
    def __init__(self, service_id: str, reasons: list[str]):
        super().__init__(f"launch of {service_id} blocked: {reasons}")
        self.service_id = service_id
        self.reasons = reasons


def _sealed_copy(data: bytes) -> int:
    """Place the exact bytes that were hashed into a sealed, immutable memfd (Linux)."""
    import fcntl
    fd = os.memfd_create("qara-exec", os.MFD_ALLOW_SEALING)
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, _SEALS)
    return fd


class LaunchGate:
    def __init__(self, root: str | os.PathLike, manifest: SignedManifest,
                 trusted_admin_keys: dict[str, str], node_id: str, agent=None):
        self.root = Path(root)
        self.manifest = manifest
        self.trusted = trusted_admin_keys
        self.node_id = node_id
        self.agent = agent  # optional ProverAgent for event publication
        self.sealed_exec = _SEALS is not None
        self.last_stage: Path | None = None

    def _artefacts(self, service_id: str):
        return [a for a in self.manifest.body.artefacts if a.service_id == service_id]

    def check(self, service_id: str) -> list[str]:
        """Return a list of failure reasons (empty = OK)."""
        ok, why = verify_manifest(self.manifest, self.trusted, node_id=self.node_id)
        if not ok:
            return [why]
        arts = self._artefacts(service_id)
        if not arts:
            return ["SERVICE_NOT_IN_MANIFEST"]
        reasons = []
        for a in arts:
            try:
                fd = open_beneath(self.root, a.path)
            except FileNotFoundError:
                reasons.append(f"MISSING:{a.path}")
                continue
            except OSError:
                reasons.append(f"UNSAFE_PATH:{a.path}")
                continue
            try:
                if hash_fd(fd)[0] != a.expected_hash:
                    reasons.append(f"HASH_MISMATCH:{a.path}")
            finally:
                os.close(fd)
        return reasons

    def _stage(self, service_id: str, stage: Path, exe_rel: str) -> tuple[list[str], bytes | None]:
        """Read each artefact once, hash those bytes, and write the same bytes into ``stage``.

        Returns failure reasons and the verified executable bytes (for the sealed memfd)."""
        bad, exe = [], None
        for a in self._artefacts(service_id):
            try:
                fd = open_beneath(self.root, a.path)
            except OSError:
                bad.append(f"STAGE_MISMATCH:{a.path}")
                continue
            try:
                chunks = []
                while True:
                    b = os.read(fd, 1 << 20)
                    if not b:
                        break
                    chunks.append(b)
            finally:
                os.close(fd)
            data = b"".join(chunks)
            if hashlib.sha256(data).hexdigest() != a.expected_hash:
                bad.append(f"STAGE_MISMATCH:{a.path}")
                continue
            dst = stage / a.path
            dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(out, view):]
            finally:
                os.close(out)
            os.chmod(dst, stat.S_IRUSR | stat.S_IXUSR)
            if a.path == exe_rel:
                exe = data
        return bad, exe

    def _blocked(self, service_id: str, reasons: list[str]):
        if self.agent:
            self.agent.emit("service_blocked", {"service_id": service_id, "reasons": reasons})
        raise LaunchBlocked(service_id, reasons)

    def launch(self, service_id: str, executable_rel: str, args: Sequence[str] = (),
               timeout: float | None = 30, interpreter: Sequence[str] | None = None,
               capture: bool = True) -> subprocess.CompletedProcess:
        reasons = self.check(service_id)
        art = next((a for a in self.manifest.body.artefacts
                    if a.service_id == service_id and a.path == executable_rel), None)
        if art is None:
            reasons.append("EXECUTABLE_NOT_IN_MANIFEST")
        if reasons:
            self._blocked(service_id, reasons)
        stage = Path(tempfile.mkdtemp(prefix="qara-launch-"))  # 0700, owned by the agent
        self.last_stage = stage
        sealed = None
        try:
            bad, exe_bytes = self._stage(service_id, stage, executable_rel)
            if bad:
                self._blocked(service_id, ["STAGE_MISMATCH"] if len(bad) == 1 and executable_rel in bad[0]
                              else bad)
            staged = stage / executable_rel
            target, pass_fds = str(staged), ()
            if self.sealed_exec:
                sealed = _sealed_copy(exe_bytes)
                target, pass_fds = f"/proc/self/fd/{sealed}", (sealed,)
            cmd = [*(interpreter or []), target, *args]
            if self.agent:
                self.agent.emit("service_start", {"service_id": service_id, "hash": art.expected_hash})
            env = {**os.environ, "QARA_STAGE_ROOT": str(stage)}
            return subprocess.run(cmd, capture_output=capture, timeout=timeout, check=False, cwd=stage,
                                  pass_fds=pass_fds, env=env)
        finally:
            if sealed is not None:
                os.close(sealed)
            for dp, dn, fn in os.walk(stage):
                os.chmod(dp, stat.S_IRWXU)
            shutil.rmtree(stage, ignore_errors=True)
