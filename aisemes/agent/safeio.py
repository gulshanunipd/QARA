"""Race-free file access beneath a measurement root.

``open_beneath`` resolves a manifest path one component at a time from a directory
file descriptor, never letting the kernel follow a symbolic link on its own
(``O_NOFOLLOW`` at every step). Links are read and resolved here, beneath the root:
an absolute target is interpreted relative to the root (chroot semantics) and
``..`` may not climb above it. Because each step opens relative to the descriptor
of the previous one, swapping a directory or link for another during resolution
cannot redirect the read outside the root; at worst it changes which file
*inside* the root is read, and that file is then hashed from the same descriptor
that was opened. The result is a snapshot of one inode, not of a path.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from collections import deque
from pathlib import Path

MAX_LINKS = 40
CHUNK = 1 << 20
_NB = getattr(os, "O_NONBLOCK", 0)  # do not block on a FIFO planted at a measured path


class EscapesRoot(PermissionError):
    pass


def _split(p: str) -> list[str]:
    return [c for c in p.split("/") if c not in ("", ".")]


def open_beneath(root: str | os.PathLike, rel: str, max_links: int = MAX_LINKS) -> int:
    """Open the regular file ``rel`` beneath ``root``; return a read-only descriptor."""
    rootfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    stack = [rootfd]
    comps = deque(_split(rel))
    if not comps:
        os.close(rootfd)
        raise IsADirectoryError(rel)
    links = 0
    try:
        while comps:
            c = comps.popleft()
            if c == "..":
                if len(stack) == 1:
                    raise EscapesRoot(f"{rel}: '..' above the measurement root")
                os.close(stack.pop())
                continue
            cur = stack[-1]
            try:
                target = os.readlink(c, dir_fd=cur)
            except OSError as e:
                if e.errno == errno.ENOENT:
                    raise FileNotFoundError(rel) from None
                target = None  # not a link (EINVAL)
            if target is not None:
                links += 1
                if links > max_links:
                    raise OSError(errno.ELOOP, f"{rel}: too many links")
                if target.startswith("/"):
                    while len(stack) > 1:
                        os.close(stack.pop())
                comps.extendleft(reversed(_split(target)))
                continue
            try:
                if comps:  # intermediate component: must be a real directory
                    stack.append(os.open(c, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur))
                    continue
                fd = os.open(c, os.O_RDONLY | os.O_NOFOLLOW | _NB, dir_fd=cur)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR) and links < max_links:
                    comps.appendleft(c)  # became a link after readlink(): resolve it ourselves
                    links += 1
                    continue
                if e.errno == errno.ENOENT:
                    raise FileNotFoundError(rel) from None
                raise
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                raise OSError(errno.EINVAL, f"{rel}: not a regular file")
            if _NB:
                os.set_blocking(fd, True)
            return fd
        raise IsADirectoryError(rel)
    finally:
        for d in stack:
            os.close(d)


def hash_fd(fd: int, limit: int | None = None) -> tuple[str, int]:
    """SHA-256 and size of the bytes behind ``fd`` (read from offset 0)."""
    h = hashlib.sha256()
    n = 0
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        b = os.read(fd, CHUNK)
        if not b:
            break
        n += len(b)
        if limit is not None and n > limit:
            raise OSError(errno.EFBIG, "file exceeds measurement bound")
        h.update(b)
    return h.hexdigest(), n


def copy_hash_fd(src_fd: int, dst: Path, mode: int) -> str:
    """Copy ``src_fd`` to a new file ``dst`` (O_EXCL) and hash the bytes copied in the same pass."""
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    h = hashlib.sha256()
    try:
        os.lseek(src_fd, 0, os.SEEK_SET)
        while True:
            b = os.read(src_fd, CHUNK)
            if not b:
                break
            h.update(b)
            view = memoryview(b)
            while view:
                view = view[os.write(out, view):]
        os.fsync(out)
    finally:
        os.close(out)
    os.chmod(dst, mode)
    return h.hexdigest()
