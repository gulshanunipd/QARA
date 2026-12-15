"""Canonical JSON encoding used for every hashed or signed structure.

The encoding follows the JSON Canonicalization Scheme (RFC 8785) for the
value subset AI-SEMES allows in security-relevant structures:

* objects (string keys only), arrays, strings, booleans, null and integers;
* keys sorted by their UTF-16 code units (RFC 8785, section 3.2.3);
* no insignificant whitespace; UTF-8 output; minimal string escaping.

Floating-point numbers are rejected on purpose. RFC 8785 serialises floats
via the ECMAScript shortest round-trip algorithm, which is a frequent source of
cross-implementation disagreement. Signed structures therefore carry decimal
quantities as strings or scaled integers. Integers outside the IEEE-754 safe
range (|n| > 2**53 - 1) are also rejected, as RFC 8785 recommends.
"""

from __future__ import annotations

import json
from typing import Any

MAX_SAFE_INT = 2**53 - 1


class CanonicalizationError(ValueError):
    """Raised when a value cannot be canonically encoded."""


def _utf16_key(s: str) -> list[int]:
    return list(s.encode("utf-16-be"))


def _check(value: Any, depth: int = 0) -> None:
    if depth > 64:
        raise CanonicalizationError("nesting deeper than 64 levels")
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CanonicalizationError(f"integer outside safe range: {value}")
        return
    if isinstance(value, float):
        raise CanonicalizationError("floats are not allowed in canonical structures")
    if isinstance(value, (list, tuple)):
        for v in value:
            _check(v, depth + 1)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalizationError(f"non-string key: {k!r}")
            _check(v, depth + 1)
        return
    raise CanonicalizationError(f"unsupported type: {type(value).__name__}")


def _encode(value: Any) -> str:
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _utf16_key(kv[0]))
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + _encode(v) for k, v in items
        ) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(v) for v in value) + "]"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    if isinstance(value, int):
        return str(value)
    # str: json.dumps with ensure_ascii=False escapes exactly ", \ and C0 controls,
    # matching RFC 8785 section 3.2.2.2.
    return json.dumps(value, ensure_ascii=False)


def canonical_bytes(value: Any) -> bytes:
    """Return the canonical UTF-8 encoding of ``value``."""
    _check(value)
    return _encode(value).encode("utf-8")


def canonical_str(value: Any) -> str:
    return canonical_bytes(value).decode("utf-8")
