"""RFC 8785 JSON Canonicalization Scheme (JCS), restricted for this project's use.

Deviates intentionally from full JCS in one way: floats are rejected outright
(credential claims use strings/integers only), rather than serialized with
the ES6 Number::toString algorithm. This sidesteps float round-tripping
ambiguity entirely for a system whose canonical forms feed signatures.

This module is NOT under crypto/scratch/ and may use stdlib `json`/`hashlib`
freely -- it is canonicalization, not a cryptographic primitive.
"""

from __future__ import annotations

import json
import math
from typing import Any


class CanonicalizationError(ValueError):
    pass


def canonicalize(value: Any) -> bytes:
    """Serialize `value` to canonical JSON bytes (UTF-8, no insignificant whitespace,
    object keys sorted by UTF-16 code unit, per RFC 8785 Section 3.2.3).
    """
    _validate(value)
    text = _encode(value)
    return text.encode("utf-8")


def _validate(value: Any, _seen: set[int] | None = None) -> None:
    if _seen is None:
        _seen = set()
    if isinstance(value, bool):
        return
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise CanonicalizationError("NaN/Infinity are not allowed in canonical JSON")
        raise CanonicalizationError(
            "floats are not allowed in credential claims; use strings or integers"
        )
    if isinstance(value, int | str) or value is None:
        return
    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in _seen:
            raise CanonicalizationError("circular reference in structure")
        _seen = _seen | {obj_id}
        keys = list(value.keys())
        if len(keys) != len(set(keys)):
            raise CanonicalizationError("duplicate keys are not allowed")
        for k in keys:
            if not isinstance(k, str):
                raise CanonicalizationError("object keys must be strings")
        for v in value.values():
            _validate(v, _seen)
        return
    if isinstance(value, list):
        for v in value:
            _validate(v, _seen)
        return
    raise CanonicalizationError(f"unsupported type for canonicalization: {type(value)!r}")


def _utf16_units(s: str) -> list[int]:
    """UTF-16 code units of `s` (RFC 8785 Section 3.2.3 sort key), not raw
    codepoints, so astral characters compare via their surrogate-pair units.
    """
    units: list[int] = []
    for ch in s:
        cp = ord(ch)
        if cp <= 0xFFFF:
            units.append(cp)
        else:
            cp -= 0x10000
            units.append(0xD800 + (cp >> 10))
            units.append(0xDC00 + (cp & 0x3FF))
    return units


def _encode(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _utf16_units(kv[0]))
        inner = ",".join(f"{json.dumps(k, ensure_ascii=False)}:{_encode(v)}" for k, v in items)
        return "{" + inner + "}"
    if isinstance(value, list):
        return "[" + ",".join(_encode(v) for v in value) + "]"
    raise CanonicalizationError(f"unsupported type for canonicalization: {type(value)!r}")
