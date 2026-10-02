"""Single source of randomness for all scratch crypto, backed by os.urandom.

Tests inject a deterministic source via `set_source` for reproducibility;
production/demo code never seeds this.
"""

from __future__ import annotations

import os
from collections.abc import Callable

_source: Callable[[int], bytes] = os.urandom


def random_bytes(n: int) -> bytes:
    return _source(n)


def set_source(source: Callable[[int], bytes]) -> None:
    """Test-only hook to inject a deterministic byte source."""
    global _source
    _source = source


def reset_source() -> None:
    global _source
    _source = os.urandom
