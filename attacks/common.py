"""Shared helpers for attack demo scripts (brief Section 9). Each script
exposes a `run() -> AttackResult` function (importable by tests and by
`scripts/generate_attack_results.py`) and a `__main__` block that prints a
human-readable expected-vs-actual summary.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AttackResult:
    name: str
    description: str
    expected: str
    actual: str
    detected: bool


def report(result: AttackResult) -> None:
    status = "DETECTED" if result.detected else "NOT DETECTED"
    print(f"=== {result.name} ===")
    print(result.description)
    print(f"expected: {result.expected}")
    print(f"actual:   {result.actual}")
    print(f"status:   {status}")
    print()
