"""Attack 10: MD5/SHA-1 weakness -- demonstrate the birthday-collision
mechanism on a *truncated* digest (cheap enough to actually find one), to
illustrate why the system uses SHA-256 with domain-separated signatures
instead. This does NOT attempt to fabricate a real full-length MD5/SHA-1
collision (that requires published colliding blocks or serious compute) --
see brief Section 9 attack #10 for why a truncated demo is the honest scope.
"""

from __future__ import annotations

from attacks.common import AttackResult, report
from credsys.crypto.scratch.md5 import md5

TRUNCATE_BITS = 24  # small enough to find a collision in seconds by brute force


def _truncated(data: bytes) -> int:
    full = md5(data).digest()
    value = int.from_bytes(full, "big")
    return value >> (128 - TRUNCATE_BITS)


def run() -> AttackResult:
    seen: dict[int, bytes] = {}
    collision: tuple[bytes, bytes] | None = None
    counter = 0
    while collision is None:
        candidate = str(counter).encode()
        digest = _truncated(candidate)
        if digest in seen and seen[digest] != candidate:
            collision = (seen[digest], candidate)
            break
        seen[digest] = candidate
        counter += 1
        if counter > 5_000_000:  # safety bound; birthday bound is ~2^12 for 24 bits
            break

    found = collision is not None
    detail = (
        f"found collision after {counter} tries: {collision[0]!r} vs {collision[1]!r}"
        if found
        else "no collision found within the search bound"
    )
    return AttackResult(
        name="10 MD5/SHA-1 weakness (truncated birthday collision)",
        description=f"Brute-force a {TRUNCATE_BITS}-bit truncated MD5 collision.",
        expected="a collision is found quickly (birthday bound ~2^(n/2) for n-bit truncation)",
        actual=detail,
        detected=found,
    )


if __name__ == "__main__":
    result = run()
    report(result)
    print(
        "This is why credsys signs a domain-tagged SHA-256 hash (crypto/canonical.py + "
        "credential/domain_tags.py) rather than relying on MD5/SHA-1 anywhere in the "
        "system proper -- both remain available only for the ICS1711 syllabus experiments."
    )
