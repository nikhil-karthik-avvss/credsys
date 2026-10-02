import pytest

from credsys.crypto.scratch.totp import totp_at, verify_totp

# RFC 6238 Appendix B test vectors, SHA-1, 8-digit, X=30, T0=0.
_KEY = b"12345678901234567890"
_VECTORS = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
]


@pytest.mark.parametrize("timestamp,expected", _VECTORS)
def test_rfc6238_vectors(timestamp: int, expected: str) -> None:
    assert totp_at(_KEY, timestamp, time_step=30, digits=8) == expected


def test_verify_accepts_correct_code() -> None:
    assert verify_totp(_KEY, "94287082", timestamp=59, digits=8)


def test_verify_rejects_wrong_code() -> None:
    assert not verify_totp(_KEY, "00000000", timestamp=59, digits=8)


def test_verify_tolerates_clock_drift_within_window() -> None:
    code_at_59 = totp_at(_KEY, 59, digits=8)
    assert verify_totp(_KEY, code_at_59, timestamp=59 + 30, digits=8, window=1)


def test_verify_rejects_outside_window() -> None:
    code_at_59 = totp_at(_KEY, 59, digits=8)
    assert not verify_totp(_KEY, code_at_59, timestamp=59 + 90, digits=8, window=1)


def test_default_6_digit_codes_are_6_chars() -> None:
    assert len(totp_at(_KEY, 1000)) == 6
