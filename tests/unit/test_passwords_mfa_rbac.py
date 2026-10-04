import pytest

from credsys.auth import mfa as mfa_mod
from credsys.auth.passwords import hash_password, needs_rehash, verify_password
from credsys.auth.rbac import AuthorizationError, Role, check_role


def test_password_hash_roundtrip() -> None:
    h = hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple", h)
    assert not verify_password("wrong password", h)


def test_password_hash_is_salted() -> None:
    h1 = hash_password("same password")
    h2 = hash_password("same password")
    assert h1 != h2  # different salts


def test_needs_rehash_false_for_current_params() -> None:
    h = hash_password("a password")
    assert not needs_rehash(h)


def test_mfa_required_roles() -> None:
    assert mfa_mod.role_requires_mfa("admin")
    assert mfa_mod.role_requires_mfa("issuer_checker")
    assert not mfa_mod.role_requires_mfa("holder")
    assert not mfa_mod.role_requires_mfa("verifier")


def test_mfa_roundtrip() -> None:
    secret = mfa_mod.generate_mfa_secret()
    from credsys.crypto.scratch.totp import totp_now

    code = totp_now(secret)
    assert mfa_mod.verify_mfa_code(secret, code)
    assert not mfa_mod.verify_mfa_code(secret, "000000")


def test_rbac_allows_permitted_role() -> None:
    check_role("admin", frozenset({Role.ADMIN, Role.AUDITOR}))  # does not raise


def test_rbac_denies_unpermitted_role() -> None:
    with pytest.raises(AuthorizationError):
        check_role("holder", frozenset({Role.ADMIN}))


def test_admin_cannot_issue_certificates_role_check() -> None:
    """Separation of duties at the RBAC layer (brief Section 9 attack #13):
    an admin's role is never in the set permitted to create certificate drafts.
    """
    with pytest.raises(AuthorizationError):
        check_role(Role.ADMIN.value, frozenset({Role.ISSUER_MAKER}))
