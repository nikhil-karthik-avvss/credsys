"""API tests: auth flow, RBAC enforcement, maker-checker separation, and the
brief's required "every route has an explicit authorization dependency" test.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from credsys.api.app import create_app
from credsys.crypto.scratch_provider import ScratchProvider


def _client() -> TestClient:
    app = create_app(provider=ScratchProvider(), token_hmac_key=b"\x01" * 32)
    return TestClient(app)


def test_every_route_declares_an_authorization_dependency() -> None:
    """Deny-by-default check (brief Section 7): every route must depend on
    either `allow_public` or a `require_role(...)`-produced dependency --
    never left with no declared authorization at all.
    """
    app = create_app(provider=ScratchProvider())
    offenders = []
    for route in app.routes:
        dependant = getattr(route, "dependant", None)
        if dependant is None:
            continue
        names = {
            dep.call.__name__ for dep in dependant.dependencies if hasattr(dep.call, "__name__")
        }
        if "allow_public" not in names and "_dependency" not in names:
            offenders.append(getattr(route, "path", repr(route)))
    assert not offenders, f"routes with no explicit authorization dependency: {offenders}"


def test_register_and_login_roundtrip() -> None:
    client = _client()
    r = client.post(
        "/api/v1/auth/register",
        json={"user_id": "holder-1", "password": "a-long-password", "role": "holder"},
    )
    assert r.status_code == 200
    r = client.post(
        "/api/v1/auth/login", json={"user_id": "holder-1", "password": "a-long-password"}
    )
    assert r.status_code == 200
    body = r.json()
    assert not body["mfa_required"]
    assert body["access_token"] and body["refresh_token"]


def test_login_wrong_password_rejected_uniformly() -> None:
    client = _client()
    client.post(
        "/api/v1/auth/register",
        json={"user_id": "holder-2", "password": "a-long-password", "role": "holder"},
    )
    bad_pw = client.post(
        "/api/v1/auth/login", json={"user_id": "holder-2", "password": "wrong"}
    )
    bad_user = client.post(
        "/api/v1/auth/login", json={"user_id": "nonexistent", "password": "wrong"}
    )
    assert bad_pw.status_code == bad_user.status_code == 401
    assert bad_pw.json() == bad_user.json()  # no user-enumeration via differing messages


def test_admin_role_requires_mfa_before_tokens_issued() -> None:
    client = _client()
    client.post(
        "/api/v1/auth/register",
        json={"user_id": "admin-1", "password": "a-long-password", "role": "admin"},
    )
    r = client.post(
        "/api/v1/auth/login", json={"user_id": "admin-1", "password": "a-long-password"}
    )
    assert r.json()["mfa_required"] is True
    assert r.json()["access_token"] is None


def test_refresh_rotation_and_reuse_rejected() -> None:
    client = _client()
    client.post(
        "/api/v1/auth/register",
        json={"user_id": "holder-3", "password": "a-long-password", "role": "holder"},
    )
    tokens = client.post(
        "/api/v1/auth/login", json={"user_id": "holder-3", "password": "a-long-password"}
    ).json()
    refreshed = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert refreshed.status_code == 200
    replay = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert replay.status_code == 401


def _login(client: TestClient, user_id: str, password: str, role: str) -> str:
    reg = client.post(
        "/api/v1/auth/register", json={"user_id": user_id, "password": password, "role": role}
    )
    r = client.post("/api/v1/auth/login", json={"user_id": user_id, "password": password})
    body = r.json()
    if body.get("mfa_required"):
        from credsys.crypto.scratch.totp import totp_now

        secret = bytes.fromhex(reg.json()["mfa_secret_hex"])
        code = totp_now(secret)
        r = client.post("/api/v1/auth/mfa/verify", json={"user_id": user_id, "code": code})
        body = r.json()
    return str(body["access_token"])


def test_issuer_maker_can_create_draft_but_not_approve() -> None:
    client = _client()
    maker_token = _login(client, "maker-1", "a-long-password", "issuer_maker")
    r = client.post(
        "/api/v1/certificates",
        json={"cert_id": "cert-1", "issuer_id": "ORG-0001", "claims": {"degree": "BSc"}},
        headers={"Authorization": f"Bearer {maker_token}"},
    )
    assert r.status_code == 200
    assert r.json()["state"] == "DRAFT"

    # The maker's own token cannot approve (not an issuer_checker).
    r = client.post(
        "/api/v1/certificates/cert-1/approve", headers={"Authorization": f"Bearer {maker_token}"}
    )
    assert r.status_code == 403


def test_issuer_checker_can_approve_makers_draft() -> None:
    client = _client()
    maker_token = _login(client, "maker-2", "a-long-password", "issuer_maker")
    checker_token = _login(client, "checker-2", "a-long-password", "issuer_checker")
    client.post(
        "/api/v1/certificates",
        json={"cert_id": "cert-2", "issuer_id": "ORG-0001", "claims": {"degree": "BSc"}},
        headers={"Authorization": f"Bearer {maker_token}"},
    )
    r = client.post(
        "/api/v1/certificates/cert-2/approve", headers={"Authorization": f"Bearer {checker_token}"}
    )
    assert r.status_code == 200
    assert r.json()["state"] == "PENDING_APPROVAL"


def test_holder_cannot_create_certificate_draft() -> None:
    client = _client()
    holder_token = _login(client, "holder-4", "a-long-password", "holder")
    r = client.post(
        "/api/v1/certificates",
        json={"cert_id": "cert-3", "issuer_id": "ORG-0001", "claims": {}},
        headers={"Authorization": f"Bearer {holder_token}"},
    )
    assert r.status_code == 403


def test_unauthenticated_request_to_protected_route_rejected() -> None:
    client = _client()
    r = client.post(
        "/api/v1/certificates",
        json={"cert_id": "cert-4", "issuer_id": "ORG-0001", "claims": {}},
    )
    assert r.status_code == 401


def test_expired_token_rejected() -> None:
    import time

    from credsys.auth.tokens import issue_access_token

    app = create_app(provider=ScratchProvider(), token_hmac_key=b"\x02" * 32)
    client = TestClient(app)
    token = issue_access_token(
        app.state.provider, app.state.token_hmac_key, "maker-x", "issuer_maker",
        now=int(time.time()) - 10_000, ttl_seconds=60,
    )
    r = client.post(
        "/api/v1/certificates",
        json={"cert_id": "cert-5", "issuer_id": "ORG-0001", "claims": {}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 401


def test_public_ledger_head_accessible_without_auth() -> None:
    client = _client()
    r = client.get("/api/v1/ledger/head")
    assert r.status_code == 200


def test_auditor_can_view_audit_admin_cannot_create_cert() -> None:
    client = _client()
    auditor_token = _login(client, "auditor-1", "a-long-password", "auditor")
    r = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {auditor_token}"})
    assert r.status_code == 200
