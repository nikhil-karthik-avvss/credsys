"""Attack 13: Unauthorized actions -- maker approves own draft, admin issues
a certificate, a single admin approves an issuer, an expired token is used,
a role-escalation attempt, and self-registering a privileged account.
Expected: all denied.
"""

from __future__ import annotations

import time
import uuid

from fastapi.testclient import TestClient

from attacks.common import AttackResult, report
from credsys.api.app import create_app
from credsys.auth.rbac import AuthorizationError, Role, check_role
from credsys.auth.tokens import issue_access_token
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger import trust_registry
from credsys.ledger.block import Block
from credsys.ledger.chain import Chain, ChainError
from credsys.ledger.pow import mine
from credsys.ledger.tx import Transaction, TxType, sign_tx


def _client() -> TestClient:
    return TestClient(create_app(provider=ScratchProvider(), token_hmac_key=b"\x09" * 32))


def _register_and_login(
    client: TestClient, user_id: str, role: str, issuer_id: str | None = None
) -> str:
    """Holders self-register; staff accounts are created by an admin (here
    directly on the account service, as the admin endpoint would)."""
    password = "a-long-password"
    if role == "holder":
        client.post(
            "/api/v1/auth/register", json={"user_id": user_id, "password": password, "role": role}
        )
    else:
        client.app.state.system.accounts.register(  # type: ignore[attr-defined]
            user_id, password, role, issuer_id=issuer_id
        )
    r = client.post("/api/v1/auth/login", json={"user_id": user_id, "password": password})
    return str(r.json()["access_token"])


def _maker_self_approval_denied(client: TestClient) -> bool:
    maker_token = _register_and_login(client, "maker-attack", "issuer_maker", "ORG-0001")
    _register_and_login(client, "holder-x", "holder")
    client.post(
        "/api/v1/certificates",
        json={"cert_id": "cert-x", "issuer_id": "ORG-0001", "holder_id": "holder-x",
              "claims": {"degree": "BSc"}},
        headers={"Authorization": f"Bearer {maker_token}"},
    )
    client.post(
        "/api/v1/certificates/cert-x/submit", headers={"Authorization": f"Bearer {maker_token}"}
    )
    resp = client.post(
        "/api/v1/certificates/cert-x/approve", headers={"Authorization": f"Bearer {maker_token}"}
    )
    return resp.status_code == 403


def _admin_cannot_issue_certificates() -> bool:
    # The API route itself requires ISSUER_MAKER; an admin's role can never
    # satisfy that, regardless of token validity -- checked at the RBAC layer.
    try:
        check_role(Role.ADMIN.value, frozenset({Role.ISSUER_MAKER}))
        return False
    except AuthorizationError:
        return True


def _single_admin_approval_denied(provider: ScratchProvider) -> bool:
    admin1 = provider.rsa_generate(1024)
    chain = Chain(
        admin_public_keys={"admin-1": RSAKeyData(n=admin1.n, e=admin1.e)}, provider=provider
    )
    single_approval = trust_registry.build_approvals(
        provider, TxType.ISSUER_REGISTERED.value, {"issuer_id": "ORG-SOLO"}, [("admin-1", admin1)]
    )
    tx = sign_tx(
        provider, admin1,
        Transaction(
            tx_id=str(uuid.uuid4()), type=TxType.ISSUER_REGISTERED,
            payload={"issuer_id": "ORG-SOLO", "approvals": single_approval}, prev_event_hash=None,
            nonce=str(uuid.uuid4()), signer_id="relayer",
        ),
    )
    try:
        block = Block(
            height=1, timestamp=int(time.time()), prev_hash=chain.tip.hash, txs=(tx,),
            difficulty=8, miner_id="m",
        ).with_merkle_root()
        chain.add_block(mine(block, max_attempts=5_000_000))
        return False
    except ChainError:
        return True


def _expired_token_denied(provider: ScratchProvider) -> bool:
    app = create_app(provider=provider, token_hmac_key=b"\x09" * 32)
    client = TestClient(app)
    expired = issue_access_token(
        app.state.provider, app.state.token_hmac_key, "someone", "issuer_maker",
        now=int(time.time()) - 10_000, ttl_seconds=60,
    )
    resp = client.post(
        "/api/v1/certificates", json={"cert_id": "c", "issuer_id": "i", "claims": {}},
        headers={"Authorization": f"Bearer {expired}"},
    )
    return resp.status_code == 401


def _role_escalation_denied(client: TestClient) -> bool:
    holder_token = _register_and_login(client, "holder-attack", "holder")
    resp = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {holder_token}"})
    return resp.status_code == 403


def _privileged_self_registration_denied(client: TestClient) -> bool:
    resp = client.post(
        "/api/v1/auth/register",
        json={"user_id": "mallory", "password": "a-long-password", "role": "issuer_checker"},
    )
    return resp.status_code == 403


def run() -> AttackResult:
    provider = ScratchProvider()
    client = _client()

    results = {
        "maker_self_approve_denied": _maker_self_approval_denied(client),
        "admin_issue_denied": _admin_cannot_issue_certificates(),
        "single_admin_denied": _single_admin_approval_denied(provider),
        "expired_token_denied": _expired_token_denied(provider),
        "role_escalation_denied": _role_escalation_denied(client),
        "privileged_self_registration_denied": _privileged_self_registration_denied(client),
    }
    return AttackResult(
        name="13 Unauthorized actions",
        description=(
            "Maker-self-approval, admin-issues-cert, single-admin-approval, "
            "expired token, role escalation, and privileged self-registration."
        ),
        expected="all six denied",
        actual=", ".join(f"{k}={v}" for k, v in results.items()),
        detected=all(results.values()),
    )


if __name__ == "__main__":
    report(run())
