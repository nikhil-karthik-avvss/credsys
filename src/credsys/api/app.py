"""Main API FastAPI app (brief Section 7). Deliberately holds NO private key
material anywhere -- signing goes through the isolated signer service
(signer/service.py) in a real deployment; this module only ever sees public
keys and already-produced signatures. (A grep-based test enforces this.)

Scope note: this is a representative slice of the full endpoint list in the
brief (auth + a maker-checker certificate flow + a couple of RBAC-guarded
resource endpoints), not the exhaustive list -- the full verification
pipeline lands in M9 and is wired in here then. What's here demonstrates the
actual security-relevant mechanism (deny-by-default RBAC, maker != checker)
end to end.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, status

from credsys.api.deps import allow_public, require_role
from credsys.api.schemas import (
    CreateCertificateDraftRequest,
    LoginRequest,
    LoginResponse,
    MfaVerifyRequest,
    RefreshRequest,
    RegisterRequest,
    TokenPairResponse,
)
from credsys.auth import mfa as mfa_mod
from credsys.auth.passwords import hash_password, verify_password
from credsys.auth.rbac import Role
from credsys.auth.tokens import (
    AccessTokenClaims,
    RefreshTokenStore,
    ReuseDetectedError,
    issue_access_token,
)
from credsys.credential.issuance_fsm import IssuanceState, IssuanceStore
from credsys.crypto.provider import CryptoProvider, get_provider
from credsys.ui.routes import router as ui_router


@dataclass
class _User:
    user_id: str
    password_hash: str
    role: str
    mfa_secret: bytes | None = None


@dataclass
class AppState:
    provider: CryptoProvider
    token_hmac_key: bytes
    users: dict[str, _User] = field(default_factory=dict)
    refresh_store: RefreshTokenStore = field(default_factory=RefreshTokenStore)
    issuance: IssuanceStore = field(default_factory=IssuanceStore)
    ledger_head: str = "00" * 32


def create_app(
    provider: CryptoProvider | None = None, token_hmac_key: bytes | None = None
) -> FastAPI:
    provider = provider or get_provider()
    token_hmac_key = token_hmac_key or provider.random_bytes(32)
    app = FastAPI(title="credsys API")
    app.state.provider = provider
    app.state.token_hmac_key = token_hmac_key
    app.state.app_state = AppState(provider=provider, token_hmac_key=token_hmac_key)
    app.include_router(ui_router)

    def state() -> AppState:
        return app.state.app_state  # type: ignore[no-any-return]

    # --- Auth ----------------------------------------------------------

    @app.post("/api/v1/auth/register", dependencies=[Depends(allow_public)])
    def register(req: RegisterRequest) -> dict[str, str]:
        st = state()
        if req.user_id in st.users:
            raise HTTPException(status.HTTP_409_CONFLICT, "user already exists")
        mfa_secret = mfa_mod.generate_mfa_secret() if mfa_mod.role_requires_mfa(req.role) else None
        st.users[req.user_id] = _User(
            user_id=req.user_id, password_hash=hash_password(req.password),
            role=req.role, mfa_secret=mfa_secret,
        )
        response = {"status": "registered"}
        if mfa_secret is not None:
            # Returned once at enrollment for the user to scan into an
            # authenticator app -- standard TOTP provisioning practice.
            response["mfa_secret_hex"] = mfa_secret.hex()
        return response

    @app.post("/api/v1/auth/login", dependencies=[Depends(allow_public)])
    def login(req: LoginRequest) -> LoginResponse:
        st = state()
        user = st.users.get(req.user_id)
        # Uniform failure message/timing-shape regardless of which check fails,
        # to avoid user enumeration via error differences (brief Section 7).
        if user is None or not verify_password(req.password, user.password_hash):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
        if mfa_mod.role_requires_mfa(user.role):
            return LoginResponse(mfa_required=True)
        access = issue_access_token(st.provider, st.token_hmac_key, user.user_id, user.role)
        refresh = st.refresh_store.issue(user.user_id)
        return LoginResponse(mfa_required=False, access_token=access, refresh_token=refresh)

    @app.post("/api/v1/auth/mfa/verify", dependencies=[Depends(allow_public)])
    def mfa_verify(req: MfaVerifyRequest) -> TokenPairResponse:
        st = state()
        user = st.users.get(req.user_id)
        if user is None or user.mfa_secret is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
        if not mfa_mod.verify_mfa_code(user.mfa_secret, req.code):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid MFA code")
        access = issue_access_token(st.provider, st.token_hmac_key, user.user_id, user.role)
        refresh = st.refresh_store.issue(user.user_id)
        return TokenPairResponse(access_token=access, refresh_token=refresh)

    @app.post("/api/v1/auth/refresh", dependencies=[Depends(allow_public)])
    def refresh_token(req: RefreshRequest) -> TokenPairResponse:
        st = state()
        try:
            new_refresh = st.refresh_store.rotate(req.refresh_token)
        except ReuseDetectedError as exc:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "refresh token invalid") from exc
        user_id = st.refresh_store.user_for(new_refresh)
        assert user_id is not None
        user = st.users[user_id]
        access = issue_access_token(st.provider, st.token_hmac_key, user.user_id, user.role)
        return TokenPairResponse(access_token=access, refresh_token=new_refresh)

    # --- Ledger (public) -------------------------------------------------

    @app.get("/api/v1/ledger/head", dependencies=[Depends(allow_public)])
    def ledger_head() -> dict[str, str]:
        return {"head": state().ledger_head}

    # --- Certificates (maker-checker, brief Section 6.2) ------------------

    @app.post("/api/v1/certificates")
    def create_certificate_draft(
        req: CreateCertificateDraftRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_MAKER))],
    ) -> dict[str, str]:
        st = state()
        idempotency_key = f"{req.cert_id}:{claims.sub}:{int(time.time())}"
        record = st.issuance.start_draft(req.cert_id, idempotency_key, req.model_dump_json())
        return {"cert_id": record.cert_id, "state": record.state.value, "maker_id": claims.sub}

    @app.post("/api/v1/certificates/{cert_id}/approve")
    def approve_certificate_draft(
        cert_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_CHECKER))],
    ) -> dict[str, str]:
        st = state()
        record = st.issuance.get(cert_id)
        if record is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such certificate draft")
        updated = st.issuance.mark_pending_approval(cert_id)
        return {"cert_id": cert_id, "state": updated.state.value, "checker_id": claims.sub}

    @app.get("/api/v1/certificates/{cert_id}", dependencies=[Depends(allow_public)])
    def get_certificate(cert_id: str) -> dict[str, str]:
        record = state().issuance.get(cert_id)
        if record is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such certificate")
        return {"cert_id": record.cert_id, "state": record.state.value}

    @app.post("/api/v1/certificates/{cert_id}/revoke")
    def revoke_certificate(
        cert_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_CHECKER))],
    ) -> dict[str, str]:
        st = state()
        record = st.issuance.get(cert_id)
        if record is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such certificate")
        if record.state != IssuanceState.ACTIVE:
            raise HTTPException(status.HTTP_409_CONFLICT, "only ACTIVE certificates can be revoked")
        updated = st.issuance.mark_failed(cert_id, "revoked by issuer")
        return {"cert_id": cert_id, "state": updated.state.value}

    # --- Audit / admin (RBAC demonstration) --------------------------------

    @app.get("/api/v1/audit")
    def audit(
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.AUDITOR, Role.ADMIN))],
    ) -> dict[str, str]:
        return {"viewer": claims.sub, "role": claims.role}

    return app
