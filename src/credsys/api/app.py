"""Main API FastAPI app (brief Section 7). Deliberately holds NO private key
material anywhere -- every signature is produced by the component that owns
the key (the isolated signer service for issuer keys, the admin council for
admin approvals, validators for checkpoints, the holder's wallet for PoP);
this module only routes requests to them. (A grep-based test enforces this.)

Every route declares its authorization explicitly: `allow_public` or
`require_role(...)` (deny by default; tests/unit/test_api_rbac.py checks).
"""

from __future__ import annotations

import base64
import binascii
import time
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse

from credsys.api.deps import allow_public, require_role
from credsys.api.schemas import (
    CreateCertificateDraftRequest,
    CreateUserRequest,
    DocumentVerifyRequest,
    LoginRequest,
    LoginResponse,
    MfaVerifyRequest,
    PresentRequest,
    ProposalRequest,
    ReasonRequest,
    RefreshRequest,
    RegisterRequest,
    StatusChangeRequest,
    SubmitPresentationRequest,
    TamperEditRequest,
    TamperRewriteRequest,
    TokenPairResponse,
    VerificationSessionRequest,
)
from credsys.auth import mfa as mfa_mod
from credsys.auth.rbac import Role
from credsys.auth.tokens import (
    AccessTokenClaims,
    RefreshTokenStore,
    ReuseDetectedError,
    issue_access_token,
)
from credsys.crypto.provider import CryptoProvider, get_provider
from credsys.services.accounts import SELF_SERVICE_ROLES, AccountError, User
from credsys.services.codec import DecodeError, decode_qr_payload, presentation_from_dict
from credsys.services.council import CouncilError
from credsys.services.issuer import IssuerError
from credsys.services.system import CredSystem, SystemConfig
from credsys.services.verifier import VerifierError
from credsys.services.views import (
    block_dict,
    draft_dict,
    proposal_dict,
    report_dict,
    session_dict,
    status_request_dict,
    tx_dict,
)
from credsys.services.wallet import WalletError
from credsys.ui.routes import router as ui_router

MAX_REQUEST_BYTES = 10_000_000


@dataclass
class AppState:
    provider: CryptoProvider
    token_hmac_key: bytes
    system: CredSystem
    refresh_store: RefreshTokenStore = field(default_factory=RefreshTokenStore)


def create_app(
    provider: CryptoProvider | None = None,
    token_hmac_key: bytes | None = None,
    *,
    system: CredSystem | None = None,
    config: SystemConfig | None = None,
) -> FastAPI:
    provider = provider or get_provider()
    token_hmac_key = token_hmac_key or provider.random_bytes(32)
    system = system or CredSystem(provider, config)
    app = FastAPI(title="credsys API")
    app.state.provider = provider
    app.state.token_hmac_key = token_hmac_key
    app.state.app_state = AppState(provider=provider, token_hmac_key=token_hmac_key, system=system)
    app.state.system = system
    app.include_router(ui_router)

    def state() -> AppState:
        return app.state.app_state  # type: ignore[no-any-return]

    def user_of(claims: AccessTokenClaims) -> User:
        user = system.accounts.get(claims.sub)
        if user is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "account no longer exists")
        return user

    def issuer_of(user: User) -> str:
        if user.issuer_id is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "account is not attached to an issuer")
        return user.issuer_id

    # --- Cross-cutting: IDS feed, request size bound, write serialization --

    @app.middleware("http")
    async def ids_and_locking(request: Request, call_next: Any) -> Response:
        body_size = int(request.headers.get("content-length") or 0)
        source_ip = request.client.host if request.client else "unknown"
        if body_size > MAX_REQUEST_BYTES:
            system.ids.record(time.time(), source_ip, request.url.path, 413, body_size)
            return JSONResponse({"detail": "request too large"}, status_code=413)
        if request.method in ("GET", "HEAD"):
            response: Response = await call_next(request)
        else:
            async with system.write_lock:
                response = await call_next(request)
        system.ids.record(time.time(), source_ip, request.url.path, response.status_code, body_size)
        return response

    async def _domain_error(request: Request, exc: Exception) -> JSONResponse:
        # Domain errors carry their own HTTP status (404/409/403...); default 400.
        code = getattr(exc, "status_code", 400)
        return JSONResponse({"detail": str(exc)}, status_code=code)

    for exc_type in (
        AccountError, IssuerError, CouncilError, VerifierError, WalletError, DecodeError
    ):
        app.add_exception_handler(exc_type, _domain_error)

    @app.get("/", dependencies=[Depends(allow_public)], include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse("/ui/")

    # --- Auth ----------------------------------------------------------

    @app.post("/api/v1/auth/register", dependencies=[Depends(allow_public)])
    def register(req: RegisterRequest) -> dict[str, str]:
        """Self-service sign-up: holders and verifiers only. Privileged
        accounts are created by an admin via POST /api/v1/admin/users."""
        if req.role not in SELF_SERVICE_ROLES:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "only holder/verifier accounts can self-register; ask an admin",
            )
        system.accounts.register(req.user_id, req.password, req.role)
        return {"status": "registered"}

    @app.post("/api/v1/auth/login", dependencies=[Depends(allow_public)])
    def login(req: LoginRequest) -> LoginResponse:
        st = state()
        user = system.accounts.authenticate(req.user_id, req.password)
        # Uniform failure message regardless of which check fails, to avoid
        # user enumeration via error differences (brief Section 7).
        if user is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
        if mfa_mod.role_requires_mfa(user.role):
            return LoginResponse(mfa_required=True)
        access = issue_access_token(st.provider, st.token_hmac_key, user.user_id, user.role)
        refresh = st.refresh_store.issue(user.user_id)
        return LoginResponse(mfa_required=False, access_token=access, refresh_token=refresh)

    @app.post("/api/v1/auth/mfa/verify", dependencies=[Depends(allow_public)])
    def mfa_verify(req: MfaVerifyRequest) -> TokenPairResponse:
        st = state()
        user = system.accounts.verify_mfa(req.user_id, req.code)
        if user is None:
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
        user = system.accounts.get(user_id or "")
        if user is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "refresh token invalid")
        access = issue_access_token(st.provider, st.token_hmac_key, user.user_id, user.role)
        return TokenPairResponse(access_token=access, refresh_token=new_refresh)

    @app.post("/api/v1/admin/users")
    def create_user(
        req: CreateUserRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ADMIN))],
    ) -> dict[str, str]:
        user = system.accounts.register(req.user_id, req.password, req.role, req.issuer_id)
        out = {"status": "created", "user_id": user.user_id, "role": user.role}
        if user.mfa_secret is not None:
            # Shown once at enrolment for the user to load into an authenticator.
            out["mfa_secret_hex"] = user.mfa_secret.hex()
        return out

    @app.get("/api/v1/admin/users")
    def list_users(
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ADMIN, Role.AUDITOR))],
    ) -> list[dict[str, Any]]:
        return [
            {"user_id": u.user_id, "role": u.role, "issuer_id": u.issuer_id,
             "mfa": u.mfa_secret is not None}
            for u in sorted(system.accounts.users.values(), key=lambda u: u.user_id)
        ]

    # --- Ledger + trust registry (public) --------------------------------

    @app.get("/api/v1/ledger/head", dependencies=[Depends(allow_public)])
    def ledger_head() -> dict[str, Any]:
        led = system.ledger
        return {
            "head": led.tip.hash, "height": led.tip.height,
            "finalized_height": led.finalized_height, "difficulty": led.difficulty,
            "validators": [
                {"id": v.validator_id, "height": v.tip.height, "head": v.tip.hash}
                for v in led.validators
            ],
        }

    @app.get("/api/v1/ledger/blocks", dependencies=[Depends(allow_public)])
    def ledger_blocks(limit: int = 20) -> list[dict[str, Any]]:
        led = system.ledger
        blocks = led.blocks[::-1][: max(1, min(limit, 200))]
        return [block_dict(b, led.is_final(b.height)) for b in blocks]

    @app.get("/api/v1/ledger/blocks/{height}", dependencies=[Depends(allow_public)])
    def ledger_block(height: int) -> dict[str, Any]:
        block = system.ledger.block(height)
        if block is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such block")
        out = block_dict(block, system.ledger.is_final(height), with_txs=False)
        out["txs"] = [tx_dict(tx, full=True) for tx in block.txs]
        return out

    @app.get("/api/v1/ledger/tx/{tx_id}/proof", dependencies=[Depends(allow_public)])
    def ledger_tx_proof(tx_id: str) -> dict[str, Any]:
        proof = system.ledger.inclusion_proof(tx_id)
        if proof is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such transaction")
        return proof

    @app.get("/api/v1/ledger/checkpoints", dependencies=[Depends(allow_public)])
    def ledger_checkpoints() -> list[dict[str, Any]]:
        return [
            {"height": c.height, "block_hash": c.block_hash, "signers": list(c.signers),
             "final": c.final}
            for c in system.ledger.checkpoints
        ]

    @app.get("/api/v1/ledger/witness", dependencies=[Depends(allow_public)])
    def ledger_witness() -> dict[str, Any]:
        w = system.ledger.witness
        return {
            "self_consistent": w.verify_self_consistency(),
            "entries": [
                {"height": e.height, "block_hash": e.block_hash,
                 "prev_entry_hash": e.prev_entry_hash}
                for e in w.entries
            ],
        }

    @app.get("/api/v1/issuers", dependencies=[Depends(allow_public)])
    def trust_registry() -> list[dict[str, Any]]:
        st = system.ledger.state
        names = system.ledger.issuer_names()
        return [
            {
                "issuer_id": issuer_id, "name": names.get(issuer_id, issuer_id),
                "keys": [
                    {"key_id": kid, "modulus_bits": rec.public_key.n.bit_length(),
                     "revoked_from_height": rec.effective_revocation_height,
                     "suspected_compromise_height": rec.suspected_compromise_height}
                    for kid, rec in sorted(st.keys.items()) if rec.issuer_id == issuer_id
                ],
            }
            for issuer_id in sorted(st.issuers)
        ]

    @app.get("/api/v1/status-lists/{list_id}", dependencies=[Depends(allow_public)])
    def status_list(list_id: str) -> dict[str, Any]:
        published = system.issuers.published_status_list(list_id)
        if published is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such status list")
        anchored = system.ledger.state.status_lists.get(list_id)
        published["anchored_version"] = anchored.version if anchored else None
        return published

    # --- Admin council (2-of-3) ------------------------------------------

    @app.get("/api/v1/admin/proposals")
    def list_proposals(
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ADMIN, Role.AUDITOR))],
    ) -> list[dict[str, Any]]:
        council = system.council
        props = sorted(council.proposals.values(), key=lambda p: p.created_at, reverse=True)
        return [proposal_dict(p, council.threshold) for p in props]

    @app.post("/api/v1/admin/proposals")
    def create_proposal(
        req: ProposalRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ADMIN))],
    ) -> dict[str, Any]:
        proposal = system.council.propose(claims.sub, req.kind, req.model_dump())
        return proposal_dict(proposal, system.council.threshold)

    @app.post("/api/v1/admin/proposals/{proposal_id}/approve")
    def approve_proposal(
        proposal_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ADMIN))],
    ) -> dict[str, Any]:
        proposal = system.council.approve(proposal_id, claims.sub)
        return proposal_dict(proposal, system.council.threshold)

    # --- Certificates (maker-checker, brief Section 6.2) ------------------

    @app.get("/api/v1/certificates")
    def list_certificates(
        claims: Annotated[
            AccessTokenClaims, Depends(require_role(Role.ISSUER_MAKER, Role.ISSUER_CHECKER))
        ],
    ) -> list[dict[str, Any]]:
        issuer_id = issuer_of(user_of(claims))
        return [draft_dict(d, s.value) for d, s in system.issuers.drafts_for(issuer_id)]

    @app.post("/api/v1/certificates")
    def create_certificate_draft(
        req: CreateCertificateDraftRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_MAKER))],
    ) -> dict[str, Any]:
        draft = system.create_draft(
            user_of(claims), issuer_id=req.issuer_id, holder_id=req.holder_id,
            claims=req.claims, cert_id=req.cert_id, schema_type=req.schema_type,
            valid_from=req.valid_from, valid_until=req.valid_until,
        )
        return {"cert_id": draft.cert_id, "state": "DRAFT", "maker_id": claims.sub}

    @app.post("/api/v1/certificates/{cert_id}/submit")
    def submit_certificate(
        cert_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_MAKER))],
    ) -> dict[str, str]:
        issuer_id = issuer_of(user_of(claims))
        new_state = system.issuers.submit(cert_id, claims.sub, issuer_id)
        return {"cert_id": cert_id, "state": new_state.value}

    @app.post("/api/v1/certificates/{cert_id}/approve")
    def approve_certificate(
        cert_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_CHECKER))],
    ) -> dict[str, Any]:
        issuer_id = issuer_of(user_of(claims))
        issued = system.issuers.approve(cert_id, claims.sub, issuer_id)
        record = system.issuers.fsm.get(cert_id)
        assert record is not None
        return {
            "cert_id": cert_id, "state": record.state.value, "checker_id": claims.sub,
            "anchored_height": issued.anchored_height, "key_id": issued.key_id,
            "status_list": {"list_id": issued.list_id, "index": issued.status_index},
        }

    @app.post("/api/v1/certificates/{cert_id}/reject")
    def reject_certificate(
        cert_id: str,
        req: ReasonRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_CHECKER))],
    ) -> dict[str, str]:
        system.issuers.reject(cert_id, claims.sub, issuer_of(user_of(claims)), req.reason)
        return {"cert_id": cert_id, "state": "REJECTED"}

    @app.get("/api/v1/certificates/{cert_id}", dependencies=[Depends(allow_public)])
    def get_certificate(cert_id: str) -> dict[str, Any]:
        record = system.ledger.state.certs.get(cert_id)
        if record is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such certificate on the ledger")
        return {
            "cert_id": cert_id, "state": record.status, "issuer_id": record.issuer_id,
            "key_id": record.key_id, "anchored_height": record.anchored_height,
            "events": [
                {"height": h, **tx_dict(tx)} for h, tx in system.ledger.txs_for_cert(cert_id)
            ],
        }

    @app.post("/api/v1/certificates/{cert_id}/status-requests")
    def request_status_change(
        cert_id: str,
        req: StatusChangeRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_MAKER))],
    ) -> dict[str, Any]:
        issuer_id = issuer_of(user_of(claims))
        sr = system.issuers.request_status_change(
            cert_id, claims.sub, issuer_id, req.new_status, req.reason
        )
        return status_request_dict(sr)

    @app.get("/api/v1/status-requests")
    def list_status_requests(
        claims: Annotated[
            AccessTokenClaims, Depends(require_role(Role.ISSUER_MAKER, Role.ISSUER_CHECKER))
        ],
    ) -> list[dict[str, Any]]:
        issuer_id = issuer_of(user_of(claims))
        return [status_request_dict(r) for r in system.issuers.requests_for(issuer_id)]

    @app.post("/api/v1/status-requests/{request_id}/approve")
    def approve_status_request(
        request_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_CHECKER))],
    ) -> dict[str, Any]:
        issuer_id = issuer_of(user_of(claims))
        return status_request_dict(
            system.issuers.approve_status_change(request_id, claims.sub, issuer_id)
        )

    @app.post("/api/v1/status-requests/{request_id}/reject")
    def reject_status_request(
        request_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ISSUER_CHECKER))],
    ) -> dict[str, str]:
        system.issuers.reject_status_change(request_id, claims.sub, issuer_of(user_of(claims)))
        return {"request_id": request_id, "status": "REJECTED"}

    # --- Holder wallet ----------------------------------------------------

    @app.get("/api/v1/wallet/credentials")
    def wallet_list(
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.HOLDER))],
    ) -> list[dict[str, Any]]:
        return [
            {"cert_id": c.cert_id, "issuer_id": c.header.issuer_id, "issuer_name": c.issuer_name,
             "claims": {s.claim.name: s.claim.value for s in c.salted_claims},
             "ledger_status": system.issuers.chain_status(c.cert_id)}
            for c in system.wallets.credentials(claims.sub)
        ]

    @app.get("/api/v1/wallet/credentials/{cert_id}/pdf")
    def wallet_pdf(
        cert_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.HOLDER))],
    ) -> Response:
        cred = system.wallets.get(claims.sub, cert_id)
        return Response(
            cred.pdf, media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{cert_id}.pdf"'},
        )

    @app.get("/api/v1/wallet/credentials/{cert_id}/qr-payload")
    def wallet_qr_payload(
        cert_id: str,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.HOLDER))],
    ) -> dict[str, str]:
        return {"qr_payload": system.wallets.get(claims.sub, cert_id).qr_payload().decode()}

    @app.post("/api/v1/wallet/present")
    def wallet_present(
        req: PresentRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.HOLDER))],
    ) -> dict[str, Any]:
        session = system.verifier.get_session(req.session_id)
        presentation = system.wallets.present(
            claims.sub, req.cert_id, req.disclose, session.nonce, session.verifier_id
        )
        return session_dict(system.verifier.submit_presentation(session.session_id, presentation))

    # --- Verification (public: brief Section 8) ---------------------------

    @app.post("/api/v1/verify/sessions", dependencies=[Depends(allow_public)])
    def verify_create_session(req: VerificationSessionRequest) -> dict[str, Any]:
        return session_dict(system.verifier.create_session(req.verifier_id, req.requested_claims))

    @app.get("/api/v1/verify/sessions/{session_id}", dependencies=[Depends(allow_public)])
    def verify_get_session(session_id: str) -> dict[str, Any]:
        return session_dict(system.verifier.get_session(session_id))

    @app.post(
        "/api/v1/verify/sessions/{session_id}/presentation", dependencies=[Depends(allow_public)]
    )
    def verify_submit_presentation(
        session_id: str, req: SubmitPresentationRequest
    ) -> dict[str, Any]:
        """For external wallets: submit a presentation built outside this server."""
        presentation = presentation_from_dict(req.presentation)
        return session_dict(system.verifier.submit_presentation(session_id, presentation))

    @app.post("/api/v1/verify/document", dependencies=[Depends(allow_public)])
    def verify_document(req: DocumentVerifyRequest) -> dict[str, Any]:
        header, signature, _ = decode_qr_payload(req.qr_payload)
        pdf = None
        if req.pdf_base64:
            try:
                pdf = base64.b64decode(req.pdf_base64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST, "pdf_base64 is not base64"
                ) from exc
        check = system.verifier.check_document(header, signature, pdf)
        return {
            "cert_id": header.cert_id, "issuer_id": header.issuer_id,
            **report_dict(check.report),
        }

    # --- Audit / IDS / tamper lab -----------------------------------------

    @app.get("/api/v1/audit")
    def audit(
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.AUDITOR, Role.ADMIN))],
    ) -> dict[str, Any]:
        checks = [
            {"name": c.name, "ok": c.ok, "detail": c.detail} for c in system.ledger.audit()
        ]
        checks.append({
            "name": "signer audit log hash chain intact",
            "ok": system.signer.verify_log_integrity(),
            "detail": f"{len(system.signer.log)} signing requests logged",
        })
        return {
            "viewer": claims.sub, "role": claims.role, "checks": checks,
            "all_ok": all(c["ok"] for c in checks),
            "ids_alerts": len(system.ids.alerts),
        }

    @app.get("/api/v1/audit/signer-log")
    def signer_log(
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.AUDITOR, Role.ADMIN))],
    ) -> list[dict[str, Any]]:
        return [entry.__dict__ for entry in system.signer.log]

    @app.get("/api/v1/ids/alerts")
    def ids_alerts(
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.AUDITOR, Role.ADMIN))],
    ) -> list[dict[str, Any]]:
        return [a.__dict__ for a in system.ids.alerts]

    @app.post("/api/v1/admin/tamper/edit")
    def tamper_edit(
        req: TamperEditRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ADMIN))],
    ) -> list[dict[str, Any]]:
        try:
            steps = system.ledger.simulate_edit(req.height)
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        return [s.__dict__ for s in steps]

    @app.post("/api/v1/admin/tamper/rewrite")
    def tamper_rewrite(
        req: TamperRewriteRequest,
        claims: Annotated[AccessTokenClaims, Depends(require_role(Role.ADMIN))],
    ) -> list[dict[str, Any]]:
        try:
            steps = system.ledger.simulate_rewrite(req.tx_id)
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        return [s.__dict__ for s in steps]

    return app
