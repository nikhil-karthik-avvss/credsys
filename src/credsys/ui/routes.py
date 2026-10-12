"""Server-rendered UI (brief Section 1/9: Jinja2, no JS build step) driving the
whole system end to end: admin council -> issuer maker/checker -> holder
wallet -> verifier, plus a public ledger explorer.

Login sessions are per role: each role gets its own HttpOnly, SameSite=Strict
cookie holding a short-lived signed access token, so a reviewer can be signed
in as maker, checker, holder and admin side by side in one browser. Every
page and action re-checks the token's role and the account behind it; the
router is public only in the sense that the verifier and ledger pages need no
login (brief Section 8).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from credsys.api.deps import allow_public
from credsys.auth import mfa as mfa_mod
from credsys.auth.rbac import Role
from credsys.auth.tokens import AccessTokenClaims, issue_access_token, verify_access_token
from credsys.crypto.scratch.totp import totp_now
from credsys.services.accounts import AccountError, User
from credsys.services.codec import DecodeError, decode_qr_payload
from credsys.services.council import ADD_KEY, REGISTER_ISSUER, REVOKE_KEY, CouncilError
from credsys.services.issuer import IssuerError
from credsys.services.system import CredSystem
from credsys.services.verifier import VerifierError
from credsys.services.views import (
    block_dict,
    draft_dict,
    is_success,
    proposal_dict,
    report_dict,
    session_dict,
    status_request_dict,
    tx_dict,
)
from credsys.services.wallet import WalletError

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
templates.env.globals["is_success"] = is_success
templates.env.filters["ts"] = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))

router = APIRouter(prefix="/ui", dependencies=[Depends(allow_public)])

UI_SESSION_SECONDS = 4 * 60 * 60
MFA_PENDING_SECONDS = 5 * 60
_COOKIE = "credsys_"
_MFA_COOKIE = "credsys_mfa_pending"
_MFA_PENDING_ROLE = "mfa-pending"
_ROLE_HOME = {
    Role.ISSUER_MAKER.value: "/ui/issuer",
    Role.ISSUER_CHECKER.value: "/ui/issuer",
    Role.HOLDER.value: "/ui/holder",
    Role.ADMIN.value: "/ui/admin",
    Role.AUDITOR.value: "/ui/admin",
    Role.VERIFIER.value: "/ui/verifier",
}
_DOMAIN_ERRORS = (
    AccountError, IssuerError, CouncilError, VerifierError, WalletError, DecodeError, ValueError,
)


# --- Session plumbing -------------------------------------------------------


def _system(request: Request) -> CredSystem:
    return request.app.state.system  # type: ignore[no-any-return]


def _verify(request: Request, token: str | None) -> AccessTokenClaims | None:
    if not token:
        return None
    return verify_access_token(request.app.state.provider, request.app.state.token_hmac_key, token)


def _user(request: Request, role: str) -> User | None:
    """The account signed in for `role`, or None. Re-validates the token
    signature/expiry and that the account still exists with that role."""
    claims = _verify(request, request.cookies.get(_COOKIE + role))
    if claims is None or claims.role != role:
        return None
    user = _system(request).accounts.get(claims.sub)
    return user if user is not None and user.role == role else None


def _signed_in(request: Request) -> dict[str, str]:
    out = {}
    for role in Role:
        user = _user(request, role.value)
        if user is not None:
            out[role.value] = user.user_id
    return out


def _render(
    request: Request, name: str, status_code: int = 200, **context: Any
) -> HTMLResponse:
    system = _system(request)
    context.setdefault("msg", request.query_params.get("msg"))
    context.setdefault("err", request.query_params.get("err"))
    context["signed_in"] = _signed_in(request)
    context["demo_mode"] = system.config.demo_mode
    return templates.TemplateResponse(request, name, context, status_code=status_code)


def _back(path: str, *, msg: str | None = None, err: str | None = None) -> RedirectResponse:
    params = {k: v for k, v in (("msg", msg), ("err", err)) if v}
    url = f"{path}?{urlencode(params)}" if params else path
    return RedirectResponse(url, status_code=303)


def _login_redirect(role: str, next_path: str) -> RedirectResponse:
    return RedirectResponse(
        f"/ui/login?{urlencode({'role': role, 'next': next_path})}", status_code=303
    )


def _act(back: str, action: Callable[[], str]) -> RedirectResponse:
    """Run a state-changing action; redirect back with its message or error."""
    try:
        return _back(back, msg=action())
    except _DOMAIN_ERRORS as exc:
        return _back(back, err=str(exc))


def _set_session(response: Response, role: str, token: str) -> None:
    response.set_cookie(
        _COOKIE + role, token, max_age=UI_SESSION_SECONDS, httponly=True, samesite="strict",
        path="/",
    )


# --- Home, login, MFA, authenticator ----------------------------------------


@router.get("/", response_class=HTMLResponse)
def home(request: Request) -> HTMLResponse:
    system = _system(request)
    led = system.ledger
    return _render(
        request, "home.html",
        height=led.tip.height, finalized=led.finalized_height,
        issuers=len(led.state.issuers), certs=len(led.state.certs),
        accounts=sorted(system.accounts.users.values(), key=lambda u: (u.role, u.user_id)),
    )


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, role: str = "", next: str = "") -> HTMLResponse:
    return _render(request, "login.html", role=role, next=next, stage="password")


def _safe_next(next_path: str, role: str) -> str:
    if next_path.startswith("/ui/") and "//" not in next_path:
        return next_path
    return _ROLE_HOME.get(role, "/ui/")


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    user_id: Annotated[str, Form()],
    password: Annotated[str, Form()],
    next: Annotated[str, Form()] = "",
) -> Response:
    system = _system(request)
    user = system.accounts.authenticate(user_id.strip(), password)
    if user is None:
        return _render(
            request, "login.html", status_code=401, stage="password", next=next, role="",
            err="Invalid user id or password.",
        )
    if mfa_mod.role_requires_mfa(user.role):
        pending = issue_access_token(
            request.app.state.provider, request.app.state.token_hmac_key, user.user_id,
            _MFA_PENDING_ROLE, ttl_seconds=MFA_PENDING_SECONDS,
        )
        response = _render(request, "login.html", stage="mfa", next=next, user_id=user.user_id)
        response.set_cookie(
            _MFA_COOKIE, pending, max_age=MFA_PENDING_SECONDS, httponly=True, samesite="strict",
            path="/ui",
        )
        return response
    token = issue_access_token(
        request.app.state.provider, request.app.state.token_hmac_key, user.user_id, user.role,
        ttl_seconds=UI_SESSION_SECONDS,
    )
    redirect = _back(_safe_next(next, user.role), msg=f"Signed in as {user.user_id} ({user.role}).")
    _set_session(redirect, user.role, token)
    return redirect


@router.post("/mfa", response_class=HTMLResponse)
def mfa_submit(
    request: Request, code: Annotated[str, Form()], next: Annotated[str, Form()] = ""
) -> Response:
    pending = _verify(request, request.cookies.get(_MFA_COOKIE))
    if pending is None or pending.role != _MFA_PENDING_ROLE:
        return _back("/ui/login", err="Your sign-in expired, please start again.")
    user = _system(request).accounts.verify_mfa(pending.sub, code.strip())
    if user is None:
        return _render(
            request, "login.html", status_code=401, stage="mfa", next=next,
            user_id=pending.sub, err="Invalid or expired authenticator code.",
        )
    token = issue_access_token(
        request.app.state.provider, request.app.state.token_hmac_key, user.user_id, user.role,
        ttl_seconds=UI_SESSION_SECONDS,
    )
    response = _back(_safe_next(next, user.role), msg=f"Signed in as {user.user_id} ({user.role}).")
    _set_session(response, user.role, token)
    response.delete_cookie(_MFA_COOKIE, path="/ui")
    return response


@router.post("/logout")
def logout(role: Annotated[str, Form()]) -> Response:
    response = _back("/ui/", msg=f"Signed out of the {role} session.")
    response.delete_cookie(_COOKIE + role, path="/")
    return response


@router.get("/authenticator", response_class=HTMLResponse)
def authenticator(request: Request) -> Response:
    """DEMO MODE ONLY: stands in for the users' phone authenticator apps so a
    reviewer can complete TOTP sign-in. Disabled unless the server runs with
    demo mode on (`credsys serve --demo`)."""
    system = _system(request)
    if not system.config.demo_mode:
        return _render(request, "error.html", status_code=404, err="Not available.")
    rows = [
        (u.user_id, u.role, totp_now(u.mfa_secret))
        for u in sorted(system.accounts.users.values(), key=lambda u: u.user_id)
        if u.mfa_secret is not None
    ]
    seconds_left = 30 - int(time.time()) % 30
    return _render(request, "authenticator.html", rows=rows, seconds_left=seconds_left)


# --- Issuer (maker + checker) -----------------------------------------------


def _parse_claims(text: str) -> dict[str, str | int | bool | None]:
    claims: dict[str, str | int | bool | None] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            raise IssuerError(f"claim line {line.strip()!r} must look like 'name: value'")
        name, value = (part.strip() for part in line.split(":", 1))
        if name in claims:
            raise IssuerError(f"duplicate claim {name!r}")
        claims[name] = int(value) if value.isdigit() and len(value) < 16 else value
    return claims


@router.get("/issuer", response_class=HTMLResponse)
def issuer_page(request: Request) -> Response:
    maker = _user(request, Role.ISSUER_MAKER.value)
    checker = _user(request, Role.ISSUER_CHECKER.value)
    if maker is None and checker is None:
        return _render(request, "issuer.html", maker=None, checker=None)
    system = _system(request)
    issuer_id = (maker or checker).issuer_id  # type: ignore[union-attr]
    assert issuer_id is not None
    issuers = system.issuers
    drafts = [draft_dict(d, s.value) for d, s in issuers.drafts_for(issuer_id)]
    for d in drafts:
        d["ledger_status"] = issuers.chain_status(d["cert_id"])
        issued = issuers.issued.get(d["cert_id"])
        d["anchored_height"] = issued.anchored_height if issued else None
    key_id = issuers.active_key(issuer_id) if issuer_id in system.ledger.state.issuers else None
    return _render(
        request, "issuer.html", maker=maker, checker=checker, issuer_id=issuer_id,
        issuer_name=issuers.issuer_name(issuer_id),
        registered=issuer_id in system.ledger.state.issuers, active_key=key_id,
        drafts=drafts, holders=system.holder_ids(),
        requests=[status_request_dict(r) for r in issuers.requests_for(issuer_id)],
        maker_other_issuer=bool(maker and checker and maker.issuer_id != checker.issuer_id),
    )


@router.post("/issuer/draft")
def issuer_draft(
    request: Request,
    holder_id: Annotated[str, Form()],
    claims: Annotated[str, Form()],
    cert_id: Annotated[str, Form()] = "",
    schema_type: Annotated[str, Form()] = "degree_certificate",
    valid_from: Annotated[str, Form()] = "",
    valid_until: Annotated[str, Form()] = "",
) -> Response:
    maker = _user(request, Role.ISSUER_MAKER.value)
    if maker is None:
        return _login_redirect(Role.ISSUER_MAKER.value, "/ui/issuer")
    system = _system(request)

    def action() -> str:
        draft = system.create_draft(
            maker, issuer_id=maker.issuer_id or "", holder_id=holder_id,
            claims=_parse_claims(claims), cert_id=cert_id.strip() or None,
            schema_type=schema_type.strip(), valid_from=valid_from or None,
            valid_until=valid_until or None,
        )
        return f"Draft {draft.cert_id} created. Submit it for checker approval."

    return _act("/ui/issuer", action)


@router.post("/issuer/{cert_id}/submit")
def issuer_submit(request: Request, cert_id: str) -> Response:
    maker = _user(request, Role.ISSUER_MAKER.value)
    if maker is None:
        return _login_redirect(Role.ISSUER_MAKER.value, "/ui/issuer")
    system = _system(request)

    def action() -> str:
        system.issuers.submit(cert_id, maker.user_id, maker.issuer_id or "")
        return f"{cert_id} submitted -- waiting for a checker."

    return _act("/ui/issuer", action)


@router.post("/issuer/{cert_id}/approve")
def issuer_approve(request: Request, cert_id: str) -> Response:
    checker = _user(request, Role.ISSUER_CHECKER.value)
    if checker is None:
        return _login_redirect(Role.ISSUER_CHECKER.value, "/ui/issuer")
    system = _system(request)

    def action() -> str:
        issued = system.issuers.approve(cert_id, checker.user_id, checker.issuer_id or "")
        return (
            f"{cert_id} signed by {issued.key_id} in the signer service, anchored in block "
            f"#{issued.anchored_height} (finalized by checkpoint) and delivered to "
            f"{issued.holder_id}'s wallet."
        )

    return _act("/ui/issuer", action)


@router.post("/issuer/{cert_id}/reject")
def issuer_reject(
    request: Request, cert_id: str, reason: Annotated[str, Form()] = ""
) -> Response:
    checker = _user(request, Role.ISSUER_CHECKER.value)
    if checker is None:
        return _login_redirect(Role.ISSUER_CHECKER.value, "/ui/issuer")
    system = _system(request)

    def action() -> str:
        system.issuers.reject(cert_id, checker.user_id, checker.issuer_id or "", reason)
        return f"{cert_id} rejected."

    return _act("/ui/issuer", action)


@router.post("/issuer/{cert_id}/status-request")
def issuer_status_request(
    request: Request,
    cert_id: str,
    new_status: Annotated[str, Form()],
    reason: Annotated[str, Form()] = "",
) -> Response:
    maker = _user(request, Role.ISSUER_MAKER.value)
    if maker is None:
        return _login_redirect(Role.ISSUER_MAKER.value, "/ui/issuer")
    system = _system(request)

    def action() -> str:
        system.issuers.request_status_change(
            cert_id, maker.user_id, maker.issuer_id or "", new_status, reason
        )
        return f"Requested {new_status} for {cert_id} -- a checker must approve it."

    return _act("/ui/issuer", action)


@router.post("/issuer/status-requests/{request_id}/{decision}")
def issuer_status_decision(request: Request, request_id: str, decision: str) -> Response:
    checker = _user(request, Role.ISSUER_CHECKER.value)
    if checker is None:
        return _login_redirect(Role.ISSUER_CHECKER.value, "/ui/issuer")
    system = _system(request)

    def action() -> str:
        if decision == "approve":
            req = system.issuers.approve_status_change(
                request_id, checker.user_id, checker.issuer_id or ""
            )
            return (
                f"{req.cert_id} is now {req.new_status}: new signed status-list version and "
                f"CERT_STATUS_CHANGED mined in block #{req.height}."
            )
        system.issuers.reject_status_change(request_id, checker.user_id, checker.issuer_id or "")
        return "Status change request rejected."

    return _act("/ui/issuer", action)


# --- Holder wallet ----------------------------------------------------------


@router.get("/holder", response_class=HTMLResponse)
def holder_page(request: Request, session: str = "") -> Response:
    holder = _user(request, Role.HOLDER.value)
    if holder is None:
        return _render(request, "holder.html", holder=None)
    system = _system(request)
    creds = []
    for c in system.wallets.credentials(holder.user_id):
        creds.append({
            "cert_id": c.cert_id, "issuer_name": c.issuer_name, "issuer_id": c.header.issuer_id,
            "claims": [(s.claim.name, s.claim.value) for s in c.salted_claims],
            "valid_from": c.header.valid_from, "valid_until": c.header.valid_until,
            "anchored_height": c.anchored_height, "key_id": c.header.key_id,
            "ledger_status": system.issuers.chain_status(c.cert_id),
            "qr_payload": c.qr_payload().decode(),
        })
    pending = None
    if session:
        try:
            pending = session_dict(system.verifier.get_session(session))
        except VerifierError:
            pending = None
    return _render(
        request, "holder.html", holder=holder, creds=creds, session_code=session,
        pending=pending, fingerprint=system.wallets.fingerprint(holder.user_id),
    )


@router.get("/holder/{cert_id}/pdf")
def holder_pdf(request: Request, cert_id: str) -> Response:
    holder = _user(request, Role.HOLDER.value)
    if holder is None:
        return _login_redirect(Role.HOLDER.value, "/ui/holder")
    try:
        cred = _system(request).wallets.get(holder.user_id, cert_id)
    except WalletError as exc:
        return _back("/ui/holder", err=str(exc))
    return Response(
        cred.pdf, media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{cert_id}.pdf"'},
    )


@router.get("/holder/{cert_id}/qr.png")
def holder_qr(request: Request, cert_id: str) -> Response:
    holder = _user(request, Role.HOLDER.value)
    if holder is None:
        return Response(status_code=401)
    try:
        png = _system(request).wallets.qr_png(holder.user_id, cert_id)
    except WalletError:
        return Response(status_code=404)
    return Response(png, media_type="image/png")


@router.post("/holder/present")
async def holder_present(request: Request) -> Response:
    form = await request.form()
    holder = _user(request, Role.HOLDER.value)
    if holder is None:
        return _login_redirect(Role.HOLDER.value, "/ui/holder")
    system = _system(request)
    session_id = str(form.get("session_id", "")).strip().upper()
    cert_id = str(form.get("cert_id", ""))
    disclose = [str(v) for v in form.getlist("disclose")]

    try:
        session = system.verifier.get_session(session_id)
        presentation = system.wallets.present(
            holder.user_id, cert_id, disclose, session.nonce, session.verifier_id
        )
        done = system.verifier.submit_presentation(session.session_id, presentation)
    except _DOMAIN_ERRORS as exc:
        return _back("/ui/holder", err=str(exc))
    assert done.report is not None
    shown = ", ".join(disclose) if disclose else "no claims"
    message = (
        f"Presented {cert_id} to {session.verifier_id} (revealed: {shown}). "
        f"Verifier result: {done.report.result}."
    )
    if is_success(done.report.result):
        return _back("/ui/holder", msg=message)
    return _back("/ui/holder", err=message)


# --- Verifier (public) ------------------------------------------------------


@router.get("/verifier", response_class=HTMLResponse)
def verifier_page(request: Request) -> HTMLResponse:
    sessions = sorted(
        _system(request).verifier.sessions.values(), key=lambda s: s.created_at, reverse=True
    )[:10]
    return _render(request, "verifier.html", sessions=[session_dict(s) for s in sessions])


@router.post("/verifier/session")
def verifier_new_session(
    request: Request,
    verifier_id: Annotated[str, Form()],
    requested_claims: Annotated[str, Form()] = "",
) -> Response:
    try:
        session = _system(request).verifier.create_session(
            verifier_id, requested_claims.replace(",", " ").split()
        )
    except VerifierError as exc:
        return _back("/ui/verifier", err=str(exc))
    return RedirectResponse(f"/ui/verifier/session/{session.session_id}", status_code=303)


@router.get("/verifier/session/{session_id}", response_class=HTMLResponse)
def verifier_session(request: Request, session_id: str) -> Response:
    try:
        session = _system(request).verifier.get_session(session_id)
    except VerifierError as exc:
        return _back("/ui/verifier", err=str(exc))
    return _render(request, "verifier_session.html", s=session_dict(session))


@router.post("/verifier/check", response_class=HTMLResponse)
async def verifier_check(
    request: Request,
    qr_payload: Annotated[str, Form()],
    pdf: Annotated[UploadFile | None, File()] = None,
) -> Response:
    system = _system(request)
    pdf_bytes = None
    if pdf is not None and pdf.filename:
        pdf_bytes = await pdf.read()
    try:
        header, signature, _ = decode_qr_payload(qr_payload)
    except DecodeError as exc:
        return _render(request, "verifier.html", status_code=400, err=str(exc), sessions=[])
    report = system.verifier.check_document(header, signature, pdf_bytes).report
    return _render(
        request, "verifier.html", sessions=[], doc_report=report_dict(report),
        doc_header=header.to_canonical_dict(), pdf_checked=pdf_bytes is not None,
    )


@router.get("/verifier/lookup", response_class=HTMLResponse)
def verifier_lookup(request: Request, cert_id: str) -> HTMLResponse:
    record = _system(request).ledger.state.certs.get(cert_id.strip())
    result = record.status if record is not None else "UNKNOWN (not found)"
    return _render(request, "verifier.html", sessions=[], cert_id=cert_id, result=result)


# --- Ledger explorer (public) -----------------------------------------------


@router.get("/ledger", response_class=HTMLResponse)
def ledger_page(request: Request) -> HTMLResponse:
    led = _system(request).ledger
    names = led.issuer_names()
    st = led.state
    registry = [
        {"issuer_id": i, "name": names.get(i, i),
         "key_list": [(kid, rec.effective_revocation_height, rec.suspected_compromise_height)
                  for kid, rec in sorted(st.keys.items()) if rec.issuer_id == i]}
        for i in sorted(st.issuers)
    ]
    return _render(
        request, "ledger.html",
        blocks=[block_dict(b, led.is_final(b.height)) for b in led.blocks[::-1]],
        validators=[(v.validator_id, v.tip.height, v.tip.hash, v.finalized_height)
                    for v in led.validators],
        witness=led.witness.entries[::-1][:10], registry=registry,
        status_lists=sorted(st.status_lists.items()),
    )


@router.get("/ledger/tx/{tx_id}", response_class=HTMLResponse)
def ledger_tx(request: Request, tx_id: str) -> Response:
    led = _system(request).ledger
    found = led.find_tx(tx_id)
    if found is None:
        return _back("/ui/ledger", err="No such transaction.")
    block, index = found
    return _render(
        request, "ledger_tx.html", tx=tx_dict(block.txs[index], full=True),
        proof=led.inclusion_proof(tx_id),
        block=block_dict(block, led.is_final(block.height), with_txs=False),
    )


# --- Admin / auditor ---------------------------------------------------------


def _admin_context(request: Request, admin: User | None, auditor: User | None) -> dict[str, Any]:
    system = _system(request)
    council = system.council
    checks = [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in system.ledger.audit()]
    checks.append({
        "name": "signer audit log hash chain intact", "ok": system.signer.verify_log_integrity(),
        "detail": f"{len(system.signer.log)} signing requests logged",
    })
    st = system.ledger.state
    return {
        "admin": admin, "auditor": auditor,
        "is_member": admin is not None and council.is_council_member(admin.user_id),
        "proposals": [proposal_dict(p, council.threshold) for p in
                      sorted(council.proposals.values(), key=lambda p: p.created_at, reverse=True)],
        "issuers": sorted(st.issuers),
        "keys": sorted((kid, rec.issuer_id) for kid, rec in st.keys.items()
                       if rec.effective_revocation_height is None),
        "checks": checks, "alerts": system.ids.alerts[::-1][:25],
        "users": sorted(system.accounts.users.values(), key=lambda u: (u.role, u.user_id)),
        "signer_log": system.signer.log[::-1][:15],
        "txs": [(b.height, tx.tx_id, tx.type.value) for b in system.ledger.blocks for tx in b.txs],
        "tx_blocks": sorted({b.height for b in system.ledger.blocks if b.txs}),
        "tamper": None, "roles": [r.value for r in Role],
    }


@router.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request) -> Response:
    admin = _user(request, Role.ADMIN.value)
    auditor = _user(request, Role.AUDITOR.value)
    if admin is None and auditor is None:
        return _render(request, "admin.html", admin=None, auditor=None)
    return _render(request, "admin.html", **_admin_context(request, admin, auditor))


@router.post("/admin/propose")
def admin_propose(
    request: Request,
    kind: Annotated[str, Form()],
    issuer_id: Annotated[str, Form()] = "",
    name: Annotated[str, Form()] = "",
    key_id: Annotated[str, Form()] = "",
    compromised_since_height: Annotated[str, Form()] = "",
) -> Response:
    admin = _user(request, Role.ADMIN.value)
    if admin is None:
        return _login_redirect(Role.ADMIN.value, "/ui/admin")
    if kind not in (REGISTER_ISSUER, ADD_KEY, REVOKE_KEY):
        return _back("/ui/admin", err="Unknown proposal type.")
    system = _system(request)

    def action() -> str:
        p = system.council.propose(admin.user_id, kind, {
            "issuer_id": issuer_id, "name": name, "key_id": key_id,
            "compromised_since_height": compromised_since_height or None,
        })
        return (
            f"Proposal {p.proposal_id} created and signed by you (1 of "
            f"{system.council.threshold}). Another admin must approve it."
        )

    return _act("/ui/admin", action)


@router.post("/admin/proposals/{proposal_id}/approve")
def admin_approve(request: Request, proposal_id: str) -> Response:
    admin = _user(request, Role.ADMIN.value)
    if admin is None:
        return _login_redirect(Role.ADMIN.value, "/ui/admin")
    system = _system(request)

    def action() -> str:
        p = system.council.approve(proposal_id, admin.user_id)
        if p.status == "EXECUTED":
            return f"Threshold reached -- executed on the ledger in block #{p.executed_height}."
        if p.status == "FAILED":
            raise CouncilError(f"ledger rejected the proposal: {p.error}")
        return f"Approved ({len(p.approvals)} of {system.council.threshold})."

    return _act("/ui/admin", action)


@router.post("/admin/users")
def admin_create_user(
    request: Request,
    user_id: Annotated[str, Form()],
    password: Annotated[str, Form()],
    role: Annotated[str, Form()],
    issuer_id: Annotated[str, Form()] = "",
) -> Response:
    admin = _user(request, Role.ADMIN.value)
    if admin is None:
        return _login_redirect(Role.ADMIN.value, "/ui/admin")
    system = _system(request)

    def action() -> str:
        user = system.accounts.register(user_id.strip(), password, role, issuer_id.strip() or None)
        extra = (
            f" TOTP secret (load into an authenticator): {user.mfa_secret.hex()}"
            if user.mfa_secret else ""
        )
        return f"Created {user.user_id} ({user.role}).{extra}"

    return _act("/ui/admin", action)


@router.post("/admin/tamper", response_class=HTMLResponse)
def admin_tamper(
    request: Request,
    mode: Annotated[str, Form()],
    target: Annotated[str, Form()],
) -> Response:
    admin = _user(request, Role.ADMIN.value)
    if admin is None:
        return _login_redirect(Role.ADMIN.value, "/ui/admin")
    led = _system(request).ledger
    try:
        if mode == "edit":
            steps = led.simulate_edit(int(target))
            title = f"Edit a transaction inside block #{target}"
        else:
            steps = led.simulate_rewrite(target)
            title = "Erase a transaction from history and re-mine (colluding operator)"
    except ValueError as exc:
        return _back("/ui/admin", err=str(exc))
    context = _admin_context(request, admin, _user(request, Role.AUDITOR.value))
    context["tamper"] = {"title": title, "steps": [st.__dict__ for st in steps]}
    return _render(request, "admin.html", **context)
