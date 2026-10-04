"""Minimal server-rendered UI (brief Section 1/9: 4 pages, Jinja2+HTMX, no JS
build step). All four pages are public (no login) -- the issuer/holder/admin
pages are informational walkthroughs of the real API/CLI flows (the brief's
own cut-order puts UI polish first to cut; the underlying mechanisms they
describe are fully implemented and tested elsewhere). Only the verifier page
is interactive, reflecting the brief's "public verify needs no auth" design.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from credsys.api.deps import allow_public

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

router = APIRouter(prefix="/ui", dependencies=[Depends(allow_public)])


@router.get("/verifier", response_class=HTMLResponse)
def verifier_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "verifier.html", {})


@router.get("/verifier/lookup", response_class=HTMLResponse)
def verifier_lookup(request: Request, cert_id: str) -> HTMLResponse:
    app_state = request.app.state.app_state
    record = app_state.issuance.get(cert_id)
    result = record.state.value if record is not None else "UNKNOWN (not found)"
    context = {"cert_id": cert_id, "result": result}
    return templates.TemplateResponse(request, "verifier.html", context)


@router.get("/issuer", response_class=HTMLResponse)
def issuer_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "issuer.html", {})


@router.get("/holder", response_class=HTMLResponse)
def holder_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "holder.html", {})


@router.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "admin.html", {})
