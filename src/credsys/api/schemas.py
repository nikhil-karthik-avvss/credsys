"""Pydantic request/response models for the API (brief Section 7)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

ClaimValueIn = str | int | bool | None


class RegisterRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=8, max_length=256)
    role: str


class CreateUserRequest(RegisterRequest):
    issuer_id: str | None = None


class LoginRequest(BaseModel):
    user_id: str
    password: str


class LoginResponse(BaseModel):
    mfa_required: bool
    access_token: str | None = None
    refresh_token: str | None = None


class MfaVerifyRequest(BaseModel):
    user_id: str
    code: str = Field(min_length=6, max_length=8)


class RefreshRequest(BaseModel):
    refresh_token: str


class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str


class CreateCertificateDraftRequest(BaseModel):
    cert_id: str | None = Field(default=None, max_length=128)
    issuer_id: str
    holder_id: str = Field(min_length=1, max_length=128)
    claims: dict[str, ClaimValueIn]
    schema_type: str = Field(default="degree_certificate", max_length=64)
    valid_from: str | None = None  # YYYY-MM-DD
    valid_until: str | None = None  # YYYY-MM-DD


class ReasonRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


class StatusChangeRequest(BaseModel):
    new_status: str
    reason: str = Field(default="", max_length=500)


class ProposalRequest(BaseModel):
    kind: str
    issuer_id: str | None = None
    name: str | None = None
    key_id: str | None = None
    compromised_since_height: int | None = None


class VerificationSessionRequest(BaseModel):
    verifier_id: str = Field(min_length=1, max_length=128)
    requested_claims: list[str] = Field(default_factory=list)


class PresentRequest(BaseModel):
    session_id: str
    cert_id: str
    disclose: list[str] = Field(default_factory=list)


class SubmitPresentationRequest(BaseModel):
    presentation: dict[str, Any]


class DocumentVerifyRequest(BaseModel):
    qr_payload: str = Field(min_length=1, max_length=64_000)
    pdf_base64: str | None = Field(default=None, max_length=8_000_000)


class TamperEditRequest(BaseModel):
    height: int


class TamperRewriteRequest(BaseModel):
    tx_id: str
