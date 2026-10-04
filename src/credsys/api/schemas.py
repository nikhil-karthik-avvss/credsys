"""Pydantic request/response models for the API (brief Section 7)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=8, max_length=256)
    role: str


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
    cert_id: str = Field(min_length=1, max_length=128)
    issuer_id: str
    claims: dict[str, str | int | bool | None]
