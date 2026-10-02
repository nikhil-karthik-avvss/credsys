"""Pydantic models for the credential header signed by issuers (brief Section 4.2)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SchemaRef(BaseModel):
    model_config = ConfigDict(frozen=True)
    type: str
    version: str


class StatusListRef(BaseModel):
    model_config = ConfigDict(frozen=True)
    list_id: str
    index: int = Field(ge=0)


class CredentialHeader(BaseModel):
    """All fields here are exactly what gets JCS-canonicalized and hashed
    under the CERT_HEADER domain tag before RSA-PSS signing. Field order in
    this class is cosmetic only -- canonicalization re-sorts keys.
    """

    model_config = ConfigDict(frozen=True)

    v: str = "credsys/1"
    cert_id: str
    issuer_id: str
    key_id: str
    schema_: SchemaRef = Field(alias="schema")
    holder_pub: str
    claims_root: str  # hex
    pdf_hash: str | None = None  # hex sha256 of the rendered PDF, or None pre-render
    valid_from: str  # RFC3339
    valid_until: str | None = None  # RFC3339 or None (no expiry)
    status_list: StatusListRef

    def to_canonical_dict(self) -> dict[str, Any]:
        """Plain JSON-safe dict (str/int/bool/None only) for canonical.canonicalize()."""
        return {
            "v": self.v,
            "cert_id": self.cert_id,
            "issuer_id": self.issuer_id,
            "key_id": self.key_id,
            "schema": {"type": self.schema_.type, "version": self.schema_.version},
            "holder_pub": self.holder_pub,
            "claims_root": self.claims_root,
            "pdf_hash": self.pdf_hash,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "status_list": {
                "list_id": self.status_list.list_id,
                "index": self.status_list.index,
            },
        }
