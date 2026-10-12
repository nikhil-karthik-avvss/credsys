"""JSON (de)serialization for what crosses a trust boundary as data: the
holder's presentation to a verifier, and the public credential payload
carried in a QR code. Kept separate so the API, UI and tests share one wire
format and every decode path validates its input the same way.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from credsys.credential.commitments import Claim, Disclosure
from credsys.credential.model import CredentialHeader
from credsys.credential.presentation import PoPResponse
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch.merkle import ProofStep

MAX_PAYLOAD_BYTES = 64_000


class DecodeError(ValueError):
    pass


def disclosure_to_dict(d: Disclosure) -> dict[str, Any]:
    return {
        "name": d.claim.name,
        "value": d.claim.value,
        "salt": d.salt.hex(),
        "proof": [{"hash": s.hash.hex(), "is_right": s.is_right} for s in d.proof],
    }


def disclosure_from_dict(data: dict[str, Any]) -> Disclosure:
    value = data["value"]
    if not isinstance(value, str | int | bool) and value is not None:
        raise DecodeError("claim values must be strings, integers, booleans or null")
    return Disclosure(
        claim=Claim(name=str(data["name"]), value=value),
        salt=bytes.fromhex(data["salt"]),
        proof=[ProofStep(hash=bytes.fromhex(s["hash"]), is_right=bool(s["is_right"]))
               for s in data["proof"]],
    )


@dataclass(frozen=True)
class Presentation:
    header: CredentialHeader
    signature: bytes
    disclosures: list[Disclosure]
    holder_public_key: RSAKeyData
    pop: PoPResponse

    def to_dict(self) -> dict[str, Any]:
        return {
            "header": self.header.to_canonical_dict(),
            "signature": self.signature.hex(),
            "disclosures": [disclosure_to_dict(d) for d in self.disclosures],
            "holder_public_key": {"n": format(self.holder_public_key.n, "x"),
                                  "e": self.holder_public_key.e},
            "pop": {
                "nonce": self.pop.nonce.hex(), "cert_id": self.pop.cert_id,
                "verifier_id": self.pop.verifier_id, "signature": self.pop.signature.hex(),
            },
        }


def presentation_from_dict(data: dict[str, Any]) -> Presentation:
    try:
        pk = data["holder_public_key"]
        pop = data["pop"]
        return Presentation(
            header=CredentialHeader.model_validate(data["header"]),
            signature=bytes.fromhex(data["signature"]),
            disclosures=[disclosure_from_dict(d) for d in data.get("disclosures", [])],
            holder_public_key=RSAKeyData(n=int(pk["n"], 16), e=int(pk["e"])),
            pop=PoPResponse(
                nonce=bytes.fromhex(pop["nonce"]), cert_id=str(pop["cert_id"]),
                verifier_id=str(pop["verifier_id"]), signature=bytes.fromhex(pop["signature"]),
            ),
        )
    except (KeyError, TypeError, ValueError, ValidationError) as exc:
        raise DecodeError(f"malformed presentation: {exc}") from exc


def decode_qr_payload(payload: str) -> tuple[CredentialHeader, bytes, str | None]:
    """Inverse of credential/render.py::generate_qr_payload."""
    raw_text = payload.strip()
    if len(raw_text) > MAX_PAYLOAD_BYTES:
        raise DecodeError("payload too large")
    try:
        raw = base64.urlsafe_b64decode(raw_text + "=" * (-len(raw_text) % 4))
        data = json.loads(raw)
        header = CredentialHeader.model_validate(data["header"])
        signature = bytes.fromhex(data["sig"])
        ledger_ref = data.get("ledger_ref")
    except (binascii.Error, json.JSONDecodeError, KeyError, TypeError, ValueError,
            ValidationError) as exc:
        raise DecodeError(f"malformed credential payload: {exc}") from exc
    return header, signature, ledger_ref
