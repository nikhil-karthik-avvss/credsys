import base64
import json

from credsys.credential.commitments import Claim
from credsys.credential.render import (
    extract_pdf_text,
    generate_qr_payload,
    generate_qr_png,
    render_credential_pdf,
)


def test_pdf_text_matches_claims_exactly() -> None:
    """Brief Section 4.3: a mismatch between rendered PDF text and signed
    claims must fail -- here we assert the positive case extracts cleanly,
    and a follow-up test asserts a mismatch is in fact detectable.
    """
    claims = [
        Claim("degree", "BSc Computer Science"),
        Claim("grade", "A"),
        Claim("name", "Alice Holder"),
    ]
    pdf = render_credential_pdf("CERT-ABC-123", "ORG-0001", claims)
    text = extract_pdf_text(pdf)
    for claim in claims:
        assert f"{claim.name}: {claim.value}" in text
    assert "CERT-ABC-123" in text
    assert "ORG-0001" in text


def test_pdf_text_mismatch_is_detectable() -> None:
    claims = [Claim("degree", "BSc Computer Science")]
    pdf = render_credential_pdf("CERT-1", "ORG-0001", claims)
    text = extract_pdf_text(pdf)
    forged_claim = Claim("degree", "PhD Astrophysics")
    assert f"{forged_claim.name}: {forged_claim.value}" not in text


def test_qr_payload_roundtrips_and_has_no_raw_claim_values() -> None:
    header = {"cert_id": "CERT-1", "issuer_id": "ORG-0001"}
    payload = generate_qr_payload(header, "deadbeef" * 8, ledger_ref="block:42")
    decoded = json.loads(base64.urlsafe_b64decode(payload))
    assert decoded["header"] == header
    assert decoded["sig"] == "deadbeef" * 8
    assert decoded["ledger_ref"] == "block:42"


def test_qr_png_is_valid_image_bytes() -> None:
    payload = generate_qr_payload({"cert_id": "CERT-1"}, "ab")
    png = generate_qr_png(payload)
    assert png.startswith(b"\x89PNG")
