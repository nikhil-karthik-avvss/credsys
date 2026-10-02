"""Human-readable PDF rendering and QR payload generation (brief Section 4.3).

The PDF is rendered directly from the same claims that are committed in the
Merkle tree, so a test can round-trip-verify them (render -> extract text ->
compare). No third-party PDF *parsing* library is in the allowed dependency
list, so `extract_pdf_text` is a small from-scratch extractor tailored to the
simple, uncompressed structure this module writes (see its docstring) --
it is not a general-purpose PDF reader.
"""

from __future__ import annotations

import base64
import json
import re
import zlib

import qrcode
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from credsys.credential.commitments import Claim

_PDF_COMPRESSION = 0  # reportlab canvas default; see module docstring


def render_credential_pdf(cert_id: str, issuer_id: str, claims: list[Claim]) -> bytes:
    """Render a simple one-page PDF listing cert_id, issuer, and each claim as
    plain text lines. Deterministic layout (no compression) so the text can be
    round-tripped by extract_pdf_text for the claims-match test.
    """
    import io

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4, pageCompression=_PDF_COMPRESSION)
    width, height = A4
    y = height - 72
    c.setFont("Helvetica-Bold", 16)
    c.drawString(72, y, "Verifiable Credential")
    y -= 28
    c.setFont("Helvetica", 11)
    c.drawString(72, y, f"Certificate ID: {cert_id}")
    y -= 18
    c.drawString(72, y, f"Issuer: {issuer_id}")
    y -= 28
    c.setFont("Helvetica-Bold", 12)
    c.drawString(72, y, "Claims")
    y -= 20
    c.setFont("Helvetica", 11)
    for claim in sorted(claims, key=lambda cl: cl.name):
        c.drawString(90, y, f"{claim.name}: {claim.value}")
        y -= 16
    c.showPage()
    c.save()
    return buf.getvalue()


_TEXT_SHOW_RE = re.compile(rb"\((?:[^()\\]|\\.)*\)\s*Tj")


def _decode_pdf_string(raw: bytes) -> str:
    """Decode a PDF literal string `(...)` (raw includes the parens), unescaping
    \\( \\) \\\\ sequences.
    """
    inner = raw[1:-1]
    return (
        inner.decode("latin-1")
        .replace("\\(", "(")
        .replace("\\)", ")")
        .replace("\\\\", "\\")
    )


def extract_pdf_text(pdf_bytes: bytes) -> str:
    """Extract visible text from a PDF produced by `render_credential_pdf`.

    Handles both uncompressed content streams (pageCompression=0, used here)
    and, defensively, zlib/FlateDecode-compressed streams, by locating each
    `stream ... endstream` block, attempting inflate, and regex-matching
    `(...) Tj` text-show operators. This is deliberately narrow -- it is not a
    general PDF parser -- but it is sufficient to round-trip this module's own
    simple output for the claims-integrity test (brief Section 4.3).
    """
    lines: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", pdf_bytes, re.DOTALL):
        raw = match.group(1)
        try:
            content = zlib.decompress(raw)
        except zlib.error:
            content = raw
        for m in _TEXT_SHOW_RE.finditer(content):
            token = m.group(0)
            paren_body = token[: token.rindex(b")") + 1]
            lines.append(_decode_pdf_string(paren_body))
    return "\n".join(lines)


def generate_qr_payload(
    header_dict: dict[str, object], signature_hex: str, ledger_ref: str | None = None
) -> bytes:
    """Compact base64url JSON payload for the QR code: header + signature +
    an optional ledger reference. No plaintext claim values -- only what the
    holder has chosen to put on the credential's public face.
    """
    payload = {"header": header_dict, "sig": signature_hex, "ledger_ref": ledger_ref}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(raw)


def generate_qr_png(payload: bytes) -> bytes:
    import io

    img = qrcode.make(payload)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
