"""Verifier side (brief Section 8). Two ways in:

1. Challenge session (full holder binding): the verifier opens a session,
   which issues a single-use, TTL-bound nonce. The holder answers it from
   their wallet with chosen disclosures + a PoP signature. The presentation
   is verified exactly once (the nonce is consumed) and the report kept on
   the session for the verifier to read.
2. Document check (no holder present): the public QR payload, optionally
   with the PDF, verified without PoP -> at best VERIFIED_NO_HOLDER_BINDING.

Both feed the same 11-step pipeline in credential/verify.py with live
ledger state: the trust registry, anchoring + checkpoint finality, key
validity at height, the ledger-matched status list, and the witness log.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field

from credsys.credential.commitments import Disclosure
from credsys.credential.model import CredentialHeader
from credsys.credential.presentation import NonceStore, PoPResponse, holder_key_fingerprint
from credsys.credential.verify import VerificationReport, verify_credential
from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.services.codec import Presentation
from credsys.services.issuer import IssuerService, rfc3339_now
from credsys.services.ledger_service import LedgerService

SESSION_TTL_SECONDS = 600


class VerifierError(ValueError):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class VerificationSession:
    session_id: str
    verifier_id: str
    nonce: bytes
    requested_claims: list[str]
    created_at: float
    status: str = "WAITING"  # WAITING | COMPLETED
    report: VerificationReport | None = None
    cert_id: str | None = None
    disclosed: dict[str, object] = field(default_factory=dict)
    completed_at: float | None = None


@dataclass(frozen=True)
class DocumentCheck:
    report: VerificationReport
    header: CredentialHeader


class VerifierService:
    def __init__(
        self, provider: CryptoProvider, ledger: LedgerService, issuers: IssuerService
    ) -> None:
        self._provider = provider
        self._ledger = ledger
        self._issuers = issuers
        self.nonces = NonceStore(ttl_seconds=SESSION_TTL_SECONDS)
        self.sessions: dict[str, VerificationSession] = {}

    def create_session(self, verifier_id: str, requested_claims: list[str]) -> VerificationSession:
        verifier_id = verifier_id.strip()
        if not verifier_id or len(verifier_id) > 128:
            raise VerifierError("verifier name must be 1-128 characters")
        session = VerificationSession(
            session_id=uuid.uuid4().hex[:8].upper(), verifier_id=verifier_id,
            nonce=self.nonces.issue(self._provider, verifier_id),
            requested_claims=[c.strip() for c in requested_claims if c.strip()],
            created_at=time.time(),
        )
        self.sessions[session.session_id] = session
        return session

    def get_session(self, session_id: str) -> VerificationSession:
        session = self.sessions.get(session_id.strip().upper())
        if session is None:
            raise VerifierError("no such verification session", 404)
        return session

    def submit_presentation(
        self, session_id: str, presentation: Presentation
    ) -> VerificationSession:
        session = self.get_session(session_id)
        if session.status != "WAITING":
            raise VerifierError("this session has already received a presentation", 409)
        report = self._run(
            presentation.header, presentation.signature,
            disclosures=presentation.disclosures, pop=presentation.pop,
            holder_key=presentation.holder_public_key,
        )
        session.report = report
        session.cert_id = presentation.header.cert_id
        session.disclosed = {d.claim.name: d.claim.value for d in presentation.disclosures}
        session.status = "COMPLETED"
        session.completed_at = time.time()
        return session

    def check_document(
        self, header: CredentialHeader, signature: bytes, pdf_bytes: bytes | None
    ) -> DocumentCheck:
        report = self._run(header, signature, pdf_bytes=pdf_bytes)
        return DocumentCheck(report=report, header=header)

    def _run(
        self,
        header: CredentialHeader,
        signature: bytes,
        *,
        pdf_bytes: bytes | None = None,
        disclosures: list[Disclosure] | None = None,
        pop: PoPResponse | None = None,
        holder_key: RSAKeyData | None = None,
    ) -> VerificationReport:
        state = self._ledger.state
        cert = state.certs.get(header.cert_id)
        witness_mismatch = cert is not None and self._ledger.witness_mismatch(cert.anchored_height)
        key_matches = (
            None if holder_key is None
            else holder_key_fingerprint(self._provider, holder_key) == header.holder_pub
        )
        return verify_credential(
            self._provider, header, signature, state,
            pdf_bytes=pdf_bytes, disclosures=disclosures,
            status_list_lookup=self._issuers.status_bundle,
            verifier_clock_rfc3339=rfc3339_now(),
            pop_response=pop, nonce_store=self.nonces if pop is not None else None,
            holder_public_key=holder_key, holder_key_matches_header=key_matches,
            anchored_height_is_final=self._ledger.is_final,
            witness_mismatch=witness_mismatch,
        )
