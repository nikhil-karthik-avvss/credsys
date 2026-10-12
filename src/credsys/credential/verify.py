"""Verification pipeline (brief Section 8): an ordered sequence of checks,
each recorded pass/fail/skipped, producing one of a fixed set of result
codes. A valid signature from an untrusted issuer must never yield VERIFIED
-- this is enforced by ordering (trust is resolved before the signature
check's result is allowed to matter) and tested directly.

All ledger/status/witness state is passed in rather than fetched by this
module, so the pipeline is tested without a live network (brief's own
"offline mode": the same function, fed a cached snapshot instead of a live
chain, with `offline=True` adding a staleness note instead of failing hard).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from credsys.credential import domain_tags
from credsys.credential.commitments import Disclosure, verify_disclosure
from credsys.credential.model import CredentialHeader
from credsys.credential.presentation import NonceStore, PoPResponse, verify_pop
from credsys.credential.status_list import StatusBit, StatusList, verify_status_list_signature
from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.ledger.chain import State as ChainState
from credsys.ledger.chain import needs_revalidation

ResultCode = str

VERIFIED = "VERIFIED"
VERIFIED_NO_HOLDER_BINDING = "VERIFIED_NO_HOLDER_BINDING"
INTEGRITY_FAILED = "INTEGRITY_FAILED"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
ISSUER_UNTRUSTED = "ISSUER_UNTRUSTED"
NOT_ANCHORED = "NOT_ANCHORED"
KEY_REVOKED_AT_ISSUANCE = "KEY_REVOKED_AT_ISSUANCE"
NEEDS_REVALIDATION = "NEEDS_REVALIDATION"
EXPIRED = "EXPIRED"
NOT_YET_VALID = "NOT_YET_VALID"
SUSPENDED = "SUSPENDED"
REVOKED = "REVOKED"
POP_FAILED = "POP_FAILED"
LEDGER_INCONSISTENT = "LEDGER_INCONSISTENT"

MAX_HEADER_FIELD_LENGTH = 10_000


@dataclass(frozen=True)
class StepResult:
    name: str
    outcome: str  # "pass" | "fail" | "skipped"
    detail: str = ""


@dataclass(frozen=True)
class StatusListBundle:
    status_list: StatusList
    issuer_public_key: RSAKeyData
    compressed_bytes: bytes
    version: int
    signature: bytes


StatusListLookup = Callable[[str], StatusListBundle | None]


@dataclass
class VerificationReport:
    result: ResultCode
    steps: list[StepResult] = field(default_factory=list)
    offline: bool = False
    stale_warning: str | None = None

    def add(self, name: str, outcome: str, detail: str = "") -> None:
        self.steps.append(StepResult(name=name, outcome=outcome, detail=detail))


def verify_credential(
    provider: CryptoProvider,
    header: CredentialHeader,
    signature: bytes,
    chain_state: ChainState,
    *,
    pdf_bytes: bytes | None = None,
    disclosures: list[Disclosure] | None = None,
    status_list_lookup: StatusListLookup | None = None,
    verifier_clock_rfc3339: str,
    pop_response: PoPResponse | None = None,
    nonce_store: NonceStore | None = None,
    holder_public_key: RSAKeyData | None = None,
    holder_key_matches_header: bool | None = None,
    require_holder_binding: bool = True,
    anchored_height_is_final: Callable[[int], bool] | None = None,
    witness_mismatch: bool = False,
    offline: bool = False,
) -> VerificationReport:
    report = VerificationReport(result=INTEGRITY_FAILED, offline=offline)

    # 1. Bound input sizes (brief step 1).
    for field_name, value in header.to_canonical_dict().items():
        if isinstance(value, str) and len(value) > MAX_HEADER_FIELD_LENGTH:
            report.add("size_bound", "fail", f"field {field_name} too large")
            report.result = INTEGRITY_FAILED
            return report
    report.add("size_bound", "pass")

    # 2. PDF hash recomputation, if a PDF was supplied.
    if pdf_bytes is not None:
        from credsys.crypto.scratch.sha256 import sha256

        recomputed = sha256(pdf_bytes).hexdigest()
        if header.pdf_hash is not None and recomputed != header.pdf_hash:
            report.add("pdf_hash", "fail", "rendered PDF does not match signed pdf_hash")
            report.result = INTEGRITY_FAILED
            return report
        report.add("pdf_hash", "pass")
    else:
        report.add("pdf_hash", "skipped", "no PDF supplied")

    # 3. Resolve issuer/key in the ledger-derived trust registry.
    key_record = chain_state.keys.get(header.key_id)
    if (
        key_record is None
        or key_record.issuer_id != header.issuer_id
        or header.issuer_id not in chain_state.issuers
    ):
        report.add("trust_registry", "fail", "issuer/key not found in ledger trust registry")
        report.result = ISSUER_UNTRUSTED
        return report
    report.add("trust_registry", "pass")

    # 4. Signature verification (only meaningful now that trust is resolved --
    # a valid signature from an untrusted issuer must never reach this point
    # as VERIFIED; see test_untrusted_issuer_valid_signature_is_not_verified).
    header_hash = domain_tags.domain_hash(
        provider, domain_tags.CERT_HEADER, header.to_canonical_dict()
    )
    if not provider.rsa_pss_verify(key_record.public_key, header_hash, signature):
        report.add("signature", "fail", "RSA-PSS signature invalid")
        report.result = SIGNATURE_INVALID
        return report
    report.add("signature", "pass")

    # 5. Ledger anchoring + inclusion/finality.
    cert_record = chain_state.certs.get(header.cert_id)
    if (
        cert_record is None
        or cert_record.header_hash != header_hash.hex()
        or cert_record.claims_root != header.claims_root
    ):
        report.add("anchoring", "fail", "certificate not anchored (or anchored data mismatch)")
        report.result = NOT_ANCHORED
        return report
    height_is_final = (
        anchored_height_is_final is None
        or anchored_height_is_final(cert_record.anchored_height)
    )
    if not height_is_final:
        if offline:
            report.add("anchoring", "pass", "finality not confirmed (offline mode)")
            report.stale_warning = "anchoring finality could not be confirmed offline"
        else:
            report.add("anchoring", "fail", "anchoring height not covered by a final checkpoint")
            report.result = NOT_ANCHORED
            return report
    else:
        report.add("anchoring", "pass")

    # 6. Key validity at anchoring height / suspected-compromise revalidation.
    if key_record.effective_revocation_height is not None and (
        cert_record.anchored_height >= key_record.effective_revocation_height
    ):
        report.add("key_validity", "fail", "key was already revoked at anchoring height")
        report.result = KEY_REVOKED_AT_ISSUANCE
        return report
    if needs_revalidation(key_record, cert_record.anchored_height):
        report.add("key_validity", "fail", "anchored after suspected key compromise")
        report.result = NEEDS_REVALIDATION
        return report
    report.add("key_validity", "pass")

    # 7. Validity window.
    if header.valid_until is not None and verifier_clock_rfc3339 > header.valid_until:
        report.add("validity_window", "fail", "credential has expired")
        report.result = EXPIRED
        return report
    if verifier_clock_rfc3339 < header.valid_from:
        report.add("validity_window", "fail", "credential not yet valid")
        report.result = NOT_YET_VALID
        return report
    report.add("validity_window", "pass")

    # 8. Status list.
    if status_list_lookup is not None:
        bundle = status_list_lookup(header.status_list.list_id)
        if bundle is None:
            report.add("status_list", "fail", "status list unavailable")
            report.result = LEDGER_INCONSISTENT
            return report
        sig_ok = verify_status_list_signature(
            provider, bundle.issuer_public_key, header.status_list.list_id,
            bundle.version, bundle.compressed_bytes, bundle.signature,
        )
        if not sig_ok:
            report.add("status_list", "fail", "status list signature invalid")
            report.result = LEDGER_INCONSISTENT
            return report
        bit = bundle.status_list.get(header.status_list.index)
        if bit is StatusBit.REVOKED:
            report.add("status_list", "fail", "certificate revoked")
            report.result = REVOKED
            return report
        if bit is StatusBit.SUSPENDED:
            report.add("status_list", "fail", "certificate suspended")
            report.result = SUSPENDED
            return report
        report.add("status_list", "pass")
    else:
        report.add("status_list", "skipped", "no status list lookup provided")

    # 9. Selective disclosures.
    if disclosures:
        for disclosure in disclosures:
            if not verify_disclosure(disclosure, bytes.fromhex(header.claims_root)):
                report.add("disclosures", "fail", f"disclosure for {disclosure.claim.name} invalid")
                report.result = INTEGRITY_FAILED
                return report
        report.add("disclosures", "pass")
    else:
        report.add("disclosures", "skipped", "no disclosures presented")

    # 10. Holder proof of possession.
    pop_ok = False
    if pop_response is not None and holder_public_key is not None and nonce_store is not None:
        if holder_key_matches_header is False:
            report.add(
                "pop", "fail", "presented holder key does not match the credential's holder_pub"
            )
            report.result = POP_FAILED
            return report
        if pop_response.cert_id != header.cert_id:
            report.add("pop", "fail", "proof of possession is bound to a different certificate")
            report.result = POP_FAILED
            return report
        pop_ok = verify_pop(provider, holder_public_key, pop_response, nonce_store)
        if not pop_ok:
            report.add("pop", "fail", "proof of possession failed")
            report.result = POP_FAILED
            return report
        report.add("pop", "pass")
    elif require_holder_binding:
        report.add("pop", "skipped", "no holder binding presented")
    else:
        report.add("pop", "skipped", "holder binding not required by this verifier")

    # 11. Witness cross-check (advisory unless it actively disagrees).
    if witness_mismatch:
        report.add("witness", "fail", "ledger head disagrees with external witness")
        report.result = LEDGER_INCONSISTENT
        return report
    report.add("witness", "pass" if not offline else "skipped")

    report.result = VERIFIED if pop_ok else VERIFIED_NO_HOLDER_BINDING
    return report
