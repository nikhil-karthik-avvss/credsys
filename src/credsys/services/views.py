"""Plain-dict views of system objects, shared by the JSON API and the HTML
UI so both show exactly the same data.
"""

from __future__ import annotations

from typing import Any

from credsys.credential.verify import VERIFIED, VERIFIED_NO_HOLDER_BINDING, VerificationReport
from credsys.ledger.block import Block
from credsys.ledger.tx import Transaction
from credsys.services.council import Proposal
from credsys.services.issuer import Draft, StatusRequest
from credsys.services.verifier import VerificationSession

_RESULT_EXPLANATIONS = {
    "VERIFIED": "Authentic, anchored, unrevoked, and presented by its rightful holder.",
    "VERIFIED_NO_HOLDER_BINDING": "Authentic, anchored and unrevoked -- but no holder "
    "proof-of-possession was given, so this does not prove the presenter owns it.",
    "INTEGRITY_FAILED": "The document or a disclosed claim does not match what the issuer signed.",
    "SIGNATURE_INVALID": "The issuer signature does not verify -- forged or altered header.",
    "ISSUER_UNTRUSTED": "The issuer or key is not in the ledger's trust registry.",
    "NOT_ANCHORED": "This credential was never anchored on the ledger (or does not match it).",
    "KEY_REVOKED_AT_ISSUANCE": "Signed with a key that was already revoked when it was anchored.",
    "NEEDS_REVALIDATION": "Anchored after the issuer key's suspected compromise -- reissue needed.",
    "EXPIRED": "The credential's validity period has ended.",
    "NOT_YET_VALID": "The credential's validity period has not started.",
    "SUSPENDED": "The issuer has temporarily suspended this credential.",
    "REVOKED": "The issuer has revoked this credential.",
    "POP_FAILED": "Holder proof-of-possession failed (wrong key, replayed or expired nonce).",
    "LEDGER_INCONSISTENT": "Status list or ledger head disagrees with what is anchored/witnessed.",
}


def is_success(result: str) -> bool:
    return result in (VERIFIED, VERIFIED_NO_HOLDER_BINDING)


def report_dict(report: VerificationReport) -> dict[str, Any]:
    return {
        "result": report.result,
        "ok": is_success(report.result),
        "explanation": _RESULT_EXPLANATIONS.get(report.result, ""),
        "steps": [{"name": s.name, "outcome": s.outcome, "detail": s.detail} for s in report.steps],
    }


def _short(value: Any) -> Any:
    if isinstance(value, int) and value.bit_length() > 64:
        return f"<{value.bit_length()}-bit int>"
    if isinstance(value, str) and len(value) > 80:
        return value[:24] + "..." + value[-8:]
    if isinstance(value, list):
        return f"<{len(value)} entries>"
    return value


def tx_dict(tx: Transaction, full: bool = False) -> dict[str, Any]:
    payload = tx.payload if full else {k: _short(v) for k, v in tx.payload.items()}
    return {
        "tx_id": tx.tx_id, "type": tx.type.value, "signer_id": tx.signer_id,
        "payload": payload, "prev_event_hash": tx.prev_event_hash,
        "signature": tx.signature.hex() if full else tx.signature.hex()[:16] + "...",
    }


def block_dict(block: Block, final: bool, with_txs: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {
        "height": block.height, "hash": block.hash, "prev_hash": block.prev_hash,
        "merkle_root": block.merkle_root_hex, "timestamp": block.timestamp,
        "difficulty": block.difficulty, "nonce": block.nonce, "miner_id": block.miner_id,
        "tx_count": len(block.txs), "final": final,
    }
    if with_txs:
        out["txs"] = [tx_dict(tx) for tx in block.txs]
    return out


def draft_dict(draft: Draft, state: str) -> dict[str, Any]:
    return {
        "cert_id": draft.cert_id, "issuer_id": draft.issuer_id, "state": state,
        "maker_id": draft.maker_id, "checker_id": draft.checker_id,
        "holder_id": draft.holder_id, "claims": draft.claims, "schema_type": draft.schema_type,
        "valid_from": draft.valid_from, "valid_until": draft.valid_until, "note": draft.note,
    }


def status_request_dict(req: StatusRequest) -> dict[str, Any]:
    return {
        "request_id": req.request_id, "cert_id": req.cert_id, "new_status": req.new_status,
        "reason": req.reason, "maker_id": req.maker_id, "status": req.status,
        "checker_id": req.checker_id, "height": req.height, "error": req.error,
    }


def proposal_dict(p: Proposal, threshold: int) -> dict[str, Any]:
    return {
        "proposal_id": p.proposal_id, "kind": p.kind, "summary": p.summary,
        "proposer": p.proposer, "approvals": sorted(p.approvals), "threshold": threshold,
        "status": p.status, "executed_height": p.executed_height, "error": p.error,
    }


def session_dict(s: VerificationSession) -> dict[str, Any]:
    return {
        "session_id": s.session_id, "verifier_id": s.verifier_id, "nonce": s.nonce.hex(),
        "requested_claims": s.requested_claims, "status": s.status, "cert_id": s.cert_id,
        "disclosed": s.disclosed,
        "report": report_dict(s.report) if s.report is not None else None,
    }
