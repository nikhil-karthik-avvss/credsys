"""Issuer workflow (brief Sections 4 and 6), end to end:

  maker drafts -> maker submits -> a *different* checker approves ->
  claims salted + committed, PDF rendered, header signed by the isolated
  signer (checker's approval token required) -> CERT_ANCHORED tx signed by
  the signer and mined -> FSM reconciles against the ledger -> ACTIVE ->
  credential delivered to the holder's wallet.

Status changes (revoke / suspend / reinstate) follow the same maker-checker
rule: a maker requests, a checker approves, and the new status-list version
plus a CERT_STATUS_CHANGED tx are signed and mined together.

The issuer's own copy of every credential's salts + claims is kept only in
envelope-encrypted form (storage/envelope.py) -- the ledger holds the
Merkle root alone.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from credsys.auth.approval import ApprovalToken, SeparationOfDutiesError, issue_approval
from credsys.credential import domain_tags
from credsys.credential.commitments import Claim, ClaimValue, commit_claims, salt_claims
from credsys.credential.issuance import header_hash
from credsys.credential.issuance_fsm import IssuanceError, IssuanceState, IssuanceStore
from credsys.credential.model import CredentialHeader, SchemaRef, StatusListRef
from credsys.credential.render import render_credential_pdf
from credsys.credential.status_list import StatusBit, StatusList, status_list_hash
from credsys.credential.verify import StatusListBundle
from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.ledger.block import Block
from credsys.ledger.chain import ChainError
from credsys.ledger.tx import Transaction, TxType, tx_hash
from credsys.services.ledger_service import LedgerService, new_tx
from credsys.services.wallet import WalletCredential, WalletService
from credsys.signer.service import SignerPolicyError, SignerService
from credsys.storage.envelope import EnvelopeSealedDocument, derive_master_key, seal_document

STATUS_LIST_SIZE = 1024
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CERT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_STATUS_BITS = {"ACTIVE": StatusBit.ACTIVE, "SUSPENDED": StatusBit.SUSPENDED,
                "REVOKED": StatusBit.REVOKED}


class IssuerError(ValueError):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def rfc3339_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _date_to_rfc3339(value: str | None, end_of_day: bool) -> str | None:
    if value is None or value == "":
        return None
    if not _DATE_RE.match(value):
        raise IssuerError("dates must be YYYY-MM-DD")
    return f"{value}T23:59:59Z" if end_of_day else f"{value}T00:00:00Z"


@dataclass
class Draft:
    cert_id: str
    issuer_id: str
    maker_id: str
    holder_id: str
    claims: dict[str, ClaimValue]
    schema_type: str
    valid_from: str
    valid_until: str | None
    created_at: float
    checker_id: str | None = None
    note: str | None = None


@dataclass
class IssuedCert:
    cert_id: str
    issuer_id: str
    holder_id: str
    key_id: str
    list_id: str
    status_index: int
    anchored_height: int
    last_event_hash: str


@dataclass
class StatusRequest:
    request_id: str
    cert_id: str
    issuer_id: str
    new_status: str
    reason: str
    maker_id: str
    created_at: float
    status: str = "PENDING"  # PENDING | APPROVED | REJECTED | FAILED
    checker_id: str | None = None
    height: int | None = None
    error: str | None = None


@dataclass
class IssuerRuntime:
    issuer_id: str
    list_id: str
    status_list: StatusList = field(default_factory=lambda: StatusList(STATUS_LIST_SIZE))
    version: int = 0
    compressed: bytes = b""
    signature: bytes = b""
    signing_key_id: str = ""
    next_index: int = 0


class CheckerKeyring:
    """Each checker's personal approval-signing key (modelling a smartcard):
    only ever used to sign approval tokens *as that checker*. The signer
    service knows only the public halves.
    """

    def __init__(self, provider: CryptoProvider, signer: SignerService, key_bits: int) -> None:
        self._provider = provider
        self._signer = signer
        self._key_bits = key_bits
        self._keys: dict[str, RSAKeyData] = {}

    def approve(
        self, checker_id: str, maker_id: str, domain_tag_name: str, payload_hash: bytes
    ) -> ApprovalToken:
        key = self._keys.get(checker_id)
        if key is None:
            key = self._provider.rsa_generate(self._key_bits)
            self._keys[checker_id] = key
            self._signer.register_checker(checker_id, key)
        return issue_approval(
            self._provider, key, token_id=uuid.uuid4().hex, maker_id=maker_id,
            checker_id=checker_id, domain_tag_name=domain_tag_name, payload_hash=payload_hash,
            issued_at=int(time.time()),
        )


class IssuerService:
    def __init__(
        self,
        provider: CryptoProvider,
        ledger: LedgerService,
        signer: SignerService,
        wallets: WalletService,
        *,
        key_bits: int,
        master_passphrase: bytes,
    ) -> None:
        self._provider = provider
        self._ledger = ledger
        self._signer = signer
        self._wallets = wallets
        self.keyring = CheckerKeyring(provider, signer, key_bits)
        self.fsm = IssuanceStore()
        self.drafts: dict[str, Draft] = {}
        self.issued: dict[str, IssuedCert] = {}
        self.status_requests: dict[str, StatusRequest] = {}
        self.runtimes: dict[str, IssuerRuntime] = {}
        self._master_key = derive_master_key(provider, master_passphrase, b"credsys-vault-salt")
        self.vault: dict[str, EnvelopeSealedDocument] = {}

    # --- Queries ------------------------------------------------------------

    def issuer_name(self, issuer_id: str) -> str:
        return self._ledger.issuer_names().get(issuer_id, issuer_id)

    def active_key(self, issuer_id: str) -> str | None:
        keys = [
            key_id for key_id, rec in self._ledger.state.keys.items()
            if rec.issuer_id == issuer_id and rec.effective_revocation_height is None
            and self._signer.has_key(key_id)
        ]
        return max(keys) if keys else None

    def drafts_for(self, issuer_id: str) -> list[tuple[Draft, IssuanceState]]:
        out = []
        for d in self.drafts.values():
            if d.issuer_id == issuer_id:
                rec = self.fsm.get(d.cert_id)
                assert rec is not None
                out.append((d, rec.state))
        return sorted(out, key=lambda x: x[0].created_at, reverse=True)

    def chain_status(self, cert_id: str) -> str | None:
        rec = self._ledger.state.certs.get(cert_id)
        return rec.status if rec is not None else None

    def requests_for(self, issuer_id: str) -> list[StatusRequest]:
        reqs = [r for r in self.status_requests.values() if r.issuer_id == issuer_id]
        return sorted(reqs, key=lambda r: r.created_at, reverse=True)

    def status_bundle(self, list_id: str) -> StatusListBundle | None:
        """Status list as a verifier sees it: the issuer-published list is only
        returned if its hash and version match what is anchored on the ledger,
        and its signing key is resolved from the ledger -- never from the issuer.
        """
        rt = next((r for r in self.runtimes.values() if r.list_id == list_id), None)
        record = self._ledger.state.status_lists.get(list_id)
        if rt is None or record is None or rt.version == 0:
            return None
        if record.version != rt.version:
            return None
        if record.list_hash != status_list_hash(self._provider, rt.compressed).hex():
            return None
        key = self._ledger.state.keys.get(rt.signing_key_id)
        if key is None:
            return None
        return StatusListBundle(
            status_list=StatusList.from_compressed_bytes(rt.compressed, STATUS_LIST_SIZE),
            issuer_public_key=key.public_key, compressed_bytes=rt.compressed,
            version=rt.version, signature=rt.signature,
        )

    def published_status_list(self, list_id: str) -> dict[str, Any] | None:
        rt = next((r for r in self.runtimes.values() if r.list_id == list_id), None)
        if rt is None or rt.version == 0:
            return None
        return {
            "list_id": rt.list_id, "issuer_id": rt.issuer_id, "version": rt.version,
            "size": STATUS_LIST_SIZE, "key_id": rt.signing_key_id,
            "compressed_hex": rt.compressed.hex(), "signature_hex": rt.signature.hex(),
        }

    # --- Maker actions ------------------------------------------------------

    def create_draft(
        self,
        *,
        maker_id: str,
        issuer_id: str,
        cert_id: str | None,
        holder_id: str,
        claims: dict[str, ClaimValue],
        schema_type: str = "degree_certificate",
        valid_from: str | None = None,
        valid_until: str | None = None,
    ) -> Draft:
        cert_id = cert_id or f"{issuer_id}-{uuid.uuid4().hex[:8].upper()}"
        if not _CERT_ID_RE.match(cert_id):
            raise IssuerError("cert_id may only contain letters, digits and . _ -")
        if cert_id in self.drafts or cert_id in self._ledger.state.certs:
            raise IssuerError(f"certificate {cert_id} already exists", 409)
        if not claims:
            raise IssuerError("a credential needs at least one claim")
        for name in claims:
            if not name or len(name) > 64:
                raise IssuerError("claim names must be 1-64 characters")
        start = _date_to_rfc3339(valid_from, end_of_day=False) or rfc3339_now()
        end = _date_to_rfc3339(valid_until, end_of_day=True)
        if end is not None and end <= start:
            raise IssuerError("valid_until must be after valid_from")
        draft = Draft(
            cert_id=cert_id, issuer_id=issuer_id, maker_id=maker_id, holder_id=holder_id,
            claims=dict(claims), schema_type=schema_type or "degree_certificate",
            valid_from=start, valid_until=end, created_at=time.time(),
        )
        idempotency_key = f"{issuer_id}:{maker_id}:{cert_id}"
        self.fsm.start_draft(cert_id, idempotency_key, json.dumps(
            {"issuer_id": issuer_id, "holder_id": holder_id, "claims": draft.claims}, sort_keys=True
        ))
        self.drafts[cert_id] = draft
        return draft

    def _draft_for(self, cert_id: str, issuer_id: str) -> Draft:
        draft = self.drafts.get(cert_id)
        if draft is None or draft.issuer_id != issuer_id:
            raise IssuerError("no such certificate draft for your issuer", 404)
        return draft

    def submit(self, cert_id: str, maker_id: str, issuer_id: str) -> IssuanceState:
        draft = self._draft_for(cert_id, issuer_id)
        if draft.maker_id != maker_id:
            raise IssuerError("only the maker who drafted this certificate can submit it", 403)
        try:
            return self.fsm.mark_pending_approval(cert_id).state
        except IssuanceError as exc:
            raise IssuerError(str(exc), 409) from exc

    def request_status_change(
        self, cert_id: str, maker_id: str, issuer_id: str, new_status: str, reason: str
    ) -> StatusRequest:
        if new_status not in _STATUS_BITS:
            raise IssuerError("new_status must be ACTIVE, SUSPENDED or REVOKED")
        issued = self.issued.get(cert_id)
        if issued is None or issued.issuer_id != issuer_id:
            raise IssuerError("no such issued certificate for your issuer", 404)
        current = self.chain_status(cert_id)
        if current == "REVOKED":
            raise IssuerError("certificate is revoked; its status can never change again", 409)
        if new_status == current:
            raise IssuerError(f"certificate is already {current}", 409)
        if new_status == "ACTIVE" and current != "SUSPENDED":
            raise IssuerError("only a SUSPENDED certificate can be reinstated", 409)
        req = StatusRequest(
            request_id=uuid.uuid4().hex[:10], cert_id=cert_id, issuer_id=issuer_id,
            new_status=new_status, reason=reason.strip() or "(no reason given)",
            maker_id=maker_id, created_at=time.time(),
        )
        self.status_requests[req.request_id] = req
        return req

    # --- Checker actions ----------------------------------------------------

    def _check_separation(self, maker_id: str, checker_id: str) -> None:
        if maker_id == checker_id:
            raise IssuerError("maker and checker must be different people", 403)

    def _sign(
        self, key_id: str, tag: bytes, tag_name: str, digest: bytes, maker_id: str, checker_id: str
    ) -> bytes:
        try:
            token = self.keyring.approve(checker_id, maker_id, tag_name, digest)
            return self._signer.sign(key_id, tag, digest, token)
        except (SignerPolicyError, SeparationOfDutiesError) as exc:
            raise IssuerError(f"signer refused: {exc}", 403) from exc

    def _signed_tx(
        self, tx: Transaction, key_id: str, maker_id: str, checker_id: str
    ) -> Transaction:
        digest = tx_hash(self._provider, tx)
        sig = self._sign(key_id, domain_tags.LEDGER_TX, "LEDGER_TX", digest, maker_id, checker_id)
        return tx.with_signature(sig)

    def _runtime(self, issuer_id: str) -> IssuerRuntime:
        rt = self.runtimes.get(issuer_id)
        if rt is None:
            rt = IssuerRuntime(issuer_id=issuer_id, list_id=f"{issuer_id}-status-1")
            self.runtimes[issuer_id] = rt
        return rt

    def _status_list_tx(
        self, rt: IssuerRuntime, new_list: StatusList, key_id: str, maker_id: str, checker_id: str
    ) -> tuple[Transaction, bytes, bytes, int]:
        version = rt.version + 1
        compressed = new_list.to_compressed_bytes()
        list_hash = status_list_hash(self._provider, compressed).hex()
        digest = domain_tags.domain_hash(
            self._provider, domain_tags.STATUS_LIST,
            {"list_id": rt.list_id, "version": version, "list_hash": list_hash},
        )
        list_sig = self._sign(
            key_id, domain_tags.STATUS_LIST, "STATUS_LIST", digest, maker_id, checker_id
        )
        tx = new_tx(
            TxType.STATUS_LIST_PUBLISHED,
            {"list_id": rt.list_id, "version": version, "list_hash": list_hash}, key_id,
        )
        return self._signed_tx(tx, key_id, maker_id, checker_id), compressed, list_sig, version

    def approve(self, cert_id: str, checker_id: str, issuer_id: str) -> IssuedCert:
        draft = self._draft_for(cert_id, issuer_id)
        record = self.fsm.get(cert_id)
        assert record is not None
        if record.state is not IssuanceState.PENDING_APPROVAL:
            raise IssuerError(f"certificate is {record.state.value}, not PENDING_APPROVAL", 409)
        self._check_separation(draft.maker_id, checker_id)
        if issuer_id not in self._ledger.state.issuers:
            raise IssuerError(f"issuer {issuer_id} is not registered on the ledger", 409)
        key_id = self.active_key(issuer_id)
        if key_id is None:
            raise IssuerError(f"issuer {issuer_id} has no active (unrevoked) signing key", 409)

        rt = self._runtime(issuer_id)
        if rt.next_index >= STATUS_LIST_SIZE:
            raise IssuerError("status list is full", 409)
        index = rt.next_index
        issuer_name = self.issuer_name(issuer_id)

        # 1. Salt + commit the claims; render the human-readable PDF.
        claims = [Claim(name, value) for name, value in draft.claims.items()]
        salted = salt_claims(claims)
        claims_root = commit_claims(salted)
        pdf = render_credential_pdf(cert_id, f"{issuer_name} ({issuer_id})", claims)
        header = CredentialHeader(
            cert_id=cert_id, issuer_id=issuer_id, key_id=key_id,
            schema=SchemaRef(type=draft.schema_type, version="1.0"),
            holder_pub=self._wallets.fingerprint(draft.holder_id),
            claims_root=claims_root.hex(), pdf_hash=self._provider.sha256(pdf).hex(),
            valid_from=draft.valid_from, valid_until=draft.valid_until,
            status_list=StatusListRef(list_id=rt.list_id, index=index),
        )

        # 2. Sign the header in the isolated signer (checker approval required).
        h = header_hash(self._provider, header)
        signature = self._sign(
            key_id, domain_tags.CERT_HEADER, "CERT_HEADER", h, draft.maker_id, checker_id
        )
        self.fsm.mark_signed(cert_id, signature.hex())

        # 3-4. Build, sign and mine the anchoring tx. A failure after signing
        #      leaves the record FAILED, never half-issued.
        try:
            block, anchor, new_list_state = self._anchor(draft, header, h, key_id, rt, checker_id)
        except IssuerError as exc:
            self.fsm.mark_failed(cert_id, str(exc))
            draft.note = f"anchoring failed: {exc}"
            raise

        if new_list_state is not None:
            _, rt.compressed, rt.signature, rt.version = new_list_state
            rt.signing_key_id = key_id
        rt.next_index += 1
        draft.checker_id = checker_id

        # 5. Reconcile the FSM against the ledger: ANCHORED, then ACTIVE once
        #    enough independent validators hold the block.
        self.fsm.reconcile(
            lookup=self._ledger.find_cert_anchor,
            confirmations_available=lambda cid: self._ledger.confirmations(block.height),
        )

        # 6. Off-chain: envelope-encrypt the issuer's copy of salts + claims;
        #    deliver the full credential to the holder's wallet.
        vault_doc = json.dumps(
            [{"name": s.claim.name, "value": s.claim.value, "salt": s.salt.hex()} for s in salted]
        ).encode()
        self.vault[cert_id] = seal_document(
            self._provider, self._master_key, vault_doc, associated_data=cert_id.encode()
        )
        self._wallets.deliver(draft.holder_id, WalletCredential(
            header=header, signature=signature, salted_claims=salted, pdf=pdf,
            issuer_name=issuer_name, anchored_height=block.height, received_at=time.time(),
        ))
        issued = IssuedCert(
            cert_id=cert_id, issuer_id=issuer_id, holder_id=draft.holder_id, key_id=key_id,
            list_id=rt.list_id, status_index=index, anchored_height=block.height,
            last_event_hash=tx_hash(self._provider, anchor).hex(),
        )
        self.issued[cert_id] = issued
        return issued

    def _anchor(
        self,
        draft: Draft,
        header: CredentialHeader,
        h: bytes,
        key_id: str,
        rt: IssuerRuntime,
        checker_id: str,
    ) -> tuple[Block, Transaction, tuple[Transaction, bytes, bytes, int] | None]:
        txs: list[Transaction] = []
        new_list_state = None
        if rt.version == 0:  # first issuance also publishes the issuer's status list
            new_list_state = self._status_list_tx(
                rt, rt.status_list, key_id, draft.maker_id, checker_id
            )
            txs.append(new_list_state[0])
        anchor = self._signed_tx(
            new_tx(TxType.CERT_ANCHORED, {
                "cert_id": header.cert_id, "header_hash": h.hex(),
                "claims_root": header.claims_root, "issuer_id": header.issuer_id,
                "key_id": key_id, "status_index": header.status_list.index,
            }, key_id),
            key_id, draft.maker_id, checker_id,
        )
        txs.append(anchor)
        self.fsm.mark_anchor_submitted(header.cert_id, anchor.tx_id)
        try:
            block = self._ledger.commit(txs)
        except ChainError as exc:
            raise IssuerError(f"ledger rejected the anchoring transaction: {exc}", 409) from exc
        return block, anchor, new_list_state

    def reject(self, cert_id: str, checker_id: str, issuer_id: str, reason: str) -> None:
        draft = self._draft_for(cert_id, issuer_id)
        self._check_separation(draft.maker_id, checker_id)
        try:
            self.fsm.mark_rejected(cert_id)
        except IssuanceError as exc:
            raise IssuerError(str(exc), 409) from exc
        draft.checker_id = checker_id
        draft.note = f"rejected: {reason.strip() or '(no reason given)'}"

    def approve_status_change(
        self, request_id: str, checker_id: str, issuer_id: str
    ) -> StatusRequest:
        req = self.status_requests.get(request_id)
        if req is None or req.issuer_id != issuer_id:
            raise IssuerError("no such status request for your issuer", 404)
        if req.status != "PENDING":
            raise IssuerError(f"request is already {req.status}", 409)
        self._check_separation(req.maker_id, checker_id)
        key_id = self.active_key(issuer_id)
        if key_id is None:
            raise IssuerError(f"issuer {issuer_id} has no active signing key", 409)
        issued = self.issued[req.cert_id]
        rt = self._runtime(issuer_id)

        new_list = StatusList.from_compressed_bytes(
            rt.status_list.to_compressed_bytes(), STATUS_LIST_SIZE
        )
        new_list.set(issued.status_index, _STATUS_BITS[req.new_status])
        list_tx, compressed, list_sig, version = self._status_list_tx(
            rt, new_list, key_id, req.maker_id, checker_id
        )
        change_tx = self._signed_tx(
            new_tx(TxType.CERT_STATUS_CHANGED, {
                "cert_id": req.cert_id, "new_status": req.new_status, "reason": req.reason,
            }, key_id, prev_event_hash=issued.last_event_hash),
            key_id, req.maker_id, checker_id,
        )
        try:
            block = self._ledger.commit([list_tx, change_tx])
        except ChainError as exc:
            req.status, req.error, req.checker_id = "FAILED", str(exc), checker_id
            raise IssuerError(f"ledger rejected the status change: {exc}", 409) from exc

        rt.status_list = new_list
        rt.compressed, rt.signature, rt.version, rt.signing_key_id = (
            compressed, list_sig, version, key_id
        )
        issued.last_event_hash = tx_hash(self._provider, change_tx).hex()
        req.status, req.checker_id, req.height = "APPROVED", checker_id, block.height
        return req

    def reject_status_change(self, request_id: str, checker_id: str, issuer_id: str) -> None:
        req = self.status_requests.get(request_id)
        if req is None or req.issuer_id != issuer_id:
            raise IssuerError("no such status request for your issuer", 404)
        if req.status != "PENDING":
            raise IssuerError(f"request is already {req.status}", 409)
        self._check_separation(req.maker_id, checker_id)
        req.status, req.checker_id = "REJECTED", checker_id
