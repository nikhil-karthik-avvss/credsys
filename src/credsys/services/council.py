"""Admin council: the k-of-n (2-of-3) governance workflow on top of
ledger/trust_registry.py (brief Section 5.5). One admin proposes an action
(onboard an issuer, add a key, revoke a key); a *different* admin approves;
once `threshold` distinct admins have signed the exact action payloads, the
transactions -- with every approval embedded -- are mined. The chain itself
re-verifies the approvals, so this module cannot shortcut the threshold.

Each admin's approval key models a personal hardware token: it lives here,
keyed by admin user id, and is only ever used to sign for that admin.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.ledger import trust_registry
from credsys.ledger.chain import ChainError
from credsys.ledger.tx import TxType, sign_tx
from credsys.services.ledger_service import LedgerService, new_tx
from credsys.signer.service import SignerService

REGISTER_ISSUER = "REGISTER_ISSUER"
ADD_KEY = "ADD_KEY"
REVOKE_KEY = "REVOKE_KEY"
PROPOSAL_KINDS = (REGISTER_ISSUER, ADD_KEY, REVOKE_KEY)


class CouncilError(ValueError):
    pass


@dataclass
class Proposal:
    proposal_id: str
    kind: str
    summary: str
    proposer: str
    created_at: float
    actions: list[tuple[TxType, dict[str, Any]]]
    approvals: dict[str, list[str]] = field(default_factory=dict)  # admin_id -> sig hex per action
    status: str = "PENDING"  # PENDING | EXECUTED | FAILED
    executed_height: int | None = None
    error: str | None = None


class AdminCouncil:
    def __init__(
        self,
        provider: CryptoProvider,
        admin_keys: dict[str, RSAKeyData],
        ledger: LedgerService,
        signer: SignerService,
        *,
        key_bits: int,
        threshold: int = trust_registry.DEFAULT_THRESHOLD,
    ) -> None:
        self._provider = provider
        self._admin_keys = admin_keys
        self._ledger = ledger
        self._signer = signer
        self._key_bits = key_bits
        self.threshold = threshold
        self.proposals: dict[str, Proposal] = {}

    def admin_ids(self) -> list[str]:
        return sorted(self._admin_keys)

    def is_council_member(self, admin_id: str) -> bool:
        return admin_id in self._admin_keys

    def _next_key_id(self, issuer_id: str) -> str:
        n = 1
        while self._signer.has_key(f"{issuer_id}-KEY-{n:02d}"):
            n += 1
        return f"{issuer_id}-KEY-{n:02d}"

    def propose(self, admin_id: str, kind: str, params: dict[str, Any]) -> Proposal:
        if not self.is_council_member(admin_id):
            raise CouncilError(f"{admin_id} holds no admin key on the ledger")
        state = self._ledger.state
        actions: list[tuple[TxType, dict[str, Any]]]
        if kind == REGISTER_ISSUER:
            issuer_id = str(params.get("issuer_id", "")).strip()
            name = str(params.get("name", "")).strip() or issuer_id
            if not issuer_id:
                raise CouncilError("issuer_id is required")
            if issuer_id in state.issuers:
                raise CouncilError(f"issuer {issuer_id} is already registered")
            # The signing key is generated INSIDE the signer; only its public
            # half is ever seen by the council and written to the ledger.
            key_id = self._next_key_id(issuer_id)
            pub = self._signer.generate_key(key_id, self._key_bits)
            actions = [
                (TxType.ISSUER_REGISTERED, {"issuer_id": issuer_id, "name": name}),
                (TxType.KEY_ADDED,
                 {"issuer_id": issuer_id, "key_id": key_id, "n": pub.n, "e": pub.e}),
            ]
            summary = f"Register issuer {issuer_id} ({name}) with signing key {key_id}"
        elif kind == ADD_KEY:
            issuer_id = str(params.get("issuer_id", "")).strip()
            if issuer_id not in state.issuers:
                raise CouncilError(f"issuer {issuer_id} is not registered")
            key_id = self._next_key_id(issuer_id)
            pub = self._signer.generate_key(key_id, self._key_bits)
            actions = [
                (TxType.KEY_ADDED,
                 {"issuer_id": issuer_id, "key_id": key_id, "n": pub.n, "e": pub.e}),
            ]
            summary = f"Add signing key {key_id} for {issuer_id}"
        elif kind == REVOKE_KEY:
            key_id = str(params.get("key_id", "")).strip()
            record = state.keys.get(key_id)
            if record is None:
                raise CouncilError(f"unknown key {key_id}")
            if record.effective_revocation_height is not None:
                raise CouncilError(f"key {key_id} is already revoked")
            payload: dict[str, Any] = {"key_id": key_id}
            compromised = params.get("compromised_since_height")
            if compromised not in (None, ""):
                payload["suspected_compromise_height"] = int(compromised)
            actions = [(TxType.KEY_REVOKED, payload)]
            summary = f"Revoke key {key_id}" + (
                f" (suspected compromise since height {compromised})"
                if "suspected_compromise_height" in payload else ""
            )
        else:
            raise CouncilError(f"unknown proposal kind {kind!r}")

        proposal = Proposal(
            proposal_id=uuid.uuid4().hex[:10], kind=kind, summary=summary, proposer=admin_id,
            created_at=time.time(), actions=actions,
        )
        self.proposals[proposal.proposal_id] = proposal
        self._sign(proposal, admin_id)  # proposing counts as the first approval
        return proposal

    def approve(self, proposal_id: str, admin_id: str) -> Proposal:
        proposal = self.proposals.get(proposal_id)
        if proposal is None:
            raise CouncilError("no such proposal")
        if proposal.status != "PENDING":
            raise CouncilError(f"proposal is already {proposal.status}")
        if not self.is_council_member(admin_id):
            raise CouncilError(f"{admin_id} holds no admin key on the ledger")
        if admin_id in proposal.approvals:
            raise CouncilError("you have already approved this proposal (needs a different admin)")
        self._sign(proposal, admin_id)
        if len(proposal.approvals) >= self.threshold:
            self._execute(proposal, admin_id)
        return proposal

    def _final_payload(self, tx_type: TxType, payload: dict[str, Any]) -> dict[str, Any]:
        # KEY_REVOKED's effective height is pinned at proposal time (the next
        # block height then), so every admin signs the same payload and the
        # revocation covers anything anchored with the key after it was raised.
        if tx_type is TxType.KEY_REVOKED and "effective_height" not in payload:
            return {**payload, "effective_height": self._ledger.tip.height + 1}
        return payload

    def _sign(self, proposal: Proposal, admin_id: str) -> None:
        key = self._admin_keys[admin_id]
        proposal.actions = [(t, self._final_payload(t, p)) for t, p in proposal.actions]
        proposal.approvals[admin_id] = [
            trust_registry.sign_admin_approval(self._provider, key, t.value, p).hex()
            for t, p in proposal.actions
        ]

    def _execute(self, proposal: Proposal, executing_admin: str) -> None:
        txs = []
        for i, (tx_type, payload) in enumerate(proposal.actions):
            approvals = [
                {"admin_id": aid, "sig": sigs[i]} for aid, sigs in proposal.approvals.items()
            ]
            tx = new_tx(tx_type, {**payload, "approvals": approvals}, executing_admin)
            txs.append(sign_tx(self._provider, self._admin_keys[executing_admin], tx))
        try:
            block = self._ledger.commit(txs)
        except ChainError as exc:
            proposal.status = "FAILED"
            proposal.error = str(exc)
            return
        proposal.status = "EXECUTED"
        proposal.executed_height = block.height
