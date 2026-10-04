"""Issuance state machine with an outbox + idempotency keys (brief Section 6.3):
DRAFT -> PENDING_APPROVAL -> SIGNED -> ANCHOR_SUBMITTED -> ANCHORED -> ACTIVE
(+ FAILED, REJECTED). Backed by SQLite so a crash between any two states never
loses the record or leaves a signed-but-unanchored certificate marked ACTIVE.

`reconcile()` takes a small `LedgerLookup` callback instead of a live Chain
object, so this module is testable (including fault injection) without
spinning up a full ledger -- the real caller (api/) wires it to an actual
Chain query.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

CONFIRMATIONS_REQUIRED = 2


class IssuanceState(StrEnum):
    DRAFT = "DRAFT"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    SIGNED = "SIGNED"
    ANCHOR_SUBMITTED = "ANCHOR_SUBMITTED"
    ANCHORED = "ANCHORED"
    ACTIVE = "ACTIVE"
    FAILED = "FAILED"
    REJECTED = "REJECTED"


_TERMINAL_STATES = {IssuanceState.ACTIVE, IssuanceState.FAILED, IssuanceState.REJECTED}

# Allowed forward transitions (brief Section 6.3's linear happy path, plus
# FAILED/REJECTED reachable from any non-terminal state).
_ALLOWED_TRANSITIONS: dict[IssuanceState, set[IssuanceState]] = {
    IssuanceState.DRAFT: {IssuanceState.PENDING_APPROVAL, IssuanceState.REJECTED},
    IssuanceState.PENDING_APPROVAL: {IssuanceState.SIGNED, IssuanceState.REJECTED},
    IssuanceState.SIGNED: {IssuanceState.ANCHOR_SUBMITTED, IssuanceState.FAILED},
    IssuanceState.ANCHOR_SUBMITTED: {IssuanceState.ANCHORED, IssuanceState.FAILED},
    IssuanceState.ANCHORED: {IssuanceState.ACTIVE, IssuanceState.FAILED},
}


class IssuanceError(ValueError):
    pass


@dataclass(frozen=True)
class IssuanceRecord:
    cert_id: str
    idempotency_key: str
    state: IssuanceState
    header_json: str
    signature_hex: str | None
    anchor_tx_id: str | None
    anchored_height: int | None


LedgerLookup = Callable[[str], tuple[str, int] | None]  # cert_id -> (tx_id, height) | None


class IssuanceStore:
    def __init__(self, db_path: str = ":memory:") -> None:
        # check_same_thread=False: FastAPI's TestClient (and uvicorn's
        # threadpool for sync endpoints) may call us from a worker thread
        # different from the one that opened this connection; our own access
        # pattern is already effectively single-threaded-at-a-time per request.
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS issuance (
                cert_id TEXT PRIMARY KEY,
                idempotency_key TEXT UNIQUE NOT NULL,
                state TEXT NOT NULL,
                header_json TEXT NOT NULL,
                signature_hex TEXT,
                anchor_tx_id TEXT,
                anchored_height INTEGER,
                updated_at REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def start_draft(self, cert_id: str, idempotency_key: str, header_json: str) -> IssuanceRecord:
        """Idempotent: calling twice with the same idempotency_key returns the
        existing record rather than creating a duplicate (brief Section 6.3).
        """
        existing = self._get_by_idempotency_key(idempotency_key)
        if existing is not None:
            return existing
        self._conn.execute(
            "INSERT INTO issuance (cert_id, idempotency_key, state, header_json, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (cert_id, idempotency_key, IssuanceState.DRAFT.value, header_json, time.time()),
        )
        self._conn.commit()
        record = self.get(cert_id)
        assert record is not None
        return record

    def _get_by_idempotency_key(self, idempotency_key: str) -> IssuanceRecord | None:
        row = self._conn.execute(
            "SELECT cert_id FROM issuance WHERE idempotency_key = ?", (idempotency_key,)
        ).fetchone()
        return self.get(row[0]) if row else None

    def get(self, cert_id: str) -> IssuanceRecord | None:
        row = self._conn.execute(
            "SELECT cert_id, idempotency_key, state, header_json, signature_hex, "
            "anchor_tx_id, anchored_height FROM issuance WHERE cert_id = ?",
            (cert_id,),
        ).fetchone()
        if row is None:
            return None
        return IssuanceRecord(
            cert_id=row[0], idempotency_key=row[1], state=IssuanceState(row[2]),
            header_json=row[3], signature_hex=row[4], anchor_tx_id=row[5], anchored_height=row[6],
        )

    def _transition(
        self, cert_id: str, new_state: IssuanceState, **fields: object
    ) -> IssuanceRecord:
        record = self.get(cert_id)
        if record is None:
            raise IssuanceError(f"no issuance record for cert_id {cert_id}")
        allowed = _ALLOWED_TRANSITIONS.get(record.state, set())
        if new_state not in allowed:
            raise IssuanceError(f"illegal transition {record.state.value} -> {new_state.value}")
        set_clauses = ", ".join(f"{k} = ?" for k in fields) + (", " if fields else "")
        self._conn.execute(
            f"UPDATE issuance SET state = ?, {set_clauses}updated_at = ? WHERE cert_id = ?",
            (new_state.value, *fields.values(), time.time(), cert_id),
        )
        self._conn.commit()
        updated = self.get(cert_id)
        assert updated is not None
        return updated

    def mark_pending_approval(self, cert_id: str) -> IssuanceRecord:
        return self._transition(cert_id, IssuanceState.PENDING_APPROVAL)

    def mark_signed(self, cert_id: str, signature_hex: str) -> IssuanceRecord:
        return self._transition(cert_id, IssuanceState.SIGNED, signature_hex=signature_hex)

    def mark_anchor_submitted(self, cert_id: str, anchor_tx_id: str) -> IssuanceRecord:
        return self._transition(cert_id, IssuanceState.ANCHOR_SUBMITTED, anchor_tx_id=anchor_tx_id)

    def mark_anchored(self, cert_id: str, height: int) -> IssuanceRecord:
        return self._transition(cert_id, IssuanceState.ANCHORED, anchored_height=height)

    def mark_active(self, cert_id: str) -> IssuanceRecord:
        record = self.get(cert_id)
        if record is None or record.state is not IssuanceState.ANCHORED:
            raise IssuanceError(
                "cannot mark ACTIVE: certificate must be ANCHORED first "
                "(brief: never active without anchoring + confirmations)"
            )
        return self._transition(cert_id, IssuanceState.ACTIVE)

    def mark_failed(self, cert_id: str, reason: str) -> IssuanceRecord:
        record = self.get(cert_id)
        if record is None:
            raise IssuanceError(f"no issuance record for cert_id {cert_id}")
        if record.state in _TERMINAL_STATES:
            return record  # already terminal; no-op (idempotent)
        return self._transition(cert_id, IssuanceState.FAILED)

    def mark_rejected(self, cert_id: str) -> IssuanceRecord:
        return self._transition(cert_id, IssuanceState.REJECTED)

    def reconcile(
        self, lookup: LedgerLookup, confirmations_available: Callable[[str], int]
    ) -> list[tuple[str, IssuanceState]]:
        """Converge every non-terminal record to a consistent state after a
        crash, without ever marking ACTIVE a certificate that isn't actually
        anchored with sufficient confirmations on the ledger (brief Section 6.3
        fault-injection requirement). Returns [(cert_id, new_state), ...] for
        every record that changed.
        """
        changed: list[tuple[str, IssuanceState]] = []
        rows = self._conn.execute(
            "SELECT cert_id FROM issuance WHERE state NOT IN (?, ?, ?)",
            (IssuanceState.ACTIVE.value, IssuanceState.FAILED.value, IssuanceState.REJECTED.value),
        ).fetchall()
        for (cert_id,) in rows:
            record = self.get(cert_id)
            assert record is not None
            if record.state in (IssuanceState.ANCHOR_SUBMITTED, IssuanceState.SIGNED):
                found = lookup(cert_id)
                if found is not None:
                    tx_id, height = found
                    if record.state is IssuanceState.SIGNED:
                        record = self.mark_anchor_submitted(cert_id, tx_id)
                    record = self.mark_anchored(cert_id, height)
                    changed.append((cert_id, record.state))
            if (
                record.state is IssuanceState.ANCHORED
                and confirmations_available(cert_id) >= CONFIRMATIONS_REQUIRED
            ):
                record = self.mark_active(cert_id)
                changed.append((cert_id, record.state))
        return changed
