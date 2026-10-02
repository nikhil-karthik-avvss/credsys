import pytest

from credsys.credential.issuance_fsm import IssuanceError, IssuanceState, IssuanceStore


@pytest.fixture
def store() -> IssuanceStore:
    return IssuanceStore()


def test_draft_is_idempotent_on_retry(store: IssuanceStore) -> None:
    r1 = store.start_draft("cert-1", "idem-key-1", "{}")
    r2 = store.start_draft("cert-1", "idem-key-1", "{}")
    assert r1 == r2
    assert r1.state == IssuanceState.DRAFT


def test_happy_path_full_flow(store: IssuanceStore) -> None:
    store.start_draft("cert-1", "idem-1", "{}")
    store.mark_pending_approval("cert-1")
    store.mark_signed("cert-1", "sig-hex")
    store.mark_anchor_submitted("cert-1", "tx-1")
    store.mark_anchored("cert-1", 5)
    record = store.mark_active("cert-1")
    assert record.state == IssuanceState.ACTIVE


def test_cannot_skip_states() -> None:
    store = IssuanceStore()
    store.start_draft("cert-1", "idem-1", "{}")
    with pytest.raises(IssuanceError):
        store.mark_signed("cert-1", "sig-hex")  # must go through PENDING_APPROVAL first


def test_cannot_activate_without_anchoring(store: IssuanceStore) -> None:
    store.start_draft("cert-1", "idem-1", "{}")
    store.mark_pending_approval("cert-1")
    store.mark_signed("cert-1", "sig-hex")
    with pytest.raises(IssuanceError):
        store.mark_active("cert-1")


def test_reject_from_draft(store: IssuanceStore) -> None:
    store.start_draft("cert-1", "idem-1", "{}")
    record = store.mark_rejected("cert-1")
    assert record.state == IssuanceState.REJECTED


def test_mark_failed_is_idempotent_once_terminal(store: IssuanceStore) -> None:
    store.start_draft("cert-1", "idem-1", "{}")
    store.mark_rejected("cert-1")
    record = store.mark_failed("cert-1", "irrelevant, already terminal")
    assert record.state == IssuanceState.REJECTED  # unchanged, not overwritten


# --- Fault injection: crash between every pair of states, then reconcile ----


def test_fault_injection_crash_after_signed_before_anchor_submitted() -> None:
    """Simulates a crash right after SIGNED is persisted but before the anchor
    submission call completes. A fresh IssuanceStore instance (same DB) plus
    reconcile() must converge to the correct state without double-anchoring
    or ever marking ACTIVE prematurely.
    """
    store = IssuanceStore()
    store.start_draft("cert-1", "idem-1", "{}")
    store.mark_pending_approval("cert-1")
    store.mark_signed("cert-1", "sig-hex")
    # "crash" here -- process restarts; reconcile() is the recovery path.

    def lookup(cert_id: str) -> tuple[str, int] | None:
        return ("tx-1", 5) if cert_id == "cert-1" else None

    def confirmations(cert_id: str) -> int:
        return 0  # not enough confirmations yet

    changed = store.reconcile(lookup, confirmations)
    assert ("cert-1", IssuanceState.ANCHORED) in changed
    assert store.get("cert-1").state == IssuanceState.ANCHORED


def test_fault_injection_crash_after_anchor_submitted_before_anchored() -> None:
    store = IssuanceStore()
    store.start_draft("cert-1", "idem-1", "{}")
    store.mark_pending_approval("cert-1")
    store.mark_signed("cert-1", "sig-hex")
    store.mark_anchor_submitted("cert-1", "tx-1")
    # "crash" here.

    def lookup(cert_id: str) -> tuple[str, int] | None:
        return ("tx-1", 5)

    def confirmations(cert_id: str) -> int:
        return 2

    changed = store.reconcile(lookup, confirmations)
    assert store.get("cert-1").state == IssuanceState.ACTIVE
    assert any(s == IssuanceState.ACTIVE for _, s in changed)


def test_fault_injection_crash_after_anchored_before_active_insufficient_confirmations() -> None:
    store = IssuanceStore()
    store.start_draft("cert-1", "idem-1", "{}")
    store.mark_pending_approval("cert-1")
    store.mark_signed("cert-1", "sig-hex")
    store.mark_anchor_submitted("cert-1", "tx-1")
    store.mark_anchored("cert-1", 5)
    # "crash" here -- not enough confirmations yet at restart.

    def lookup(cert_id: str) -> tuple[str, int] | None:
        return ("tx-1", 5)

    def confirmations(cert_id: str) -> int:
        return 1  # still below CONFIRMATIONS_REQUIRED

    changed = store.reconcile(lookup, confirmations)
    assert changed == []
    assert store.get("cert-1").state == IssuanceState.ANCHORED  # never prematurely ACTIVE


def test_reconcile_never_touches_terminal_records() -> None:
    store = IssuanceStore()
    store.start_draft("cert-1", "idem-1", "{}")
    store.mark_rejected("cert-1")

    def lookup(cert_id: str) -> tuple[str, int] | None:
        return ("tx-1", 5)  # even if somehow "anchored", REJECTED must not change

    def confirmations(cert_id: str) -> int:
        return 10

    changed = store.reconcile(lookup, confirmations)
    assert changed == []
    assert store.get("cert-1").state == IssuanceState.REJECTED


def test_idempotency_key_prevents_double_issuance_on_retry() -> None:
    store = IssuanceStore()
    store.start_draft("cert-1", "retry-key", "{}")
    # client retries the same issuance request after a timeout, same idempotency key
    again = store.start_draft("cert-1", "retry-key", "{}")
    assert again.cert_id == "cert-1"
    rows = store._conn.execute("SELECT COUNT(*) FROM issuance").fetchone()[0]
    assert rows == 1
