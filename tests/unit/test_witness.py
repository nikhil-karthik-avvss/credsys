from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.witness import WitnessLog

provider = ScratchProvider()


def test_witness_log_self_consistent_when_untampered() -> None:
    log = WitnessLog(provider=provider)
    for h in range(1, 6):
        log.record(h, f"hash-{h}" * 4)
    assert log.verify_self_consistency()


def test_witness_detects_no_rewrite_for_matching_hash() -> None:
    log = WitnessLog(provider=provider)
    log.record(5, "real-hash")
    assert not log.detect_rewrite(5, "real-hash")


def test_witness_detects_rewrite_for_mismatched_hash() -> None:
    """Models a colluding set of validators that rewrite history and recompute
    PoW for the same height: the ledger's own data would agree with itself,
    but the independent witness's earlier record disagrees (brief Section 5.3).
    """
    log = WitnessLog(provider=provider)
    log.record(5, "original-honest-hash")
    assert log.detect_rewrite(5, "attacker-recomputed-hash")


def test_witness_no_opinion_on_unwitnessed_height() -> None:
    log = WitnessLog(provider=provider)
    log.record(5, "hash-5")
    assert not log.detect_rewrite(99, "whatever")


def test_tampered_witness_log_fails_self_consistency() -> None:
    log = WitnessLog(provider=provider)
    log.record(1, "hash-1")
    log.record(2, "hash-2")
    # Simulate tampering: splice in a forged entry with a fabricated prev-hash.
    from credsys.ledger.witness import WitnessEntry

    log.entries[1] = WitnessEntry(height=2, block_hash="forged", prev_entry_hash="00" * 32)
    assert not log.verify_self_consistency()
