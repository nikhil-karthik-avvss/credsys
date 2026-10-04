"""Attack 6: Replay -- resubmit an old ledger tx (same nonce) and an old
PoP presentation (same challenge nonce). Expected: both rejected.
"""

from __future__ import annotations

import time
import uuid

from attacks.common import AttackResult, report
from credsys.credential.presentation import NonceStore, respond_to_challenge, verify_pop
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger import trust_registry
from credsys.ledger.block import Block
from credsys.ledger.chain import Chain, ChainError
from credsys.ledger.pow import mine
from credsys.ledger.tx import Transaction, TxType, sign_tx


def _mine_next(chain: Chain, txs: tuple) -> Block:
    block = Block(
        height=chain.tip.height + 1, timestamp=int(time.time()) + chain.tip.height + 1,
        prev_hash=chain.tip.hash, txs=txs, difficulty=8, miner_id="m",
    ).with_merkle_root()
    return mine(block, max_attempts=5_000_000)


def run() -> AttackResult:
    provider = ScratchProvider()

    # --- Ledger tx nonce replay ------------------------------------------
    admin1, admin2 = provider.rsa_generate(1024), provider.rsa_generate(1024)
    admin_pubs = {
        "admin-1": RSAKeyData(n=admin1.n, e=admin1.e),
        "admin-2": RSAKeyData(n=admin2.n, e=admin2.e),
    }
    chain = Chain(admin_public_keys=admin_pubs, provider=provider)

    approvals = trust_registry.build_approvals(
        provider, TxType.ISSUER_REGISTERED.value, {"issuer_id": "ORG-X"},
        [("admin-1", admin1), ("admin-2", admin2)],
    )
    good_tx = sign_tx(
        provider, admin1,
        Transaction(
            tx_id=str(uuid.uuid4()), type=TxType.ISSUER_REGISTERED,
            payload={"issuer_id": "ORG-X", "approvals": approvals}, prev_event_hash=None,
            nonce="replay-demo-nonce", signer_id="relayer",
        ),
    )
    chain.add_block(_mine_next(chain, (good_tx,)))  # legitimate use

    replay_tx = sign_tx(
        provider, admin1,
        Transaction(
            tx_id=str(uuid.uuid4()), type=TxType.ISSUER_REGISTERED,
            payload={"issuer_id": "ORG-Y", "approvals": approvals}, prev_event_hash=None,
            nonce="replay-demo-nonce", signer_id="relayer",  # same nonce as good_tx, replayed
        ),
    )
    try:
        chain.add_block(_mine_next(chain, (replay_tx,)))
        tx_replay_rejected = False
    except ChainError:
        tx_replay_rejected = True

    # --- PoP replay --------------------------------------------------------
    holder_key = provider.rsa_generate(1024)
    store = NonceStore()
    nonce = store.issue(provider, "verifier-1")
    resp = respond_to_challenge(provider, holder_key, nonce, "cert-1", "verifier-1")
    first_use_ok = verify_pop(provider, holder_key, resp, store)
    replay_use_rejected = not verify_pop(provider, holder_key, resp, store)

    detected = tx_replay_rejected and first_use_ok and replay_use_rejected
    return AttackResult(
        name="06 Replay",
        description="Resubmit an old ledger tx nonce, and replay a used PoP response.",
        expected="both the tx-nonce replay and the PoP replay are rejected",
        actual=(
            f"tx_replay_rejected={tx_replay_rejected}, "
            f"pop_replay_rejected={replay_use_rejected}"
        ),
        detected=detected,
    )


if __name__ == "__main__":
    report(run())
