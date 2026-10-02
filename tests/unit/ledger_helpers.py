"""Shared test helpers for ledger tests (not collected by pytest: no test_ prefix)."""

from __future__ import annotations

import time
import uuid

from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.ledger import trust_registry
from credsys.ledger.block import Block
from credsys.ledger.chain import Chain
from credsys.ledger.pow import mine
from credsys.ledger.tx import Transaction, TxType, sign_tx

TEST_DIFFICULTY = 8  # low, for fast test mining
DEFAULT_ADMIN_IDS = ("admin-1", "admin-2", "admin-3")


def make_tx(
    provider: CryptoProvider,
    ttype: TxType,
    payload: dict,
    signer_id: str,
    signing_key: RSAKeyData,
    nonce: str | None = None,
    tx_id: str | None = None,
) -> Transaction:
    tx = Transaction(
        tx_id=tx_id or str(uuid.uuid4()),
        type=ttype,
        payload=payload,
        prev_event_hash=None,
        nonce=nonce or str(uuid.uuid4()),
        signer_id=signer_id,
    )
    return sign_tx(provider, signing_key, tx)


def make_admin_action_tx(
    provider: CryptoProvider,
    ttype: TxType,
    action_payload: dict,
    approving_admins: list[tuple[str, RSAKeyData]],
    submitter_id: str = "relayer",
    submitter_key: RSAKeyData | None = None,
) -> Transaction:
    """Builds an ISSUER_REGISTERED/KEY_ADDED/KEY_REVOKED tx with k-of-n admin
    approvals embedded in the payload (brief Section 5.5 / trust_registry.py).
    The outer tx signature is cosmetic for this tx family (authorization comes
    from the approvals list), so an arbitrary key may stand in as submitter.
    """
    approvals = trust_registry.build_approvals(
        provider, ttype.value, action_payload, approving_admins
    )
    payload = {**action_payload, "approvals": approvals}
    key = submitter_key or approving_admins[0][1]
    return make_tx(provider, ttype, payload, submitter_id, key)


def mined_block(chain: Chain, txs: tuple[Transaction, ...], timestamp: int | None = None) -> Block:
    block = Block(
        height=chain.tip.height + 1,
        timestamp=timestamp if timestamp is not None else int(time.time()) + chain.tip.height + 1,
        prev_hash=chain.tip.hash,
        txs=txs,
        difficulty=TEST_DIFFICULTY,
        miner_id="test-miner",
    ).with_merkle_root()
    return mine(block, max_attempts=5_000_000)


def setup_chain_with_admins(
    provider: CryptoProvider, threshold: int = trust_registry.DEFAULT_THRESHOLD
) -> tuple[Chain, dict[str, RSAKeyData]]:
    admins = {admin_id: provider.rsa_generate(1024) for admin_id in DEFAULT_ADMIN_IDS}
    admin_pubs = {aid: RSAKeyData(n=k.n, e=k.e) for aid, k in admins.items()}
    chain = Chain(admin_public_keys=admin_pubs, provider=provider)
    chain.state.admin_approval_threshold = threshold
    return chain, admins


def setup_chain_with_issuer(
    provider: CryptoProvider,
) -> tuple[Chain, dict[str, RSAKeyData], RSAKeyData, str, str]:
    """Returns (chain, admin_keys, issuer_key, issuer_id, issuer_key_id) with the
    issuer already registered (2-of-3 admin approval) and its key added in block 1.
    """
    chain, admins = setup_chain_with_admins(provider)
    issuer_key = provider.rsa_generate(1024)
    issuer_id, key_id = "ORG-0001", "ORG-0001-KEY-01"

    approving = [(aid, admins[aid]) for aid in list(admins)[:2]]
    tx1 = make_admin_action_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": issuer_id}, approving
    )
    tx2 = make_admin_action_tx(
        provider,
        TxType.KEY_ADDED,
        {"issuer_id": issuer_id, "key_id": key_id, "n": issuer_key.n, "e": issuer_key.e},
        approving,
    )
    chain.add_block(mined_block(chain, (tx1, tx2)))
    return chain, admins, issuer_key, issuer_id, key_id
