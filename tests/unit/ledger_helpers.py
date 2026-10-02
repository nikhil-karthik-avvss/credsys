"""Shared test helpers for ledger tests (not collected by pytest: no test_ prefix)."""

from __future__ import annotations

import time
import uuid

from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.ledger.block import Block
from credsys.ledger.chain import Chain
from credsys.ledger.pow import mine
from credsys.ledger.tx import Transaction, TxType, sign_tx

TEST_DIFFICULTY = 8  # low, for fast test mining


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


def setup_chain_with_issuer(
    provider: CryptoProvider,
) -> tuple[Chain, RSAKeyData, RSAKeyData, str, str]:
    """Returns (chain, admin_key, issuer_key, issuer_id, issuer_key_id) with the
    issuer already registered and its key added in block 1.
    """
    admin_key = provider.rsa_generate(1024)
    admin_pub = RSAKeyData(n=admin_key.n, e=admin_key.e)
    chain = Chain(admin_public_keys={"admin-1": admin_pub}, provider=provider)

    issuer_key = provider.rsa_generate(1024)
    issuer_id, key_id = "ORG-0001", "ORG-0001-KEY-01"
    tx1 = make_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": issuer_id}, "admin-1", admin_key
    )
    tx2 = make_tx(
        provider,
        TxType.KEY_ADDED,
        {"issuer_id": issuer_id, "key_id": key_id, "n": issuer_key.n, "e": issuer_key.e},
        "admin-1",
        admin_key,
    )
    chain.add_block(mined_block(chain, (tx1, tx2)))
    return chain, admin_key, issuer_key, issuer_id, key_id
