import time

from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.block import Block, genesis_block
from credsys.ledger.network import Validator, chain_work, gossip_block
from credsys.ledger.pow import mine
from credsys.ledger.tx import TxType

from .ledger_helpers import TEST_DIFFICULTY, make_admin_action_tx, make_tx

provider = ScratchProvider()


def _three_validators() -> tuple[dict[str, RSAKeyData], dict[str, RSAKeyData], list[Validator]]:
    admins = {f"admin-{i}": provider.rsa_generate(1024) for i in (1, 2, 3)}
    admin_pubs = {aid: RSAKeyData(n=k.n, e=k.e) for aid, k in admins.items()}
    gen = genesis_block()
    validators = [Validator(f"v{i}", provider, admin_pubs, 2, gen) for i in (1, 2, 3)]
    return admins, admin_pubs, validators


def _mine_block(prev: Block, txs: tuple, height: int, timestamp: int | None = None) -> Block:
    block = Block(
        height=height, timestamp=timestamp or int(time.time()) + height, prev_hash=prev.hash,
        txs=txs, difficulty=TEST_DIFFICULTY, miner_id="miner",
    ).with_merkle_root()
    return mine(block, max_attempts=5_000_000)


def test_gossip_propagates_valid_block_to_all_validators() -> None:
    admins, _pubs, validators = _three_validators()
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    block1 = _mine_block(validators[0].tip, (tx,), height=1)
    results = gossip_block(block1, validators)
    assert all(results.values())
    assert all(v.tip.height == 1 for v in validators)
    assert all("ORG-X" in v.state.issuers for v in validators)


def test_malicious_validator_invalid_tx_rejected_by_honest_nodes() -> None:
    admins, _pubs, validators = _three_validators()
    evil_key = provider.rsa_generate(1024)
    # Not a registered admin or issuer key -- this tx can never be valid.
    bad_tx = make_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-EVIL"}, "evil-signer", evil_key
    )
    bad_block = _mine_block(validators[0].tip, (bad_tx,), height=1)
    results = gossip_block(bad_block, validators)
    assert not any(results.values())
    assert all(v.tip.height == 0 for v in validators)  # nobody advanced


def test_fork_resolution_adopts_heaviest_valid_chain() -> None:
    admins, _pubs, validators = _three_validators()
    v1, v2, v3 = validators
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    block1 = _mine_block(v1.tip, (tx,), height=1)
    for v in validators:
        v.receive_block(block1)

    # v1 and v2 build on a short fork; a longer, equally-valid chain emerges
    # elsewhere (e.g. v3 heard about 2 more blocks). Simulate by building a
    # 3-block extension from genesis and having v3 adopt it as heavier.
    block2a = _mine_block(block1, (), height=2)
    v1.receive_block(block2a)

    block2b = _mine_block(block1, (), height=2, timestamp=block1.timestamp + 10)
    block3b = _mine_block(block2b, (), height=3, timestamp=block1.timestamp + 20)
    candidate = [genesis_block(), block1, block2b, block3b]
    assert chain_work(candidate) > chain_work(v1.blocks)
    assert v3.try_adopt_chain(candidate)
    assert v3.tip.height == 3


def test_reorg_cannot_rewrite_finalized_history() -> None:
    admins, _pubs, validators = _three_validators()
    v1 = validators[0]
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    block1 = _mine_block(v1.tip, (tx,), height=1)
    v1.receive_block(block1)
    v1.finalize_up_to(1)

    # An alternate, heavier chain that diverges AT height 1 must be rejected,
    # even though it has more cumulative work, because it rewrites finalized history.
    alt_tx = make_admin_action_tx(
        provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-Y"}, approving
    )
    alt_block1 = _mine_block(genesis_block(), (alt_tx,), height=1, timestamp=block1.timestamp + 1)
    alt_block2 = _mine_block(alt_block1, (), height=2, timestamp=block1.timestamp + 2)
    alt_block3 = _mine_block(alt_block2, (), height=3, timestamp=block1.timestamp + 3)
    candidate = [genesis_block(), alt_block1, alt_block2, alt_block3]
    assert not v1.try_adopt_chain(candidate)
    assert v1.tip.height == 1
    assert "ORG-X" in v1.state.issuers


def test_validator_restart_resyncs_to_same_state() -> None:
    admins, pubs, validators = _three_validators()
    v1 = validators[0]
    approving = [("admin-1", admins["admin-1"]), ("admin-2", admins["admin-2"])]
    tx = make_admin_action_tx(provider, TxType.ISSUER_REGISTERED, {"issuer_id": "ORG-X"}, approving)
    v1.receive_block(_mine_block(v1.tip, (tx,), height=1))
    persisted = list(v1.blocks)

    restarted = Validator("v1-restarted", provider, pubs, 2, genesis_block())
    restarted.restart_from_blocks(persisted)
    assert restarted.tip.hash == v1.tip.hash
    assert restarted.state.issuers == v1.state.issuers
