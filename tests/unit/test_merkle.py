import pytest

from credsys.crypto.scratch.merkle import build_proof, leaf_hash, merkle_root, verify_inclusion


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17])
def test_inclusion_proofs_all_leaves(n: int) -> None:
    leaves = [leaf_hash(f"item-{i}".encode()) for i in range(n)]
    root = merkle_root(leaves)
    for i in range(n):
        proof = build_proof(leaves, i)
        assert verify_inclusion(leaves[i], proof, root)


def test_wrong_leaf_fails_proof() -> None:
    leaves = [leaf_hash(f"item-{i}".encode()) for i in range(5)]
    root = merkle_root(leaves)
    proof = build_proof(leaves, 2)
    assert not verify_inclusion(leaf_hash(b"wrong"), proof, root)


def test_duplicate_leaf_trick_does_not_collide() -> None:
    """CVE-2012-2459 style: promoting an odd node unchanged (no duplication)
    means an attacker appending a duplicate of the last leaf must change the root.
    """
    base = [leaf_hash(b"a"), leaf_hash(b"b"), leaf_hash(b"c")]
    duped = base + [leaf_hash(b"c")]
    assert merkle_root(base) != merkle_root(duped)


def test_root_order_sensitive() -> None:
    leaves = [leaf_hash(b"a"), leaf_hash(b"b")]
    assert merkle_root(leaves) != merkle_root(list(reversed(leaves)))


def test_index_out_of_range() -> None:
    leaves = [leaf_hash(b"a")]
    with pytest.raises(IndexError):
        build_proof(leaves, 1)
