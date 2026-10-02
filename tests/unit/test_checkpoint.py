from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.ledger.checkpoint import Checkpoint, is_final, sign_checkpoint

provider = ScratchProvider()


def _validators(n: int = 3) -> dict[str, RSAKeyData]:
    return {f"v{i}": provider.rsa_generate(1024) for i in range(1, n + 1)}


def test_checkpoint_final_with_threshold_signatures() -> None:
    validator_keys = _validators()
    public_keys = {vid: RSAKeyData(n=k.n, e=k.e) for vid, k in validator_keys.items()}
    cp = Checkpoint(height=10, block_hash="aa" * 32)
    sigs = [(vid, sign_checkpoint(provider, k, cp)) for vid, k in list(validator_keys.items())[:2]]
    assert is_final(provider, public_keys, cp, sigs, threshold=2)


def test_checkpoint_not_final_with_one_signature() -> None:
    validator_keys = _validators()
    public_keys = {vid: RSAKeyData(n=k.n, e=k.e) for vid, k in validator_keys.items()}
    cp = Checkpoint(height=10, block_hash="aa" * 32)
    sigs = [("v1", sign_checkpoint(provider, validator_keys["v1"], cp))]
    assert not is_final(provider, public_keys, cp, sigs, threshold=2)


def test_checkpoint_same_validator_signing_twice_does_not_count_twice() -> None:
    validator_keys = _validators()
    public_keys = {vid: RSAKeyData(n=k.n, e=k.e) for vid, k in validator_keys.items()}
    cp = Checkpoint(height=10, block_hash="aa" * 32)
    sig = sign_checkpoint(provider, validator_keys["v1"], cp)
    assert not is_final(provider, public_keys, cp, [("v1", sig), ("v1", sig)], threshold=2)


def test_checkpoint_forged_signature_does_not_count() -> None:
    validator_keys = _validators()
    public_keys = {vid: RSAKeyData(n=k.n, e=k.e) for vid, k in validator_keys.items()}
    cp = Checkpoint(height=10, block_hash="aa" * 32)
    impostor = provider.rsa_generate(1024)
    sigs = [
        ("v1", sign_checkpoint(provider, validator_keys["v1"], cp)),
        ("v2", sign_checkpoint(provider, impostor, cp)),  # not v2's real key
    ]
    assert not is_final(provider, public_keys, cp, sigs, threshold=2)


def test_checkpoint_signature_bound_to_height_and_hash() -> None:
    validator_keys = _validators()
    public_keys = {vid: RSAKeyData(n=k.n, e=k.e) for vid, k in validator_keys.items()}
    cp = Checkpoint(height=10, block_hash="aa" * 32)
    other_cp = Checkpoint(height=10, block_hash="bb" * 32)
    sigs = [
        (vid, sign_checkpoint(provider, k, cp)) for vid, k in list(validator_keys.items())[:2]
    ]
    assert not is_final(provider, public_keys, other_cp, sigs, threshold=2)
