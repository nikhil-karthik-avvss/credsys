from credsys.credential.presentation import NonceStore, respond_to_challenge, verify_pop
from credsys.crypto.scratch_provider import ScratchProvider

provider = ScratchProvider()


def test_pop_roundtrip() -> None:
    holder_key = provider.rsa_generate(1024)
    store = NonceStore()
    nonce = store.issue(provider, "verifier-1")
    resp = respond_to_challenge(provider, holder_key, nonce, "cert-1", "verifier-1")
    assert verify_pop(provider, holder_key, resp, store)


def test_pop_replay_rejected() -> None:
    holder_key = provider.rsa_generate(1024)
    store = NonceStore()
    nonce = store.issue(provider, "verifier-1")
    resp = respond_to_challenge(provider, holder_key, nonce, "cert-1", "verifier-1")
    assert verify_pop(provider, holder_key, resp, store)
    assert not verify_pop(provider, holder_key, resp, store)  # replay


def test_pop_wrong_key_rejected() -> None:
    holder_key = provider.rsa_generate(1024)
    other_key = provider.rsa_generate(1024)
    store = NonceStore()
    nonce = store.issue(provider, "verifier-1")
    resp = respond_to_challenge(provider, holder_key, nonce, "cert-1", "verifier-1")
    assert not verify_pop(provider, other_key, resp, store)


def test_pop_copied_without_holder_key_fails() -> None:
    """Models a stolen PDF/QR: an attacker who has the cert_id/nonce but not
    the holder's private key cannot forge a valid PoP response.
    """
    holder_key = provider.rsa_generate(1024)
    store = NonceStore()
    nonce = store.issue(provider, "verifier-1")
    attacker_key = provider.rsa_generate(1024)  # attacker's own key, not the holder's
    forged_resp = respond_to_challenge(provider, attacker_key, nonce, "cert-1", "verifier-1")
    assert not verify_pop(provider, holder_key, forged_resp, store)


def test_pop_rejects_verifier_substitution() -> None:
    holder_key = provider.rsa_generate(1024)
    store = NonceStore()
    nonce = store.issue(provider, "verifier-A")
    resp = respond_to_challenge(provider, holder_key, nonce, "cert-1", "verifier-A")
    forged = type(resp)(
        nonce=resp.nonce, cert_id=resp.cert_id, verifier_id="verifier-B", signature=resp.signature
    )
    assert not verify_pop(provider, holder_key, forged, store)


def test_nonce_expires() -> None:
    store = NonceStore(ttl_seconds=10)
    nonce = store.issue(provider, "verifier-1", now=1000.0)
    assert not store.consume(nonce, "verifier-1", now=1011.0)


def test_nonce_unknown_rejected() -> None:
    store = NonceStore()
    assert not store.consume(b"\x00" * 16, "verifier-1")
