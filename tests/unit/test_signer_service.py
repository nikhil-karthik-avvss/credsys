import time

import pytest

from credsys.auth.approval import SeparationOfDutiesError, issue_approval
from credsys.credential import domain_tags
from credsys.crypto.provider import RSAKeyData
from credsys.crypto.scratch_provider import ScratchProvider
from credsys.signer.service import SignerPolicyError, SignerService

provider = ScratchProvider()


@pytest.fixture
def service_fixture() -> tuple[SignerService, object, object]:
    issuer_key = provider.rsa_generate(1024)
    checker_key = provider.rsa_generate(1024)
    service = SignerService(
        provider=provider,
        private_keys={"ORG-0001-KEY-01": issuer_key},
        checker_public_keys={"checker-1": RSAKeyData(n=checker_key.n, e=checker_key.e)},
    )
    return service, issuer_key, checker_key


def _approve(checker_key, payload_hash, token_id="t1", domain="CERT_HEADER", maker="maker-1"):
    return issue_approval(
        provider, checker_key, token_id=token_id, maker_id=maker, checker_id="checker-1",
        domain_tag_name=domain, payload_hash=payload_hash, issued_at=int(time.time()),
    )


def test_sign_succeeds_with_valid_approval(service_fixture) -> None:
    service, issuer_key, checker_key = service_fixture
    payload_hash = provider.sha256(b"header bytes")
    token = _approve(checker_key, payload_hash)
    sig = service.sign("ORG-0001-KEY-01", domain_tags.CERT_HEADER, payload_hash, token)
    pub = RSAKeyData(n=issuer_key.n, e=issuer_key.e)
    assert provider.rsa_pss_verify(pub, payload_hash, sig)


def test_sign_rejects_reused_approval_token(service_fixture) -> None:
    service, _issuer_key, checker_key = service_fixture
    payload_hash = provider.sha256(b"header bytes")
    token = _approve(checker_key, payload_hash)
    service.sign("ORG-0001-KEY-01", domain_tags.CERT_HEADER, payload_hash, token)
    with pytest.raises(SignerPolicyError, match="already used"):
        service.sign("ORG-0001-KEY-01", domain_tags.CERT_HEADER, payload_hash, token)


def test_sign_rejects_unknown_key(service_fixture) -> None:
    service, _issuer_key, checker_key = service_fixture
    payload_hash = provider.sha256(b"header bytes")
    token = _approve(checker_key, payload_hash)
    with pytest.raises(SignerPolicyError, match="unknown key_id"):
        service.sign("UNKNOWN-KEY", domain_tags.CERT_HEADER, payload_hash, token)


def test_sign_rejects_disallowed_domain_tag(service_fixture) -> None:
    service, _issuer_key, checker_key = service_fixture
    payload_hash = provider.sha256(b"header bytes")
    token = _approve(checker_key, payload_hash, domain="POP")
    with pytest.raises(SignerPolicyError, match="not allow-listed"):
        service.sign("ORG-0001-KEY-01", domain_tags.PROOF_OF_POSSESSION, payload_hash, token)


def test_sign_rejects_approval_for_different_payload(service_fixture) -> None:
    service, _issuer_key, checker_key = service_fixture
    token = _approve(checker_key, provider.sha256(b"original payload"))
    with pytest.raises(SignerPolicyError, match="invalid or expired"):
        service.sign(
            "ORG-0001-KEY-01", domain_tags.CERT_HEADER, provider.sha256(b"different payload"), token
        )


def test_sign_rejects_expired_approval(service_fixture) -> None:
    service, _issuer_key, checker_key = service_fixture
    payload_hash = provider.sha256(b"header bytes")
    old_timestamp = int(time.time()) - 10_000
    token = issue_approval(
        provider, checker_key, token_id="old", maker_id="maker-1", checker_id="checker-1",
        domain_tag_name="CERT_HEADER", payload_hash=payload_hash, issued_at=old_timestamp,
        ttl_seconds=60,
    )
    with pytest.raises(SignerPolicyError, match="invalid or expired"):
        service.sign("ORG-0001-KEY-01", domain_tags.CERT_HEADER, payload_hash, token)


def test_maker_cannot_be_checker() -> None:
    checker_key = provider.rsa_generate(1024)
    with pytest.raises(SeparationOfDutiesError):
        issue_approval(
            provider, checker_key, token_id="t", maker_id="same-user", checker_id="same-user",
            domain_tag_name="CERT_HEADER", payload_hash=b"\x00" * 32, issued_at=int(time.time()),
        )


def test_rate_limit_enforced(service_fixture) -> None:
    service, _issuer_key, checker_key = service_fixture
    service.rate_limit_per_minute = 2
    now = time.time()
    for i in range(2):
        payload_hash = provider.sha256(f"payload-{i}".encode())
        token = _approve(checker_key, payload_hash, token_id=f"t{i}")
        service.sign("ORG-0001-KEY-01", domain_tags.CERT_HEADER, payload_hash, token, now=now)
    payload_hash = provider.sha256(b"payload-3")
    token = _approve(checker_key, payload_hash, token_id="t3")
    with pytest.raises(SignerPolicyError, match="rate limit"):
        service.sign("ORG-0001-KEY-01", domain_tags.CERT_HEADER, payload_hash, token, now=now)


def test_log_is_append_only_and_hash_chained(service_fixture) -> None:
    service, _issuer_key, checker_key = service_fixture
    for i in range(3):
        payload_hash = provider.sha256(f"payload-{i}".encode())
        token = _approve(checker_key, payload_hash, token_id=f"log-{i}")
        service.sign("ORG-0001-KEY-01", domain_tags.CERT_HEADER, payload_hash, token)
    # one more rejected attempt
    bad_token = _approve(checker_key, provider.sha256(b"x"), token_id="log-3", domain="POP")
    with pytest.raises(SignerPolicyError):
        service.sign(
            "ORG-0001-KEY-01", domain_tags.PROOF_OF_POSSESSION, provider.sha256(b"x"), bad_token
        )

    assert len(service.log) == 4
    assert service.log[-1].outcome.startswith("rejected")
    assert service.verify_log_integrity()


def test_public_key_exposes_only_public_part(service_fixture) -> None:
    service, issuer_key, _checker_key = service_fixture
    pub = service.public_key("ORG-0001-KEY-01")
    assert pub.n == issuer_key.n
    assert pub.e == issuer_key.e
    assert not pub.is_private
