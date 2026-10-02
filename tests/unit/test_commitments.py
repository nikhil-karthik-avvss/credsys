import dataclasses

import pytest

from credsys.credential.commitments import (
    Claim,
    ClaimShredStore,
    build_disclosure,
    commit_claims,
    salt_claims,
    verify_disclosure,
)


def _sample_claims() -> list[Claim]:
    return [
        Claim("degree", "BSc Computer Science"),
        Claim("grade", "A"),
        Claim("name", "Alice"),
        Claim("graduation_year", 2026),
    ]


def test_salt_claims_sorted_and_salted() -> None:
    salted = salt_claims(_sample_claims())
    names = [sc.claim.name for sc in salted]
    assert names == sorted(names)
    salts = {sc.salt for sc in salted}
    assert len(salts) == len(salted)  # all distinct


def test_rejects_duplicate_claim_names() -> None:
    with pytest.raises(ValueError):
        salt_claims([Claim("x", "1"), Claim("x", "2")])


def test_disclosure_roundtrip_for_every_claim() -> None:
    claims = _sample_claims()
    salted = salt_claims(claims)
    root = commit_claims(salted)
    for claim in claims:
        d = build_disclosure(salted, claim.name)
        assert verify_disclosure(d, root)


def test_disclosure_hides_other_claims() -> None:
    """Disclosing 'degree' must not require or reveal any other claim's name/value --
    the Disclosure object for 'degree' carries only its own (name, value, salt, path).
    """
    claims = _sample_claims()
    salted = salt_claims(claims)
    d = build_disclosure(salted, "degree")
    assert d.claim.name == "degree"
    other_salts = {sc.salt for sc in salted if sc.claim.name != "degree"}
    assert d.salt not in other_salts
    serialized = str(dataclasses.asdict(d))
    for other in claims:
        if other.name != "degree":
            assert str(other.value) not in serialized


def test_tampered_disclosure_value_fails() -> None:
    claims = _sample_claims()
    salted = salt_claims(claims)
    root = commit_claims(salted)
    d = build_disclosure(salted, "grade")
    forged = dataclasses.replace(d, claim=Claim("grade", "A+"))
    assert not verify_disclosure(forged, root)


def test_tampered_salt_fails() -> None:
    claims = _sample_claims()
    salted = salt_claims(claims)
    root = commit_claims(salted)
    d = build_disclosure(salted, "grade")
    forged = dataclasses.replace(d, salt=b"\x00" * 32)
    assert not verify_disclosure(forged, root)


def test_disclosure_against_wrong_root_fails() -> None:
    salted1 = salt_claims(_sample_claims())
    salted2 = salt_claims(_sample_claims())  # different salts -> different root
    root2 = commit_claims(salted2)
    d = build_disclosure(salted1, "name")
    assert not verify_disclosure(d, root2)


def test_build_disclosure_unknown_claim_raises() -> None:
    salted = salt_claims(_sample_claims())
    with pytest.raises(KeyError):
        build_disclosure(salted, "does_not_exist")


def test_claim_shred_store() -> None:
    store = ClaimShredStore()
    salted = salt_claims(_sample_claims())
    store.put("cert-1", salted)
    assert store.get("cert-1") == salted
    assert not store.is_shredded("cert-1")
    assert store.shred("cert-1")
    assert store.get("cert-1") is None
    assert store.is_shredded("cert-1")
    assert not store.shred("cert-1")  # already shredded
