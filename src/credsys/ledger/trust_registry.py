"""k-of-n admin approval for issuer registration and key management (brief
Section 5.5): ISSUER_REGISTERED, KEY_ADDED and KEY_REVOKED transactions carry
a list of admin approvals in their payload (each a domain-tagged RSA-PSS
signature over the *action* payload, from a distinct known admin key); the
chain only applies the action once at least `admin_approval_threshold`
distinct, validly-signed admin approvals are present. No single admin key can
ever satisfy this alone when the threshold is >= 2.
"""

from __future__ import annotations

from typing import Any

from credsys.credential import domain_tags
from credsys.crypto.provider import CryptoProvider, RSAKeyData

DEFAULT_THRESHOLD = 2  # "2 of 3" per brief Section 5.5


def admin_action_hash(
    provider: CryptoProvider, action_type: str, action_payload: dict[str, Any]
) -> bytes:
    body = {"action_type": action_type, "action_payload": action_payload}
    return domain_tags.domain_hash(provider, domain_tags.LEDGER_TX, body)


def sign_admin_approval(
    provider: CryptoProvider,
    admin_key: RSAKeyData,
    action_type: str,
    action_payload: dict[str, Any],
) -> bytes:
    digest = admin_action_hash(provider, action_type, action_payload)
    return provider.rsa_pss_sign(admin_key, digest)


def build_approvals(
    provider: CryptoProvider,
    action_type: str,
    action_payload: dict[str, Any],
    admins: list[tuple[str, RSAKeyData]],
) -> list[dict[str, str]]:
    """Convenience for tests/demos: sign the same action with each (admin_id,
    admin_key) pair and return the payload-ready approvals list.
    """
    return [
        {
            "admin_id": admin_id,
            "sig": sign_admin_approval(provider, key, action_type, action_payload).hex(),
        }
        for admin_id, key in admins
    ]


def count_valid_distinct_approvals(
    provider: CryptoProvider,
    admin_keys: dict[str, RSAKeyData],
    action_type: str,
    action_payload: dict[str, Any],
    approvals: list[dict[str, str]],
) -> int:
    digest = admin_action_hash(provider, action_type, action_payload)
    seen: set[str] = set()
    valid = 0
    for approval in approvals:
        admin_id = approval["admin_id"]
        if admin_id in seen:
            continue  # no double-counting the same admin
        seen.add(admin_id)
        key = admin_keys.get(admin_id)
        if key is None:
            continue
        try:
            sig = bytes.fromhex(approval["sig"])
        except ValueError:
            continue
        if provider.rsa_pss_verify(key, digest, sig):
            valid += 1
    return valid
