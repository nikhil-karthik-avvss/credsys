"""Isolated signer service (brief Section 6.1): holds issuer private keys and
exposes only two operations, `sign` and `public_key`. The main API process
never holds private keys (enforced by `scripts/check_no_keys_in_api.py` and a
test that greps the api/ package for key material).

Policy enforced here, not by callers:
- only an allow-listed set of domain tags may be signed for
- a valid, non-reused maker-checker ApprovalToken is required per signing
  request, bound to the exact (key_id, domain_tag, payload_hash)
- a simple per-key-id rate limit (token bucket) bounds signing throughput
- every request (accepted or rejected) is appended to a hash-chained,
  tamper-evident log

This module models the service's *logic*; `signer/http.py` (M8) wraps it in a
minimal FastAPI app for the actual separate-process demo in
`scripts/run_demo.sh`, consistent with how the M6 validator network is
unit-tested in-process first and wired to real processes later.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from credsys.auth.approval import ApprovalToken, verify_approval
from credsys.credential import domain_tags
from credsys.crypto.provider import CryptoProvider, RSAKeyData

DEFAULT_RATE_LIMIT_PER_MINUTE = 60

_DOMAIN_TAG_NAMES = {
    domain_tags.CERT_HEADER: "CERT_HEADER",
    domain_tags.LEDGER_TX: "LEDGER_TX",
    domain_tags.CHECKPOINT: "CHECKPOINT",
    domain_tags.STATUS_LIST: "STATUS_LIST",
}


class SignerPolicyError(ValueError):
    """Raised when a signing request violates policy (bad domain tag, missing/
    reused/invalid approval, unknown key, or rate limit exceeded)."""


@dataclass(frozen=True)
class SignerLogEntry:
    seq: int
    timestamp: int
    key_id: str
    domain_tag_name: str
    payload_hash_hex: str
    approval_token_id: str
    outcome: str  # "signed" | "rejected:<reason>"
    prev_entry_hash: str  # hex


GENESIS_LOG_HASH = "00" * 32


def _log_entry_hash(provider: CryptoProvider, entry: SignerLogEntry) -> bytes:
    payload = {
        "seq": entry.seq,
        "timestamp": entry.timestamp,
        "key_id": entry.key_id,
        "domain_tag_name": entry.domain_tag_name,
        "payload_hash_hex": entry.payload_hash_hex,
        "approval_token_id": entry.approval_token_id,
        "outcome": entry.outcome,
        "prev_entry_hash": entry.prev_entry_hash,
    }
    return domain_tags.domain_hash(provider, domain_tags.SIGNER_LOG_ENTRY, payload)


@dataclass
class SignerService:
    provider: CryptoProvider
    private_keys: dict[str, RSAKeyData]  # key_id -> private key (already decrypted at startup)
    checker_public_keys: dict[str, RSAKeyData]
    allowed_domain_tags: frozenset[bytes] = field(
        default_factory=lambda: frozenset(_DOMAIN_TAG_NAMES)
    )
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE
    _log: list[SignerLogEntry] = field(default_factory=list, init=False)
    _used_token_ids: set[str] = field(default_factory=set, init=False)
    _recent_requests: dict[str, list[float]] = field(default_factory=dict, init=False)

    def generate_key(self, key_id: str, bits: int) -> RSAKeyData:
        """Create a new issuer signing key *inside* the signer and return only
        its public half -- the private key never leaves this service (the
        admin council then anchors the public key via a KEY_ADDED tx).
        """
        if key_id in self.private_keys:
            raise SignerPolicyError(f"key_id already exists: {key_id}")
        self.private_keys[key_id] = self.provider.rsa_generate(bits)
        return self.public_key(key_id)

    def has_key(self, key_id: str) -> bool:
        return key_id in self.private_keys

    def register_checker(self, checker_id: str, public_key: RSAKeyData) -> None:
        """Enrol a checker's approval-token verification key (public only)."""
        self.checker_public_keys[checker_id] = RSAKeyData(n=public_key.n, e=public_key.e)

    def public_key(self, key_id: str) -> RSAKeyData:
        private = self.private_keys.get(key_id)
        if private is None:
            raise SignerPolicyError(f"unknown key_id: {key_id}")
        return RSAKeyData(n=private.n, e=private.e)

    def sign(
        self,
        key_id: str,
        domain_tag: bytes,
        payload_hash: bytes,
        approval_token: ApprovalToken,
        now: float | None = None,
    ) -> bytes:
        now = time.time() if now is None else now
        try:
            signature = self._sign_checked(key_id, domain_tag, payload_hash, approval_token, now)
        except SignerPolicyError as exc:
            outcome = f"rejected:{exc}"
            self._append_log(key_id, domain_tag, payload_hash, approval_token, outcome, now)
            raise
        self._append_log(key_id, domain_tag, payload_hash, approval_token, "signed", now)
        self._used_token_ids.add(approval_token.token_id)
        return signature

    def _sign_checked(
        self,
        key_id: str,
        domain_tag: bytes,
        payload_hash: bytes,
        approval_token: ApprovalToken,
        now: float,
    ) -> bytes:
        if domain_tag not in self.allowed_domain_tags:
            raise SignerPolicyError("domain tag not allow-listed for signing")
        domain_tag_name = _DOMAIN_TAG_NAMES.get(domain_tag, domain_tag.hex())
        private_key = self.private_keys.get(key_id)
        if private_key is None:
            raise SignerPolicyError(f"unknown key_id: {key_id}")

        if approval_token.token_id in self._used_token_ids:
            raise SignerPolicyError("approval token already used (replay)")
        checker_key = self.checker_public_keys.get(approval_token.checker_id)
        if checker_key is None:
            raise SignerPolicyError("unknown checker_id on approval token")
        if not verify_approval(
            self.provider, checker_key, approval_token, payload_hash, domain_tag_name, int(now)
        ):
            raise SignerPolicyError("invalid or expired approval token")

        self._enforce_rate_limit(key_id, now)
        return self.provider.rsa_pss_sign(private_key, payload_hash)

    def _enforce_rate_limit(self, key_id: str, now: float) -> None:
        window_start = now - 60.0
        recent = [t for t in self._recent_requests.get(key_id, []) if t >= window_start]
        if len(recent) >= self.rate_limit_per_minute:
            raise SignerPolicyError(f"rate limit exceeded for key {key_id}")
        recent.append(now)
        self._recent_requests[key_id] = recent

    def _append_log(
        self,
        key_id: str,
        domain_tag: bytes,
        payload_hash: bytes,
        approval_token: ApprovalToken,
        outcome: str,
        now: float,
    ) -> None:
        if self._log:
            prev_hash = _log_entry_hash(self.provider, self._log[-1]).hex()
        else:
            prev_hash = GENESIS_LOG_HASH
        entry = SignerLogEntry(
            seq=len(self._log),
            timestamp=int(now),
            key_id=key_id,
            domain_tag_name=_DOMAIN_TAG_NAMES.get(domain_tag, domain_tag.hex()),
            payload_hash_hex=payload_hash.hex(),
            approval_token_id=approval_token.token_id,
            outcome=outcome,
            prev_entry_hash=prev_hash,
        )
        self._log.append(entry)

    @property
    def log(self) -> list[SignerLogEntry]:
        return list(self._log)

    def verify_log_integrity(self) -> bool:
        prev = GENESIS_LOG_HASH
        for entry in self._log:
            if entry.prev_entry_hash != prev:
                return False
            prev = _log_entry_hash(self.provider, entry).hex()
        return True
