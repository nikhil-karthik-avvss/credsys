"""The running credsys deployment, wired together: accounts, the 3-validator
ledger, the admin council, the isolated signer, issuers, holder wallets,
verifiers and the IDS. The API and UI hold one `CredSystem` and never touch
key material themselves -- every private key lives in the component that
owns it (signer, validator, admin token, checker card, holder wallet).

Everything that needs RSA keys is created lazily on first use, so building
an app (e.g. in tests that only exercise auth) stays cheap.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from credsys.auth.rbac import Role
from credsys.credential.commitments import ClaimValue
from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.services.accounts import AccountService, User
from credsys.services.council import REGISTER_ISSUER, AdminCouncil
from credsys.services.ids_monitor import IDSMonitor
from credsys.services.issuer import Draft, IssuerError, IssuerService
from credsys.services.ledger_service import DEMO_DIFFICULTY, LedgerService
from credsys.services.verifier import VerifierService
from credsys.services.wallet import WalletService
from credsys.signer.service import SignerService

ADMIN_IDS = ("admin-1", "admin-2", "admin-3")
VALIDATOR_IDS = ("validator-1", "validator-2", "validator-3")
DEMO_PASSWORD = "demo-pass-123"


@dataclass(frozen=True)
class SystemConfig:
    key_bits: int = 2048
    difficulty: int = DEMO_DIFFICULTY
    demo_mode: bool = False
    access_log: Path | None = None


@dataclass
class _Core:
    ledger: LedgerService
    signer: SignerService
    council: AdminCouncil
    wallets: WalletService
    issuers: IssuerService
    verifier: VerifierService


class CredSystem:
    def __init__(self, provider: CryptoProvider, config: SystemConfig | None = None) -> None:
        self.provider = provider
        self.config = config or SystemConfig()
        self.accounts = AccountService()
        self.ids = IDSMonitor(log_path=self.config.access_log)
        # Serializes state-changing requests (mining, issuance) across the
        # server's worker threads.
        self.write_lock = asyncio.Lock()

    @cached_property
    def _core(self) -> _Core:
        p, bits = self.provider, self.config.key_bits
        admin_keys = {aid: p.rsa_generate(bits) for aid in ADMIN_IDS}
        validator_keys = {vid: p.rsa_generate(bits) for vid in VALIDATOR_IDS}
        ledger = LedgerService(
            p, {aid: RSAKeyData(n=k.n, e=k.e) for aid, k in admin_keys.items()}, validator_keys,
            difficulty=self.config.difficulty,
        )
        signer = SignerService(provider=p, private_keys={}, checker_public_keys={})
        council = AdminCouncil(p, admin_keys, ledger, signer, key_bits=bits)
        wallets = WalletService(p, bits)
        passphrase = os.environ.get("CREDSYS_MASTER_PASSPHRASE", "").encode() or p.random_bytes(32)
        issuers = IssuerService(
            p, ledger, signer, wallets, key_bits=bits, master_passphrase=passphrase
        )
        verifier = VerifierService(p, ledger, issuers)
        return _Core(ledger, signer, council, wallets, issuers, verifier)

    @property
    def ledger(self) -> LedgerService:
        return self._core.ledger

    @property
    def signer(self) -> SignerService:
        return self._core.signer

    @property
    def council(self) -> AdminCouncil:
        return self._core.council

    @property
    def wallets(self) -> WalletService:
        return self._core.wallets

    @property
    def issuers(self) -> IssuerService:
        return self._core.issuers

    @property
    def verifier(self) -> VerifierService:
        return self._core.verifier

    def holder_ids(self) -> list[str]:
        return [u.user_id for u in self.accounts.by_role(Role.HOLDER.value)]

    def create_draft(
        self,
        maker: User,
        *,
        issuer_id: str,
        holder_id: str,
        claims: dict[str, ClaimValue],
        cert_id: str | None = None,
        schema_type: str = "degree_certificate",
        valid_from: str | None = None,
        valid_until: str | None = None,
    ) -> Draft:
        if maker.issuer_id != issuer_id:
            raise IssuerError(f"you can only draft certificates for {maker.issuer_id}", 403)
        holder = self.accounts.get(holder_id)
        if holder is None or holder.role != Role.HOLDER.value:
            raise IssuerError(f"no holder account named {holder_id!r}", 404)
        return self.issuers.create_draft(
            maker_id=maker.user_id, issuer_id=issuer_id, cert_id=cert_id, holder_id=holder_id,
            claims=claims, schema_type=schema_type, valid_from=valid_from,
            valid_until=valid_until,
        )


def seed_demo(system: CredSystem) -> list[tuple[str, str, str]]:
    """Bootstraps a ready-to-demo deployment: 3 admins, issuer ORG-0001 onboarded
    through a real 2-of-3 council vote, issuer staff, two holders and one
    credential already issued to alice. Returns (user_id, role, note) rows.
    """
    acc = system.accounts
    rows: list[tuple[str, str, str]] = []
    for aid in ADMIN_IDS:
        acc.register(aid, DEMO_PASSWORD, Role.ADMIN.value)
        rows.append((aid, "admin", "council member, MFA"))

    proposal = system.council.propose(
        "admin-1", REGISTER_ISSUER, {"issuer_id": "ORG-0001", "name": "Anna University"}
    )
    system.council.approve(proposal.proposal_id, "admin-2")

    staff = [
        ("maker1", Role.ISSUER_MAKER.value, "ORG-0001", "drafts certificates"),
        ("checker1", Role.ISSUER_CHECKER.value, "ORG-0001", "approves certificates, MFA"),
        ("auditor1", Role.AUDITOR.value, None, "read-only audit"),
        ("alice", Role.HOLDER.value, None, "holds 1 credential"),
        ("bob", Role.HOLDER.value, None, "no credentials yet"),
    ]
    for user_id, role, issuer_id, note in staff:
        acc.register(user_id, DEMO_PASSWORD, role, issuer_id=issuer_id)
        rows.append((user_id, role, note))

    maker = acc.get("maker1")
    assert maker is not None
    draft = system.create_draft(
        maker, issuer_id="ORG-0001", holder_id="alice", cert_id="ORG-0001-2025-0001",
        claims={
            "name": "Alice Kumar",
            "degree": "B.E. Computer Science and Engineering",
            "class": "First Class with Distinction",
            "cgpa": "8.91",
            "graduation_year": 2025,
        },
        valid_from="2025-06-01",
    )
    system.issuers.submit(draft.cert_id, "maker1", "ORG-0001")
    system.issuers.approve(draft.cert_id, "checker1", "ORG-0001")
    return rows
