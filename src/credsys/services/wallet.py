"""Holder wallets (brief Section 4.4): each holder has their own RSA key
(the one bound into every credential they receive via `holder_pub`), and
keeps the full salted claims, the signed header and the rendered PDF for each
credential. Presenting a credential reveals only the claims the holder picks,
plus a proof-of-possession signature over the verifier's fresh nonce.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from credsys.credential.commitments import SaltedClaim, build_disclosure
from credsys.credential.model import CredentialHeader
from credsys.credential.presentation import holder_key_fingerprint, respond_to_challenge
from credsys.credential.render import generate_qr_payload, generate_qr_png
from credsys.crypto.provider import CryptoProvider, RSAKeyData
from credsys.services.codec import Presentation


class WalletError(ValueError):
    pass


@dataclass(frozen=True)
class WalletCredential:
    header: CredentialHeader
    signature: bytes
    salted_claims: list[SaltedClaim]
    pdf: bytes
    issuer_name: str
    anchored_height: int
    received_at: float

    @property
    def cert_id(self) -> str:
        return self.header.cert_id

    def qr_payload(self) -> bytes:
        return generate_qr_payload(
            self.header.to_canonical_dict(), self.signature.hex(),
            ledger_ref=f"height:{self.anchored_height}",
        )


@dataclass
class Wallet:
    holder_id: str
    key: RSAKeyData
    credentials: dict[str, WalletCredential] = field(default_factory=dict)


class WalletService:
    def __init__(self, provider: CryptoProvider, key_bits: int) -> None:
        self._provider = provider
        self._key_bits = key_bits
        self._wallets: dict[str, Wallet] = {}

    def _wallet(self, holder_id: str) -> Wallet:
        wallet = self._wallets.get(holder_id)
        if wallet is None:
            wallet = Wallet(holder_id=holder_id, key=self._provider.rsa_generate(self._key_bits))
            self._wallets[holder_id] = wallet
        return wallet

    def public_key(self, holder_id: str) -> RSAKeyData:
        key = self._wallet(holder_id).key
        return RSAKeyData(n=key.n, e=key.e)

    def fingerprint(self, holder_id: str) -> str:
        return holder_key_fingerprint(self._provider, self.public_key(holder_id))

    def deliver(self, holder_id: str, credential: WalletCredential) -> None:
        self._wallet(holder_id).credentials[credential.cert_id] = credential

    def credentials(self, holder_id: str) -> list[WalletCredential]:
        creds = self._wallet(holder_id).credentials.values()
        return sorted(creds, key=lambda c: c.received_at, reverse=True)

    def get(self, holder_id: str, cert_id: str) -> WalletCredential:
        cred = self._wallet(holder_id).credentials.get(cert_id)
        if cred is None:
            raise WalletError("no such credential in your wallet")
        return cred

    def qr_png(self, holder_id: str, cert_id: str) -> bytes:
        return generate_qr_png(self.get(holder_id, cert_id).qr_payload())

    def present(
        self, holder_id: str, cert_id: str, disclose: list[str], nonce: bytes, verifier_id: str
    ) -> Presentation:
        """Build a presentation for one verifier challenge: Merkle disclosures
        for only the chosen claims, and a PoP signature binding the nonce,
        cert_id and verifier_id.
        """
        wallet = self._wallet(holder_id)
        cred = self.get(holder_id, cert_id)
        try:
            disclosures = [build_disclosure(cred.salted_claims, name) for name in disclose]
        except KeyError as exc:
            raise WalletError(str(exc)) from exc
        pop = respond_to_challenge(self._provider, wallet.key, nonce, cert_id, verifier_id)
        return Presentation(
            header=cred.header, signature=cred.signature, disclosures=disclosures,
            holder_public_key=self.public_key(holder_id), pop=pop,
        )

