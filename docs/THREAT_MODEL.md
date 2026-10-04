# Threat Model

## Assets

- **Issuer private keys** (sign credential headers, ledger txs, status lists).
- **Holder private keys** (prove possession of a credential).
- **Admin private keys** (k-of-n approve issuer/key registration and revocation).
- **Validator private keys** (sign checkpoints).
- **Claim plaintext + salts** (off-chain; determine a credential's real content).
- **The ledger itself** (append-only history of anchoring/revocation events).
- **The external witness log** (independent record of ledger head hashes).
- **User credentials** (passwords, MFA secrets, session/refresh tokens).

## Actors and capabilities

| Actor | Capabilities | Cannot |
|---|---|---|
| External attacker | Network access to public API/verify endpoints; can read the public ledger and any published PDFs/QRs | Does not hold any private key; cannot write to the ledger without a valid signed tx |
| Malicious holder | Controls their own wallet/keys; can share/copy their own PDF/QR | Cannot forge another issuer's signature; cannot answer a PoP challenge without their own key, so can't impersonate another holder |
| Malicious/compromised issuer | Holds one issuer key (or has stolen one) | Cannot register itself as trusted (needs k-of-n admin approval); a stolen key's damage window is bounded once revoked (anchoring after the revocation height is rejected) |
| Compromised verifier | Can issue PoP challenges, read public ledger/status-list data | Learns only what the holder discloses; cannot forge signatures or alter the ledger |
| Compromised single validator | Can propose invalid blocks/txs | Rejected by every other honest validator's independent re-validation (brief M6 gate) |
| Colluding operator (all validators) | Can rewrite and re-mine the entire chain history | Internally self-consistent rewrite is **not** detectable by ledger rules alone (attack demo 5); only an independent external witness catches it -- and only if that witness is truly independent of the operator |
| Malicious admin (single) | Holds one admin key | Cannot register an issuer or revoke a key alone (k-of-n, default 2-of-3); cannot issue certificates (not a registered issuer key) |

## Trust boundaries

1. **Holder wallet <-> network**: claims/salts never cross this boundary except as explicit, holder-chosen selective disclosures.
2. **Main API <-> signer service**: the API process never holds private key material; it sends `(domain_tag, payload_hash, approval_token)` and receives a signature. A structural test (`test_no_keys_in_api.py`) checks this boundary isn't violated by accident.
3. **Issuer/admin/validator keys <-> the ledger's replay-derived state**: verification only trusts what can be derived by replaying ledger transactions from genesis -- never an off-chain DB field (attack demo 3).
4. **The ledger <-> the external witness**: the witness is assumed independent of whoever operates the validators; this is the weakest assumption in the whole system (see Residual risks).

## Assumptions

- At least one honest validator (for ordinary single-block-tamper/malicious-tx detection) and, separately, a witness genuinely independent of every validator operator (for full-chain-rewrite detection) -- these are **different** trust assumptions and the brief's own honesty framing keeps them distinct.
- Issuer private keys are kept by the issuer (or the isolated signer service) and not by the main API or any other process.
- The verifier's local clock is roughly accurate (used for validity-window and PoP-nonce-TTL checks); a verifier with a badly wrong clock can be tricked about expiry, which is a documented residual risk, not something this project defends against.
- RSA-2048 and SHA-256 remain computationally infeasible to break within the credential's validity period.

## STRIDE table

| Threat (STRIDE) | Scenario | Mitigation | Test |
|---|---|---|---|
| **Spoofing** | Attacker signs a credential with an unregistered key | Ledger-derived trust registry resolved before signature check matters | `attacks/01_forgery.py`, `test_untrusted_issuer_valid_signature_is_not_verified` |
| **Spoofing** | Attacker presents a copied PDF/QR without the holder's key | Holder proof-of-possession (nonce challenge) | `attacks/07_stolen_certificate.py` |
| **Spoofing** | MITM substitutes a DH public value | Authenticated (signed) DH transcript | `attacks/12_dh_mitm.py` |
| **Tampering** | A claim or the PDF is altered after signing | Domain-tagged RSA-PSS signature over the Merkle-rooted claims | `attacks/02_document_tampering.py` |
| **Tampering** | A single historical ledger block is altered | Hash-chained blocks + PoW target recheck on every revalidation | `attacks/04_ledger_rewrite_single_block.py` |
| **Tampering** | All validators collude to rewrite + re-mine history | External witness log comparison (not ledger rules alone) | `attacks/05_full_chain_rewrite_colluding_operator.py` |
| **Tampering** | Off-chain DB status field is edited directly | Verification only reads ledger-derived state, never a DB field | `attacks/03_database_tampering.py` |
| **Repudiation** | Issuer denies having signed a credential | Domain-tagged, anchored signature + ledger timestamp independent of issuer's own clock claims | `credential/issuance.py` + ledger anchoring tests |
| **Information disclosure** | Brute-force a low-entropy claim from its public hash | Per-claim random 32-byte salt before hashing | `attacks/09_privacy_brute_force_claim.py` |
| **Information disclosure** | Verifier learns which specific cert is being checked via a status-list query | Verifiers fetch the *entire* compressed status list, not a single-index lookup | `credential/status_list.py` design (brief Section 6.5) |
| **Denial of service** | Brute-force/enumeration against `/verify` or `/auth/login` | Rate-limited IDS alerting (Snort rules + pyids fallback) | `attacks/14_brute_force_enumeration.py` |
| **Elevation of privilege** | Maker approves their own draft | Maker-checker: distinct identities required, enforced at both token-role and `ApprovalToken` levels | `test_maker_cannot_be_checker`, `attacks/13_unauthorized_actions.py` |
| **Elevation of privilege** | Single admin approves an issuer/revokes a key | k-of-n (2-of-3) domain-tagged approvals required in the tx payload itself | `test_single_admin_cannot_register_issuer`, `attacks/13_unauthorized_actions.py` |
| **Elevation of privilege** | Admin issues a certificate directly | Admin keys are never registered as issuer keys (structural separation of duties) | `test_admins_cannot_issue_certificates` |
| **Elevation of privilege** | Stolen issuer key used to backdate a credential around a revocation | Issuance time = anchoring block height, not issuer-claimed `valid_from`; anchoring at/after the revocation height is rejected | `attacks/08_key_compromise_backdating.py` |
| **Replay** | Resubmit an old ledger tx or an old PoP response | Per-tx nonce tracking in ledger state; single-use PoP nonces with TTL | `attacks/06_replay.py` |

## Residual risks

- **Colluding-operator full-chain rewrite with no witness**: if the deployment has only one operator and no truly independent witness, this attack succeeds undetected. This is inherent to a single-organization PoW chain and is explicitly called out, not solved, by this project (see docs/LIMITATIONS.md).
- **Verifier clock trust**: a verifier with a manipulated clock can be made to accept an expired credential or reject a valid one. No clock-sync protocol is implemented.
- **No HSM**: issuer/admin/validator private keys are protected by envelope encryption at rest and process isolation (the signer service), not hardware key protection. A sufficiently privileged attacker on the signer's host could still exfiltrate keys from memory.
- **Scratch crypto is not constant-time**: the from-scratch implementations (`crypto/scratch/`) are for lab correctness, not side-channel resistance. The default running system uses the `library` provider precisely to avoid this risk in anything resembling production use.
- **DH MITM fix depends on a pre-existing signing-key trust relationship**: the authenticated-transcript fix (attack demo 12) assumes each party already has a way to verify the other's RSA-PSS public key -- it does not bootstrap trust from nothing.
