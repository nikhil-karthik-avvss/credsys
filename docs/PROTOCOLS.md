# Protocols

Byte-level formats, domain tags, and message sequences for every signed
artifact and multi-party exchange in the system.

## Canonicalization

Every structure that gets hashed or signed is first passed through
`crypto/canonical.py::canonicalize()` -- a restricted RFC 8785 JCS: UTF-8,
object keys sorted by UTF-16 code unit, no insignificant whitespace, and
**floats/NaN/Infinity/duplicate keys are rejected outright** (claims are
strings/integers/booleans/null only). `canonicalize(x)` is deterministic:
the same logical structure always produces the same bytes regardless of
field insertion order.

## Domain separation tags

Every signed message type gets a distinct ASCII tag with a trailing NUL
byte, defined in `credential/domain_tags.py`:

| Tag | Value | Used for |
|---|---|---|
| `CERT_HEADER` | `credsys/1/cert-header\x00` | Credential header signatures |
| `LEDGER_TX` | `credsys/1/ledger-tx\x00` | Ledger transaction signatures (and k-of-n admin-approval digests) |
| `CHECKPOINT` | `credsys/1/checkpoint\x00` | Validator checkpoint signatures |
| `DH_TRANSCRIPT` | `credsys/1/dh-transcript\x00` | Authenticated DH transcript signatures |
| `STATUS_LIST` | `credsys/1/status-list\x00` | Status list signatures |
| `PROOF_OF_POSSESSION` | `credsys/1/pop\x00` | Holder PoP challenge-response signatures |
| `WITNESS_HEAD` | `credsys/1/witness-head\x00` | Witness log entry hashing |
| `APPROVAL_TOKEN` | `credsys/1/approval-token\x00` | Maker-checker approval token signatures |
| `SIGNER_LOG_ENTRY` | `credsys/1/signer-log\x00` | Signer service's append-only log hashing |

The signing digest for any domain-tagged message is always:
`digest = SHA-256(tag || JCS(payload))` (see `domain_hash()`), and the
signature is `RSA-PSS-SHA256(private_key, digest)`. A signature produced
under one tag never verifies under another, even over identical payload
bytes (tested in `test_issuance_and_domain_tags.py`).

## Credential header (signed structure)

```json
{
  "v": "credsys/1",
  "cert_id": "<uuid-or-random-128bit-hex>",
  "issuer_id": "ORG-0001",
  "key_id": "ORG-0001-KEY-01",
  "schema": {"type": "degree_certificate", "version": "1.0"},
  "holder_pub": "<holder public key fingerprint>",
  "claims_root": "<hex sha256, Merkle root over salted claim leaves>",
  "pdf_hash": "<hex sha256 of rendered PDF, or null>",
  "valid_from": "<RFC3339>",
  "valid_until": "<RFC3339 or null>",
  "status_list": {"list_id": "...", "index": 1234}
}
```

Signed as `RSA-PSS-SHA256(issuer_private_key, SHA256(CERT_HEADER || JCS(header)))`.

## Claim commitment

For each claim `(name, value)`: `salt = 32 random bytes`,
`leaf = H(0x00 || salt || JCS([name, value]))`. Claims are sorted by `name`
for deterministic leaf order before building the Merkle tree
(`merkle_root()`, domain-separated node hashing `H(0x01 || left || right)`,
odd nodes promoted without duplication). Only `claims_root` is signed and
anchored; salts and plaintext stay off-chain.

A **Disclosure** is `(claim, salt, merkle_path)`; the verifier recomputes
the leaf and checks the path against the signed `claims_root`.

## Ledger transaction

```json
{
  "tx_id": "<uuid>",
  "type": "CERT_ANCHORED",
  "payload": {"...": "..."},
  "prev_event_hash": "<hex or null>",
  "nonce": "<uuid>",
  "signer_id": "<key_id or admin_id or 'relayer'>"
}
```

Signed (for issuer-authorized tx types: CERT_ANCHORED, STATUS_LIST_PUBLISHED,
CERT_STATUS_CHANGED) as `RSA-PSS-SHA256(issuer_key, SHA256(LEDGER_TX || JCS(above)))`,
checked against the signer's **registered, non-revoked-at-anchoring-height**
key. For admin tx types (ISSUER_REGISTERED, KEY_ADDED, KEY_REVOKED), the
outer signature is not what's checked -- instead `payload.approvals` carries
a list of `{"admin_id": ..., "sig": "<hex>"}` entries, each verified against
`SHA256(LEDGER_TX || JCS({"action_type": ..., "action_payload": ...}))`
(`trust_registry.py::admin_action_hash`); at least `admin_approval_threshold`
(default 2) distinct valid ones are required.

## Block

```json
{
  "height": 5,
  "timestamp": 1735689600,
  "prev_hash": "<hex>",
  "merkle_root": "<hex, over tx leaves: H(0x00 || JCS(tx || sig_hex))>",
  "difficulty": 16,
  "miner_id": "miner-1",
  "nonce": 918273,
  "hash": "<hex sha256 of the above (minus hash itself)>"
}
```

`hash` meets `difficulty` when its integer value has at least `difficulty`
leading zero bits. Validators independently recompute and recheck this.

## Message sequences (Mermaid)

### Issuance

```mermaid
sequenceDiagram
    participant Maker as Issuer (maker)
    participant Checker as Issuer (checker)
    participant Signer as Signer service
    participant Ledger
    Maker->>Maker: draft CredentialHeader + claims
    Maker->>Checker: submit for approval
    Checker->>Signer: ApprovalToken (domain_tag=CERT_HEADER, payload_hash)
    Signer->>Signer: verify approval token, rate limit, allow-list check
    Signer-->>Maker: RSA-PSS signature over header_hash
    Maker->>Ledger: CERT_ANCHORED tx (header_hash, claims_root)
    Ledger-->>Maker: anchored at height H
```

### Verification

```mermaid
sequenceDiagram
    participant Verifier
    participant Holder
    participant Ledger
    Verifier->>Verifier: parse header+signature+(optional PDF/disclosures)
    Verifier->>Ledger: resolve issuer/key trust, anchoring record, status list
    Verifier->>Verifier: check signature, key validity at height, validity window, status
    Verifier->>Holder: PoP challenge (nonce, verifier_id, TTL)
    Holder->>Verifier: sign(nonce || cert_id || verifier_id)
    Verifier->>Verifier: verify PoP, consume nonce
    Verifier-->>Verifier: result code (VERIFIED | ...)
```

### Presentation (selective disclosure)

```mermaid
sequenceDiagram
    participant Holder
    participant Verifier
    Verifier->>Holder: request disclosure of specific claim names
    Holder->>Holder: build_disclosure(salted_claims, name) per requested claim
    Holder->>Verifier: Disclosure(claim, salt, merkle_path) for each
    Verifier->>Verifier: verify_disclosure against signed claims_root
```

### DH secure sharing (holder <-> verifier, authenticated)

```mermaid
sequenceDiagram
    participant Holder
    participant Verifier
    Holder->>Holder: generate_keypair() -> (a, A)
    Verifier->>Verifier: generate_keypair() -> (b, B)
    Holder->>Verifier: A
    Verifier->>Holder: B, sign_transcript(verifier_key, A, B)
    Holder->>Holder: verify_transcript(verifier_pub, A, B, sig)
    Holder->>Verifier: sign_transcript(holder_key, A, B)
    Verifier->>Verifier: verify_transcript(holder_pub, A, B, sig)
    Note over Holder,Verifier: both derive session key via HKDF(shared_secret)
    Holder->>Verifier: AEAD-encrypted disclosure payload
```

### Revocation

```mermaid
sequenceDiagram
    participant Checker as Issuer (checker)
    participant Signer
    participant Ledger
    Checker->>Checker: update local StatusList bit for cert_id
    Checker->>Signer: sign new (list_id, version, list_hash)
    Signer-->>Checker: signature
    Checker->>Ledger: STATUS_LIST_PUBLISHED tx (version N+1)
    Ledger-->>Checker: anchored
    Note over Checker,Ledger: verifiers re-fetch the full list; the bit at<br/>the credential's index now reads SUSPENDED/REVOKED
```
