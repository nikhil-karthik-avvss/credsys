# Lab Report Skeleton

Fill in each section below using the project's own docs/code as source
material (cross-references given). This is a skeleton, not a draft -- the
prose is the student's to write.

## Abstract
One paragraph: what credsys is, the core technique (salted Merkle
commitments + PoW-anchored ledger + domain-separated signatures), and the
headline result (14/14 attack demos detected, N tests passing).

## Problem statement
Why paper/PDF credentials and naive digital signatures are insufficient:
no tamper-evidence of issuance time, no revocation without a central
always-trusted authority, no privacy-preserving selective disclosure. Cite
`docs/THREAT_MODEL.md`'s asset/actor table.

## Objectives
Map directly to brief Section 0/12: from-scratch crypto validated against
libraries; tamper-evident anchoring; selective disclosure; holder PoP;
k-of-n trust; IDS-monitored verification API.

## Related work
- W3C Verifiable Credentials 2.0 (data model this project's `CredentialHeader`
  loosely mirrors, without full VC-JSON-LD compliance).
- IETF/OASIS status list specs (bitstring status lists; this project's
  `credential/status_list.py` is a simplified 2-bit variant).
- SD-JWT (selective disclosure JWTs) -- conceptually similar to this
  project's `Disclosure` objects, but built on a Merkle tree instead of
  per-claim JWT disclosures.
- Hyperledger Fabric / permissioned blockchains -- contrast with this
  project's permissionless-PoW-but-trust-registry-gated design (brief
  Section 5.5's k-of-n issuer approval is closer to a permissioned model
  layered on top of PoW block production).

## Architecture
Reproduce/expand the Mermaid diagram in `README.md`. Explain the signer
service isolation boundary and why the main API never holds keys
(`docs/THREAT_MODEL.md` trust boundary #2).

## Module design
Walk through `src/credsys/{crypto,credential,ledger,signer,auth,api,ids,ui}/`
one directory at a time; `docs/PROTOCOLS.md` has the exact wire formats.

## Implementation
Highlight: the from-scratch AES S-box generation (not pasted from a table),
the k-of-n trust registry's embedded-approvals design (`docs/DECISIONS.md`),
the issuance state machine's fault-injection-tested `reconcile()`.

## Experiments / results
Pull tables directly from:
- `docs/BENCHMARKS.md` (throughput, PoW-vs-difficulty, Merkle scaling,
  commitment latency, storage overhead).
- `docs/ATTACK_RESULTS.md` (all 14 attacks, expected vs actual).
- `docs/PROGRESS.md` (test counts and coverage per milestone).

## Threat analysis
Reproduce the STRIDE table from `docs/THREAT_MODEL.md`; discuss the
colluding-operator/witness-independence assumption as the most important
one to get right in a real deployment.

## Limitations
Summarize `docs/LIMITATIONS.md` -- do not repeat it verbatim; pick the 3-4
most consequential caveats for a reader deciding whether to trust this
system (simulated validators, witness independence, scratch crypto, no HSM).

## Future work
- Real separate validator processes with HTTP gossip (vs. in-process
  simulation).
- A genuinely independent witness (separate legal entity/infrastructure).
- Full brief Section 7 API endpoint surface (issuer registration, schema
  management, holder wallet export, ledger proof endpoints).
- Hardware-backed key custody (HSM/TPM) for the signer service.
- SD-JWT or W3C VC 2.0 wire-format compatibility for interop with other
  verifiable-credential ecosystems.

## References
- FIPS 180-4 (SHA), FIPS 197 (AES), FIPS 46-3 (DES), RFC 2104/4231 (HMAC),
  RFC 5869 (HKDF), RFC 6238 (TOTP), RFC 8017 (PKCS#1 v2.2 / RSA-PSS/OAEP),
  RFC 3526 (MODP groups), RFC 8785 (JSON Canonicalization Scheme).
- W3C Verifiable Credentials Data Model 2.0.
- NIST SP 800-38A (block cipher modes), SP 800-56A (key agreement).
