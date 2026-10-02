# Progress Log

## M0 — Repo skeleton, tooling
- Repo initialized at `security-mini-project/` root (no nested `credsys/` wrapper — see DECISIONS.md).
- `pyproject.toml` with ruff (strict-ish select), `mypy --strict`, pytest, coverage config.
- Forbidden-import AST test for `crypto/scratch/` (`tests/unit/test_forbidden_imports.py`).
- Doc stubs for all Section 13 deliverables.
- `make check` = lint + type + test, all green.
- Tests: 2 passed.

## M1 — Hashes, HMAC, HKDF, JCS canonicalization, Merkle, classical ciphers
- `crypto/scratch/{sha1,md5,sha256}.py`: streaming hashers, verified byte-for-byte
  against `hashlib` on official vectors, the million-`a` vector, and 500-case
  Hypothesis differential tests per algorithm.
- `crypto/scratch/hmac_.py`, `hkdf.py`: RFC 2104/4231 and RFC 5869 vectors pass;
  HMAC differential-tested against stdlib `hmac` (200+ random cases).
- `crypto/canonical.py`: RFC 8785 JCS restricted to the project's needs — floats
  and NaN/Inf rejected outright (claims are strings/ints only), duplicate/non-string
  keys rejected, UTF-16 code-unit key sort order verified including astral chars.
- `crypto/scratch/merkle.py`: domain-separated leaf/node hashing (`0x00`/`0x01`
  prefix), odd-node promotion (no duplication) — verified this defeats the
  CVE-2012-2459-style duplicate-leaf collision (root changes when a leaf is
  duplicated). Inclusion proofs tested for every leaf at tree sizes 1-17.
- `crypto/scratch/classical.py`: Caesar (+ chi-squared frequency-analysis break),
  Playfair, 2x2 Hill (with modular matrix inversion), rail fence in both
  row-major and column-major variants (verified as genuinely distinct
  permutations, both round-trip under Hypothesis).
- `crypto/scratch/randutil.py`: single `random_bytes()` entry point backed by
  `os.urandom`, with a test-only deterministic-source hook.
- Quality gates: `ruff`, `mypy --strict`, full pytest (47 tests, +3 slow) all green.

## M2 — AES, DES/3DES, modes, AEAD
- `crypto/scratch/aes.py`: AES-128/192/256. S-box *generated* from GF(2^8)
  multiplicative inverse + FIPS 197 affine transform (regeneration test
  asserts it's deterministic and spot-checks published S-box values).
  Byte-exact against `cryptography`'s ECB mode across all 3 key sizes;
  FIPS 197 Appendix B/C single-block vectors pass.
- `crypto/scratch/des.py`: full DES (IP/E/S-boxes/P/PC-1/PC-2, 16 rounds) +
  3DES-EDE. Verified against the classic NIST-cited vector and differential
  vs `cryptography`'s TripleDES(k,k,k). Weak-key detection. Explicitly
  lab-only, never used for real confidentiality.
- `crypto/scratch/modes.py`: CBC + PKCS#7 (NIST SP 800-38A F.2.1 vector
  verified) and CTR (differential vs `cryptography`).
- `crypto/scratch/aead.py`: system AEAD = AES-256-CTR + HMAC-SHA256,
  encrypt-then-MAC, HKDF-separated enc/mac keys, constant-time tag compare.
  Fuzz tests confirm tampered ciphertext/tag/key/AD always raise
  `AEADAuthenticationError`, never an unexpected exception type.
- Gates: 75 tests, ruff/mypy clean.

## M3 — RSA, DH, TOTP, CryptoProvider
- `crypto/scratch/numtheory.py`: Miller-Rabin (40 rounds + small-prime trial
  division), egcd/modinv, prime generation via os.urandom.
- `crypto/scratch/rsa.py`: keygen (e=65537, CRT params), RFC 8017 I2OSP/OS2IP,
  CRT-based private op (Garner's algorithm). `textbook_rsa_demo` kept
  separate and tested to show multiplicative malleability.
- `crypto/scratch/mgf.py`, `pss.py`, `oaep.py`: MGF1-SHA256, RSA-PSS
  (RFC 8017 §8.1/9.1) and RSA-OAEP (§7.1). PSS cross-verified against
  `cryptography` in **both directions** (scratch signs/library verifies and
  vice versa). OAEP fuzz-tested; decryption failures are a single generic
  `OAEPDecryptionError` (no padding-oracle-shaped error variation).
- `crypto/scratch/dh.py`: RFC 3526 Group 14, peer public-value validation
  (`2<=y<=p-2` and `y^q mod p==1`), HKDF session-key derivation.
  `dh_authenticated.py` signs the (A,B) transcript with RSA-PSS under its own
  domain tag — test proves a MITM's substituted public value breaks the
  signature over the transcript (fix for the MITM attack demo planned in M10).
- `crypto/scratch/totp.py`: RFC 6238 over scratch HMAC-SHA1; all 5 RFC 6238
  Appendix B vectors pass exactly, plus clock-drift window tests.
- `crypto/provider.py` + `scratch_provider.py` + `library_provider.py`:
  `CryptoProvider` Protocol, env-var/explicit selection (`CREDSYS_CRYPTO`,
  default `library`). Differential tests confirm scratch and library agree on
  SHA-1/MD5/SHA-256, HMAC, HKDF, AES-CTR keystream, DES, and DH shared secrets
  (including a provider-interop test: a scratch keypair completes DH with a
  library keypair). A full round-trip test (AEAD seal/open, RSA-PSS
  sign/verify, OAEP, DH) runs under both providers.
- Gates: 124 unit tests total so far, 96% coverage on `crypto/`, ruff/mypy clean.

## Deferred so far
Nothing cut yet — on track with the milestone order. The brief's Alice/Bob
"separate processes" DH demo and the live MITM attack script are deferred to
M10 (attacks/) where the rest of the attack demos live; the core authenticated-
transcript primitive and its unit test already exist (`dh_authenticated.py`).
Next: M4 (credential model, salted Merkle commitments, selective disclosure,
PDF/QR, holder PoP).

## M4 — Credential model, salted commitments, selective disclosure, PDF/QR, PoP
- `credential/domain_tags.py`: one distinct domain tag per signed message type
  (cert header, ledger tx, checkpoint, DH transcript, status list, PoP,
  witness head) + `domain_hash()` helper; test proves a signature under one
  tag never verifies under another, even over identical payload bytes.
- `credential/commitments.py`: `Claim`/`SaltedClaim`/`Disclosure`, built on
  `crypto.scratch.merkle` (Merkle trees always use the scratch, domain-separated
  implementation regardless of `CREDSYS_CRYPTO` — see DECISIONS.md). Selective
  disclosure verified for every claim in a credential; tampered value/salt and
  wrong-root cases all rejected. `ClaimShredStore` gives a minimal
  crypto-shredding interface (full SQLite-backed version lands in M7).
- `credential/model.py`: pydantic `CredentialHeader` (brief Section 4.2 fields)
  with a `to_canonical_dict()` that only emits str/int/bool/None, matching
  `canonical.py`'s float ban.
- `credential/issuance.py`: domain-tagged header hashing + RSA-PSS sign/verify,
  tested under **both** crypto providers.
- `credential/presentation.py`: holder PoP — `NonceStore` (single-use, TTL,
  verifier-bound) + sign/verify challenge-response under its own domain tag.
  Tests cover replay, wrong key (stolen-credential-without-wallet scenario),
  and verifier-substitution forgery, all rejected.
- `credential/render.py`: PDF rendering (reportlab, uncompressed content
  stream) from the same `Claim` list that's committed to the Merkle tree, plus
  a from-scratch minimal PDF text extractor (no PDF-parsing library is in the
  allowed dependency list) used by a test that round-trips every claim out of
  the rendered PDF and confirms an exact match. QR payload/PNG generation
  (base64url JSON, no raw claim values beyond what's in the signed header).
- Gates: 150 unit tests, 100% coverage on `credential/`, ruff/mypy clean.

## Deferred so far (updated)
Nothing cut yet. Still deferred to M10: the Alice/Bob separate-process DH
demo and the live MITM attack script (core primitive + unit test exist).
Deferred to M7: the full issuance state machine, maker-checker, isolated
signer service, and the SQLite-backed version of `ClaimShredStore`.
Next: M5 (block/tx/PoW/validation rules, single-node ledger, inclusion proofs).
