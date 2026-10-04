# Test Plan

297 tests across `tests/unit/`, `tests/integration/`, and `tests/attacks/`
(plus `bench/` scripts, which are benchmarks, not correctness tests). This
document lists each suite's purpose and pass/fail criteria; see
`docs/PROGRESS.md` for the milestone-by-milestone test counts as they grew.

## Crypto primitives (`tests/unit/test_scratch_hashes.py`, `test_aes.py`, `test_des.py`, `test_modes.py`, `test_aead.py`, `test_hmac_hkdf.py`, `test_numtheory.py`, `test_rsa_pss_oaep.py`, `test_dh.py`, `test_totp.py`, `test_crypto_provider.py`)

- **Purpose**: every from-scratch primitive matches its spec exactly and
  matches the vetted library byte-for-byte on random/official inputs.
- **Pass/fail**: official test vectors (FIPS 180-4, RFC 1321, FIPS 197, NIST
  SP 800-38A, RFC 2104/4231, RFC 5869, RFC 6238, the classic DES vector) must
  match exactly; Hypothesis differential tests (100s of random cases) must
  agree with `hashlib`/`hmac`/`cryptography`; fuzzed decrypt/verify paths
  must only ever raise the primitive's own documented exception type, never
  an unrelated one (e.g. `IndexError` from malformed padding).

## Canonicalization & Merkle (`test_canonical.py`, `test_merkle.py`)

- **Purpose**: deterministic byte output regardless of field order; Merkle
  domain separation defeats the duplicate-leaf (CVE-2012-2459-style) attack.
- **Pass/fail**: same logical structure canonicalizes identically regardless
  of insertion order; floats/NaN/Inf/duplicate keys rejected; every leaf's
  inclusion proof verifies against the tree's root for tree sizes 1-17;
  duplicating the last leaf must change the root.

## Classical ciphers (`test_classical.py`)

- **Purpose**: syllabus experiments 1-2 coverage.
- **Pass/fail**: Hypothesis round-trip for Caesar/Playfair/Hill/rail fence;
  frequency-analysis Caesar break recovers the correct shift on English-like
  text; row-major and column-major rail fence produce genuinely different
  ciphertexts for the same input.

## Credential layer (`test_commitments.py`, `test_issuance_and_domain_tags.py`, `test_presentation_pop.py`, `test_render.py`, `test_status_list.py`, `test_envelope.py`, `test_issuance_fsm.py`)

- **Purpose**: salted claim commitments, selective disclosure, domain
  separation, holder PoP, PDF/QR round-tripping, status lists, envelope
  encryption, and the issuance state machine's fault tolerance.
- **Pass/fail**: tampered claim/salt/disclosure/root combinations are all
  rejected; a signature under one domain tag never verifies under another;
  PoP replay/wrong-key/wrong-verifier are all rejected; extracted PDF text
  exactly matches signed claims; status list signature is bound to
  (list_id, version, content); fault-injection tests (crash simulated
  between every pair of FSM states) converge to a correct state via
  `reconcile()`, never marking ACTIVE without sufficient on-chain
  confirmations.

## Ledger (`test_ledger_chain.py`, `test_ledger_pow_inclusion.py`, `test_checkpoint.py`, `test_witness.py`, `test_network.py`)

- **Purpose**: every block/tx validation rule (brief Section 5.1), PoW,
  inclusion proofs, k-of-n trust registry, checkpoints, witness, and
  multi-validator gossip/reorg/restart.
- **Pass/fail**: one dedicated test per validation rule; PoW mining
  produces a hash meeting the target and `verify_pow` rejects any
  post-mining tamper; inclusion proofs verify independent of chain trust;
  a single admin can never satisfy a >=2 threshold; a malicious validator's
  invalid tx/block is rejected by every honest validator without crashing
  them; a reorg can never rewrite a finalized checkpoint's history; a
  restarted validator resyncs to the same state via full replay.

## Signer / auth (`test_signer_service.py`, `test_auth_tokens.py`, `test_passwords_mfa_rbac.py`)

- **Purpose**: signer policy enforcement, token lifecycle, RBAC.
- **Pass/fail**: reused/expired/mismatched approval tokens rejected; rate
  limit enforced; signer's own log is hash-chain-verifiable; refresh-token
  reuse revokes the entire token family; Argon2id hashes verify correctly
  and are salted; MFA required for admin/issuer_checker; RBAC denies by
  default.

## API (`test_api_rbac.py`, `test_no_keys_in_api.py`, `test_ui_pages.py`)

- **Purpose**: every route has an explicit authorization dependency; the
  API process never touches private key material; the 4 UI pages render.
- **Pass/fail**: route-enumeration test fails if any route lacks
  `allow_public`/`require_role`; AST-based structural test fails if `api/`
  imports the scratch RSA private-key type/generator or references
  private-key-only field names; maker cannot approve their own draft;
  holder cannot create a draft; expired/missing tokens rejected on
  protected routes; all 4 UI pages return 200 with HTML content.

## Verification pipeline (`test_verify_pipeline.py`, `tests/integration/test_full_flow.py`)

- **Purpose**: all 13 result codes individually reachable and correctly
  ordered (trust before signature, etc.); full issue-to-reverify flow works
  under both crypto providers.
- **Pass/fail**: each result-code test constructs the minimal scenario that
  should produce exactly that code; the integration test runs the entire
  issue -> anchor -> verify -> disclose -> revoke -> re-verify sequence
  end-to-end under `ScratchProvider` and `LibraryProvider` and asserts
  `VERIFIED` then `REVOKED`.

## IDS (`test_pyids.py`)

- **Purpose**: sliding-window detection rules fire on attack-shaped traffic
  and stay silent on benign traffic.
- **Pass/fail**: verify/login brute-force and oversized-payload rules each
  have a dedicated detection test; a benign-traffic test asserts zero
  alerts; a malformed-log-line test asserts the detector doesn't crash.

## Attack demos (`tests/attacks/test_all_attacks.py`)

- **Purpose**: every attack in brief Section 9 is detected by the real
  system components (not a re-implementation).
- **Pass/fail**: each of the 14 `attacks/NN_*.py` scripts' `run()` function
  returns `detected=True`; failure includes the expected-vs-actual detail
  for debugging. `docs/ATTACK_RESULTS.md` is regenerated from the same
  `run()` calls, so the table and the test suite can never silently diverge.

## Quality gates

- `ruff check src tests`, `mypy --strict` on `src/`, full `pytest` green.
- Coverage >= 85% on `crypto/`, `ledger/`, `credential/` (actual: 96%, 92%,
  94% respectively as of the M9 commit -- see `docs/PROGRESS.md`).
- Zero forbidden imports in `crypto/scratch/` (`test_forbidden_imports.py`).
