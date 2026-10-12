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

## M5 — Single-node ledger: blocks, transactions, PoW, inclusion proofs
- `ledger/tx.py`: 8 transaction types (brief Section 5.1), domain-tagged
  (`LEDGER_TX`) RSA-PSS signing/verification.
- `ledger/block.py`: block structure; block hash and the tx Merkle root both
  use the fixed scratch SHA-256/Merkle code regardless of `CREDSYS_CRYPTO`
  (same rationale as credential commitments — decision recorded in
  DECISIONS.md). Deterministic genesis block.
- `ledger/pow.py`: SHA-256 leading-zero-*bit* PoW, `mine()`/`verify_pow()`.
  Default/test difficulty tuned for sub-second-to-few-second demo mining
  (documented as a teaching difficulty, not a security margin).
- `ledger/chain.py`: the full validator state machine — `State` tracks
  issuers, keys (with revocation/suspected-compromise heights), anchored
  certs, status lists, and seen tx_ids/nonces, derived **purely** by replaying
  transactions (brief's "ledger is authoritative" requirement starts here).
  `validate_block()` enforces, in order: prev_hash match, correct height,
  PoW target, Merkle root match, monotonic timestamp, future-skew bound,
  per-tx signature validity, signer authorization (admin-key-only for
  issuer/key management, registered-non-revoked-issuer-key-only for
  cert/status txs), no duplicate tx_id in-block, no replayed nonce, no
  double-anchoring a cert_id, no reinstating a REVOKED cert, and key-validity-
  at-anchoring-height (so a key revoked at height H invalidates any
  CERT_ANCHORED attempted at or after H — the backdating defense from brief
  Section 5.6, fully exercised in M10's attack demo).
- `ledger/inclusion.py`: tx Merkle inclusion proofs independent of chain trust
  — `verify_tx_inclusion` only needs a block header + proof + the scratch
  Merkle code (brief Section 5.4; checkpoint-backed trust lands in M6).
- Gates: 171 unit tests (one test per validation rule, as the brief requires),
  92% coverage on `ledger/`, ruff/mypy clean.

## Deferred so far (updated)
Nothing newly cut. k-of-n admin approval (trust_registry), multi-validator
gossip/reorg/checkpoints, and the external witness are M6, as planned.
Next: M6 (3 validators, gossip, reorg, checkpoints, witness, trust registry).

## M6 — Multi-validator network: gossip, reorg, checkpoints, witness, trust registry
- `ledger/trust_registry.py` + `chain.py` rework: ISSUER_REGISTERED/KEY_ADDED/
  KEY_REVOKED now require k-of-n (default 2-of-3) domain-tagged admin
  approvals embedded in the tx payload — a single admin's signature can never
  satisfy the threshold (tested directly), signing twice with the same admin
  doesn't double-count, and a forged per-admin signature doesn't count. Admins
  structurally cannot issue certificates (they're never added to `state.keys`,
  so a CERT_ANCHORED "signed" by an admin key is rejected as an unregistered
  issuer key) — separation of duties, tested directly.
- `ledger/checkpoint.py`: validator-signed `(height, block_hash)` checkpoints
  under their own domain tag; final at >= threshold distinct valid
  signatures. Tested: threshold met/not-met, same-validator-twice doesn't
  double-count, forged signature rejected, signature is bound to the exact
  (height, hash) pair.
  `ledger/witness.py`: an independent, self-hash-chained log of head hashes.
  `detect_rewrite()` models the scenario where a colluding set of validators
  rewrites history and recomputes PoW for the same height — the ledger's own
  data is internally consistent, but disagrees with what the witness recorded
  earlier. Documented as a simulation (one extra log, not a separate
  organization) with the honest caveat this doesn't stop a truly isolated
  single-operator deployment with no external witness at all.
- `ledger/network.py`: `Validator` class (per-node independent chain + state),
  `receive_block` (sequential extension, rejects invalid blocks without
  raising), `try_adopt_chain` (full independent re-validation from genesis,
  heaviest-cumulative-work selection, and a hard floor at
  `finalized_height` so a reorg can never rewrite checkpointed history),
  `restart_from_blocks` (resync by replaying a persisted block log through
  full revalidation, never trusting saved state directly). Simulated
  in-process on one machine per the brief's own "simulated validators"
  framing (decision recorded in DECISIONS.md) — real separate processes come
  in `scripts/run_demo.sh` later.
- Gates: 191 unit tests (gossip propagation, malicious-validator-tx rejection,
  fork resolution by cumulative work, reorg-cannot-rewrite-finalized-history,
  and restart/resync all directly tested), 92% coverage on `ledger/`,
  ruff/mypy clean.

## Deferred so far (updated)
Nothing newly cut. M6's network/checkpoint/witness logic is unit-tested
in-process; wiring 3 real validator processes behind FastAPI/Uvicorn on
separate ports is deferred to `scripts/run_demo.sh` (M10), consistent with
the brief's "simulated validators on one machine" framing.
Next: M7 (isolated signer service, maker-checker, issuance state machine +
outbox, envelope-encrypted storage, status lists).

## M7 — Signer service, maker-checker, issuance state machine, storage, status lists
- `storage/envelope.py`: envelope encryption — fresh random 32-byte data key
  per document, sealed with the system AEAD, itself wrapped under an
  HKDF-derived master key; wrong master key, cross-document key reuse, and
  associated-data mismatches all tested as rejected.
- `credential/status_list.py`: 2-bit-per-entry (ACTIVE/SUSPENDED/REVOKED)
  bitstring, zlib-compressed, signed under `STATUS_LIST` with
  (list_id, version, list_hash) bound into the signature so a version bump or
  content tamper both invalidate the old signature.
  New domain tags `APPROVAL_TOKEN` and `SIGNER_LOG_ENTRY` added (distinctness
  re-verified by the existing cross-domain test).
- `auth/approval.py`: maker-checker `ApprovalToken` — a checker signs a short-
  lived token bound to the exact (maker_id, checker_id, domain_tag, payload
  hash); constructing a token with maker_id == checker_id raises
  `SeparationOfDutiesError` directly (brief Section 6.2).
- `signer/service.py`: `SignerService` holds decrypted issuer private keys and
  exposes only `sign`/`public_key`. Enforces, per request: domain-tag
  allow-list, a valid non-reused approval token bound to the exact signing
  request, and a per-key-id rate limit; every request (signed or rejected) is
  appended to a hash-chained, tamper-evident log (`verify_log_integrity()`).
  The actual isolated-process/HTTP wrapper is deferred the same way the M6
  validator network was — this module is the policy core, unit-tested
  directly; a thin FastAPI shim for `scripts/run_demo.sh` comes with the API
  in M8 (decision recorded in DECISIONS.md).
- `credential/issuance_fsm.py`: SQLite-backed `IssuanceStore` implementing the
  full state machine (DRAFT -> PENDING_APPROVAL -> SIGNED -> ANCHOR_SUBMITTED
  -> ANCHORED -> ACTIVE, plus FAILED/REJECTED) with an explicit transition
  table (illegal transitions rejected), idempotency keys (retrying the same
  draft request is a no-op, verified at the DB-row level), and a `reconcile()`
  step driven by an injected ledger-lookup callback. Fault-injection tests
  simulate a crash after each of SIGNED / ANCHOR_SUBMITTED / ANCHORED and
  confirm reconcile() converges correctly every time — in particular, a
  certificate is **never** marked ACTIVE without being ANCHORED with enough
  confirmations, even if reconcile runs with a stale or zero confirmation count.
- Gates: 224 unit tests, 98% coverage across `storage/`, `signer/`, `auth/`,
  `credential/`, ruff/mypy clean.

## Deferred so far (updated)
Nothing newly cut. The signer's HTTP wrapper and real separate-process
deployment, and the "grep API for key material" structural test, land with
the API in M8 (the `api/` package doesn't exist yet to grep).
Next: M8 (Argon2id auth, tokens, TOTP MFA, RBAC, FastAPI routes, CLI).

## M8 — Auth, RBAC, API, CLI
- `auth/passwords.py`: Argon2id (time_cost=3, memory_cost=64MiB,
  parallelism=4, per-OWASP baseline), with a `needs_rehash` escape hatch for
  future parameter bumps.
- `auth/tokens.py`: minimal JWT-like access tokens (HMAC-SHA256 via
  `CryptoProvider`, so `CREDSYS_CRYPTO=scratch` is honored end to end),
  15-minute default TTL; refresh tokens with rotation + **reuse detection**
  (presenting an already-rotated token revokes its entire family, including
  tokens legitimately issued after it — tested directly).
- `auth/mfa.py`: TOTP enrollment/verification on top of the scratch RFC 6238
  implementation; `admin` and `issuer_checker` roles are marked
  MFA-mandatory, enforced at the API's login endpoint (password-only login
  for those roles returns `mfa_required` with no tokens issued).
- `auth/rbac.py`: `Role` enum (issuer_maker/issuer_checker/holder/verifier/
  admin/auditor) + `check_role`, deny-by-default.
- `api/app.py` + `api/deps.py`: a representative slice of the full endpoint
  list (register/login/MFA/refresh, a maker-checker certificate draft/
  approve/revoke flow, public ledger-head/certificate-lookup, an
  auditor/admin-only audit endpoint) — not the exhaustive list from brief
  Section 7 (scope cut, documented per the brief's own cut-order: UI/API
  breadth before crypto rigor). Every route explicitly declares either
  `allow_public` or a `require_role(...)` dependency; a test enumerates
  `app.routes` and fails if any route lacks one. Holds **no private key
  material anywhere** — a structural AST-based test
  (`test_no_keys_in_api.py`) fails if the `api/` package ever imports the
  scratch RSA private-key generator/type or references private-key-only
  field names.
- Tested end-to-end over FastAPI's `TestClient`: register/login/MFA/refresh
  roundtrips, uniform 401 on bad password vs. unknown user (no enumeration),
  maker cannot approve their own draft (403), checker can, holder cannot
  create a draft, unauthenticated/expired-token requests to protected routes
  rejected, public routes reachable without a token.
- `cli.py`: Typer CLI — classical cipher demos, hash digest, RSA keygen
  timing, a PoW mining demo with timing output, and `serve` to run the API.
  `demo full-flow` (issue→anchor→verify→disclose→revoke→re-verify) is wired
  once M9's verification pipeline exists.
- Gates: 254 unit tests, ruff/mypy clean.

## Deferred so far (updated)
The API's endpoint surface is a representative subset, not the brief's full
list (issuer registration/schemas/holder-wallet-export/ledger-proof endpoints
etc. are not yet wired at the HTTP layer, though their underlying logic
already exists in credential/ledger/signer). The signer service's HTTP
wrapper and running 3 real validator processes are still deferred to
`scripts/run_demo.sh` (M10).
Next: M9 (verification pipeline, minimal UI, offline mode).

## M9 — Verification pipeline, minimal UI, offline mode
- `credential/verify.py`: the full ordered pipeline from brief Section 8 --
  size bounds, PDF hash recheck, ledger-derived trust registry resolution,
  domain-tagged RSA-PSS signature check, anchoring + finality, key-validity-
  at-height / suspected-compromise revalidation, validity window, status
  list (signature + bit), selective disclosures, holder PoP, and an
  advisory witness cross-check. Ordering matters: trust is resolved
  (step 3) *before* the signature check can matter, so a perfectly valid
  signature from an unregistered/untrusted issuer still returns
  `ISSUER_UNTRUSTED`, never `VERIFIED` (tested directly, modeling the brief's
  forgery attack demo). All 13 result codes have a dedicated unit test,
  including a DB-status-tampering test showing this pipeline has no DB field
  to flip in the first place (it only ever reads the ledger-derived
  `ChainState`). Offline mode: the same function, given
  `anchored_height_is_final=None` or a callback plus `offline=True`, adds a
  `stale_warning` instead of failing hard on unconfirmed finality.
- `tests/integration/test_full_flow.py`: issue -> anchor -> verify (with
  selective disclosure + PoP) -> revoke -> re-verify, run end-to-end under
  **both** crypto providers, wiring together credential/model,
  commitments, issuance, ledger/chain (with real k-of-n admin approval and
  PoW mining), status_list, presentation and verify.
- `ui/`: 4 Jinja2+HTMX pages (verifier/issuer/holder/admin) mounted under
  `/ui/*`, all explicitly `allow_public` (consistent with the API's
  deny-by-default RBAC and its route-enumeration test, which now also covers
  the UI routes). The verifier page is interactive (live certificate-state
  lookup); issuer/holder/admin are walkthroughs of the real API/CLI flows
  rather than full session-authenticated forms -- the brief's own cut-order
  puts UI polish first to cut, and the mechanisms they describe are fully
  implemented and tested elsewhere (maker-checker, selective disclosure,
  PoP, k-of-n trust registry).
- Gates: 276 unit+integration tests, 94% coverage on `credential/`
  (verify.py itself at 83%, combined package well over the 85% bar),
  ruff/mypy clean, full integration test green under both providers.

## Deferred so far (updated)
UI stays intentionally minimal per the brief's cut-order (documented above).
Everything else is on track. Next: M10 (attack demos, IDS, benchmarks, docs
complete, run_demo.sh) -- the last milestone.

## M10 — Attack demos, IDS, benchmarks, docs complete, run_demo.sh
- All 14 attack demos (`attacks/01-14`) implemented, each exercising real
  system components rather than re-implementations, and each `DETECTED`
  per `docs/ATTACK_RESULTS.md` (regenerated by
  `scripts/generate_attack_results.py`, never hand-edited).
- IDS: `ids/snort/local.rules` (4 rules, reviewed but not run against a live
  Snort install -- see `docs/LIMITATIONS.md`) and `ids/pyids.py` (log-based
  fallback, fully tested including a false-positive check on benign traffic).
- Benchmarks (`bench/run_all.py`, writes `docs/BENCHMARKS.md` +
  `docs/pow_difficulty_chart.png`): scratch-vs-library SHA-256/AES-CTR/RSA-PSS
  throughput, PoW mining time vs difficulty, Merkle proof size/verify-time vs
  tree size, credential-commitment latency vs claim count, ledger storage
  overhead per certificate. The brief's 100/1,000/10,000-*anchored-certificate*
  ledger-scale benchmark was reduced to a claims-commitment-latency benchmark
  (building a 10,000-block demo chain was outside this session's time
  budget) -- documented explicitly in both `BENCHMARKS.md` and
  `LIMITATIONS.md`, not silently substituted.
- Docs completed: `THREAT_MODEL.md` (assets/actors/trust boundaries/STRIDE
  table mapping every threat to a mitigation and a test), `PROTOCOLS.md`
  (byte formats, domain tags, Mermaid sequence diagrams for issuance/
  verification/presentation/DH-sharing/revocation), `SYLLABUS_MAPPING.md`
  (all 12 ICS1711 experiments -> file/demo/test), `LIMITATIONS.md` (one
  section per honesty caveat, cross-referenced from README), `TEST_PLAN.md`
  (every test suite's purpose and pass/fail criteria), `REPORT_SKELETON.md`,
  `DECISIONS.md` (full running log), and `README.md` (architecture diagram,
  quick start, CLI examples, provider-switching, doc map).
- `scripts/run_demo.sh` + `scripts/demo_seed.py` + `scripts/gen_keys.py`:
  a real, runnable end-to-end demo (admins -> issuer registration -> issue
  -> anchor -> verify with disclosure+PoP -> revoke -> re-verify, printed
  step by step) followed by starting the API/UI for interactive use.
- Gates: 297 tests, ruff/mypy --strict clean on `src/`, all 14 attacks
  detected, `run_demo.sh` runs clean end to end.

## Definition of Done (final)
- [x] `scripts/run_demo.sh` seeds and runs the full flow, then serves the API/UI.
- [x] A full-flow demo (issue/anchor/verify/disclose/revoke/re-verify) runs
      and prints each step (`scripts/demo_seed.py`; CLI `demo full-flow` was
      not wired as a separate Typer subcommand -- the script serves the
      same purpose and is what `run_demo.sh` actually calls).
- [x] All Section 9 attacks are detected; `docs/ATTACK_RESULTS.md` generated.
- [x] Differential/vector tests pass for every scratch primitive; forbidden-import test passes.
- [x] Coverage, lint and type gates pass (96%/92%/94% on crypto/ledger/credential; ruff+mypy clean).
- [x] Benchmarks and a chart generated (with one documented scope reduction).
- [x] All Section 13 docs present and consistent with the code.
- [x] This file lists what was cut and why.

### What was cut, and why (summary)
1. ~~**API endpoint surface**~~ -- *built in M11, see below.* Originally: a representative subset (auth + maker-checker
   certificate flow + a few RBAC demo routes), not the brief's full Section 7
   list. The underlying logic for the missing routes (issuer registration,
   schemas, holder wallet export, ledger proof endpoints, full status-list
   HTTP surface) already exists in `credential/`, `ledger/`, `signer/` --
   only the HTTP wiring is missing. Cut because the brief's own cut-order
   puts UI/API breadth before crypto rigor, and the crypto/ledger/credential
   core (the "never cut" list) is fully built and tested.
2. ~~**UI depth**~~ -- *built in M11, see below.* Originally: 4 pages exist; only the verifier page is interactive.
   issuer/holder/admin are walkthroughs, not session-authenticated forms.
   Same reasoning as above -- explicit brief cut-order.
3. **Real separate validator/signer processes**: the 3-validator network and
   the signer service are unit-tested as in-process Python objects/classes;
   `run_demo.sh` runs one API process, not three validator servers plus a
   separate signer HTTP service on different ports. The brief explicitly
   sanctions "simulated validators on one machine" and asks it be stated
   plainly -- done, in `docs/LIMITATIONS.md` and `docs/DECISIONS.md`.
4. **10,000-block ledger-scale benchmark**: reduced to a claims-commitment-
   latency benchmark at increasing claim counts (building a 10,000-block
   demo chain was outside this session's time budget). Documented, not
   silently substituted.
5. **Live Snort run**: the rules file is written and reviewed but not
   exercised against a real Snort binary/packet capture in this environment;
   the log-based fallback **is** fully tested.
6. **Nothing from the brief's explicit "never cut" list was cut**: scratch
   crypto with vectors, salted commitments, signed certificates, the PoW
   ledger with a working tamper demo (including the witness-only-detectable
   full-rewrite case), revocation, holder PoP, and the threat model are all
   present and tested.

## M11: full system wired end to end (for the review demo)

- `services/` composes every existing module into one running deployment
  (`CredSystem`): a 3-validator ledger with a checkpoint round and witness
  entry after every block, the 2-of-3 admin council, the isolated signer
  (keys generated inside it), the issuer maker-checker workflow (draft ->
  submit -> approve = salt/commit, PDF, signer-signed header, mined
  `CERT_ANCHORED`, FSM reconcile to ACTIVE, delivery to the wallet), holder
  wallets with their own keys, verifier challenge sessions, status changes
  via maker request + checker approval, the live IDS feed, an integrity
  audit, and a tamper lab that attacks a copy of the chain.
- API: full surface (auth, admin users, council proposals, certificates,
  status requests, wallet, verify sessions/presentations/documents, ledger
  blocks/proofs/checkpoints/witness, trust registry, status lists, audit,
  signer log, IDS alerts, tamper lab), every route still RBAC-declared.
- UI: login with TOTP, per-role sessions, interactive Admin / Issuer /
  Holder / Verifier pages, plus a Ledger explorer with inclusion proofs.
- `credsys serve --demo` seeds a ready-to-demo deployment;
  `scripts/run_demo.sh` uses it. `docs/DEMO_SCRIPT.md` is the walkthrough.
- Security fixes found while wiring: privileged roles can no longer
  self-register; a PoP from a key other than the credential's `holder_pub`
  is rejected (`POP_FAILED`); a PoP bound to another cert_id is rejected.
- Tests: `tests/integration/test_live_system.py` drives the whole flow over
  HTTP (API and UI), including replay, wrong-holder, key compromise,
  witness-detected rewrite and IDS brute-force cases.
