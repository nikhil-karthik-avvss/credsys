# Decisions Log

## Implementation plan (restated, ≤40 lines)

Build order follows the gated milestones in the brief, M0→M10. Each milestone:
implement → tests → `pytest`/`ruff`/`mypy` green → update docs → commit.

- M0: repo skeleton, pyproject (ruff+mypy strict+pytest+cov), forbidden-import
  AST test for `crypto/scratch/`, doc stubs, `make check`.
- M1: SHA-1/MD5/SHA-256, HMAC, HKDF, JCS canonicalization, Merkle tree,
  classical ciphers (Caesar/Playfair/Hill/rail fence) — all with official vectors.
- M2: AES-128/192/256 (S-box from GF(2^8) generator), DES/3DES, CBC/CTR modes,
  encrypt-then-MAC AEAD (AES-256-CTR + HMAC-SHA256).
- M3: RSA (Miller-Rabin keygen, PSS, OAEP, CRT), DH (RFC3526 group14), TOTP
  (RFC6238), `CryptoProvider` protocol + Scratch/Library providers, differential tests.
- M4: credential model, salted Merkle claim commitments, selective disclosure,
  signed header with domain separation, PDF+QR, holder PoP.
- M5: block/tx/PoW/validation rules, single-node chain, Merkle inclusion proofs.
- M6: 3 validators, gossip, longest-valid-chain, checkpoints (2-of-3), witness
  log, k-of-n trust registry.
- M7: isolated signer service, maker-checker, issuance state machine + outbox,
  envelope encryption, status lists.
- M8: Argon2id auth, JWT-ish tokens, TOTP MFA, RBAC, FastAPI routes, Typer CLI.
- M9: verification pipeline (11-step), minimal Jinja2+HTMX UI (4 pages), offline mode.
- M10: attack demos, IDS (Snort rules + pyids fallback), benchmarks, docs, run_demo.sh.

If budget runs short, cut in this order (last cut first): UI polish → offline
mode → IDS-ledger anchoring → 3DES → OAEP. Never cut: scratch crypto+vectors,
salted commitments, signed certs, PoW ledger+tamper demo, revocation, PoP,
threat model.

## Up-front decisions

- **Decision:** Repo root is `security-mini-project/` itself (no nested `credsys/` wrapper dir), since it is already the git root. Package code lives under `src/credsys/`.
  **Alternatives:** nest a `credsys/` subdirectory as literally shown in the brief's tree.
  **Reason:** avoids a redundant directory level; the brief's tree is a layout spec, not a literal path requirement.

- **Decision:** Default crypto provider for the running system is `library` (via `cryptography`/`hashlib`), `scratch` for lab demos and `--crypto scratch` CLI flag, selected by `CREDSYS_CRYPTO` env var.
  **Reason:** explicit in brief Section 3.1.

- **Decision:** RSA default key size 2048 bits for real flows; 1024 allowed only in fast test configurations, clearly flagged.
  **Reason:** brief Section 3.2; balances test speed vs realism.

- **Decision:** PoW difficulty defaults to a low leading-zero-bit target tuned so a demo block takes ~0.2-2s on a typical dev laptop; configurable via `--difficulty`.
  **Reason:** brief Section 5.1; demo usability.

- **Decision:** Checkpoint finality threshold is 2-of-3 validator signatures every N blocks (N configurable, default small for demo speed).
  **Reason:** brief Section 5.2.

- **Decision:** `hashlib.scrypt` is permitted *only* inside `signer/service.py` for wrapping the private-key-at-rest passphrase (outside `crypto/scratch/`), per the brief's explicit carve-out in Section 6.1.
  **Reason:** brief Section 6.1 explicit exception to the scratch-only rule (isolation rule only restricts `crypto/scratch/`).

- **Decision:** JWT-like access tokens are signed with scratch HMAC-SHA256 when `CREDSYS_CRYPTO=scratch`, library HMAC otherwise; custom minimal JWT encoder/decoder (header.payload.sig, base64url), not a third-party JWT lib (not in the allowed package list).
  **Reason:** brief Section 7 preference + dependency allowlist in Section 1.

- **Decision:** No Docker/compose until everything else (M0-M10) is complete; `docker-compose.yml` is optional and last.
  **Reason:** brief Section 1 hard constraint.

- **Decision:** Merkle tree construction/verification always uses
  `crypto/scratch/merkle.py` directly (domain-separated SHA-256), regardless of
  `CREDSYS_CRYPTO`. It is not dispatched through `CryptoProvider`.
  **Reason:** the repo layout in the brief lists `merkle.py` only under
  `crypto/scratch/`, with no library-backed counterpart defined anywhere in
  the spec (Section 3.1's `CryptoProvider` interface list has no merkle
  method). Treating Merkle as a fixed scratch primitive (like `canonical.py`)
  rather than a provider-dispatched one is the most defensible reading.

- **Decision:** Credential header signing (`credential/issuance.py`) and
  holder PoP (`credential/presentation.py`) take a `CryptoProvider` and an
  `RSAKeyData`, so both run under either crypto provider and are exercised by
  the parametrized `[ScratchProvider(), LibraryProvider()]` tests.
  **Reason:** brief Section 3.1 requires the system to work under either
  provider, including signing paths used by issuance/verification.

- **Decision:** k-of-n admin approval (brief Section 5.5) is implemented by
  embedding a list of per-admin domain-tagged signatures in the
  ISSUER_REGISTERED/KEY_ADDED/KEY_REVOKED transaction's own payload
  (`trust_registry.py`), rather than as separate ADMIN_PROPOSAL/ADMIN_APPROVAL
  transactions that accumulate across blocks. The outer `Transaction`
  envelope's own signer/signature is not used for authorization on these tx
  types — only the embedded approvals count.
  **Alternatives considered:** multi-block proposal/approval accumulation
  (closer to a literal reading of having ADMIN_PROPOSAL and ADMIN_APPROVAL as
  the enforcement mechanism).
  **Reason:** embedding avoids cross-block mutable proposal state (simpler to
  validate a block in isolation, which matters for independent per-validator
  revalidation in M6's network layer) while still satisfying the hard
  requirement ("no single admin can approve an issuer or revoke a key alone").
  ADMIN_PROPOSAL/ADMIN_APPROVAL transaction types are kept as an auxiliary,
  admin-signed audit trail (useful for UI/CLI coordination) but are not
  themselves load-bearing for enforcement.

- **Decision:** multi-validator gossip/reorg (`ledger/network.py`) is
  simulated as in-process Python objects (a `Validator` class per node) rather
  than as three separately-running FastAPI/Uvicorn processes at the unit-test
  level. Running them as real separate processes on different ports is done
  in `scripts/run_demo.sh` / M7+ for the actual end-to-end demo.
  **Reason:** the brief explicitly sanctions "simulated validators on one
  machine" and asks that this be stated plainly (Section 0); unit-testing the
  validation/reorg/finality logic in-process is faster and no less rigorous
  than routing the same logic through HTTP for test purposes.

- **Decision:** `scripts/demo_seed.py` (called by `run_demo.sh`) implements
  the brief's "`credsys demo full-flow`" requirement as a standalone script
  rather than a Typer subcommand on `cli.py`.
  **Reason:** the CLI's `serve` command and the demo's in-process `Chain`
  construction don't compose cleanly as a single Typer invocation without
  either running the API or exiting immediately; a standalone script that
  `run_demo.sh` calls before starting the API server was the simplest
  correct composition, and it still satisfies the actual requirement
  (printed step-by-step full-flow trace) end to end.

- **Decision:** the PoW-difficulty and claim-count ranges used in
  `bench/run_all.py` are smaller than a "real" benchmark might use
  (difficulty up to 12, not into the dozens; claim counts up to 1,000, not
  the brief's 10,000-anchored-certificate ledger scale).
  **Reason:** pure-Python scratch SHA-256/PoW mining time grows
  exponentially with difficulty and a naive attempt at difficulty 18 took
  several minutes per trial in this environment; the chosen ranges still
  show the correct scaling *shape* (exponential for PoW, linear-ish for
  Merkle/commitment latency) within a benchmark run that completes in under
  two minutes. Documented as a scope reduction in `docs/LIMITATIONS.md` and
  `docs/BENCHMARKS.md` itself, not silently substituted.

### M11: wiring the full system end to end

- **Decision:** a `services/` layer owns the running deployment
  (`services/system.py::CredSystem`) and composes the existing modules; the
  API and UI only route requests into it.
  **Reason:** keeps every private key inside the component that owns it
  (signer, validators, admin council, checker keyring, holder wallet), so
  the "API never holds keys" invariant still holds with a fully wired system,
  and lets the JSON API and the HTML UI share one implementation.

- **Decision:** a checkpoint round runs after *every* block (not every
  `DEFAULT_CHECKPOINT_INTERVAL` blocks) in the live system.
  **Reason:** the verifier refuses anchoring that is not covered by a final
  checkpoint; with blocks mined on demand, waiting for 5 blocks would leave
  a just-issued credential unverifiable until four unrelated events happen.

- **Decision:** the issuance FSM's "confirmations" for ANCHORED -> ACTIVE
  are counted as the number of independent validators holding the anchoring
  block (>= 2 of 3), via `IssuanceStore.reconcile`.
  **Reason:** blocks are mined on demand, so depth-based confirmations would
  require mining empty blocks; validator acceptance is the meaningful
  quantity in a checkpoint-finality design.

- **Decision:** revocation/suspension/reinstatement also follow
  maker-checker (maker requests, a different checker approves).
  **Reason:** the signer requires a checker approval token for every
  signature, including status-list and ledger-tx signatures; a single person
  must not be able to revoke credentials alone.

- **Decision:** public self-registration is limited to `holder` and
  `verifier`; privileged accounts are created by an admin
  (`POST /api/v1/admin/users`).
  **Reason:** the M8 endpoint let anyone register as `admin` or
  `issuer_checker`, which made RBAC meaningless.

- **Decision:** a credential's `holder_pub` is a SHA-256 fingerprint of the
  holder's wallet public key, and the verifier checks the presented key
  against it before accepting a PoP (`verify_credential(...,
  holder_key_matches_header=...)`).
  **Reason:** without it, anyone holding a copied header could answer the
  PoP challenge with their own key.

- **Decision:** UI sessions use one cookie per role.
  **Reason:** the demo needs admin, maker, checker and holder signed in at
  the same time in one browser.

This log will be appended to as further non-obvious choices are made during implementation.
