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

## Deferred so far
Nothing cut yet — on track with the milestone order. Next: M2 (AES, DES/3DES,
modes, AEAD).
