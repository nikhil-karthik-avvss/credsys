# credsys

A tamper-evident digital credential (certificate) system, built for ICS1711
Security Laboratory. Issuers sign salted, canonicalized credentials with
their own RSA keys; commitments are anchored in a multi-validator
proof-of-work ledger with Merkle inclusion proofs; holders prove possession
via challenge-response; verifiers check authenticity, validity and
revocation without learning more than they need. An IDS watches the
verification API.

**What this is**: a from-scratch cryptographic lab exercise (every
primitive in `crypto/scratch/` is implemented without a crypto library, and
cross-validated against `cryptography`/`hashlib`), wrapped in an end-to-end
credential-issuance-and-verification system with a real (if small) PoW
ledger, maker-checker signer workflow, RBAC-guarded API, and 14 attack
demonstrations.

**What this is not**: production-ready software. The ledger runs on one
machine with simulated validators (see `docs/LIMITATIONS.md`); the
from-scratch crypto (`crypto/scratch/`) is educational and not
constant-time; the default running provider is the vetted `cryptography`
library precisely to avoid shipping scratch crypto as "the real thing."

## Architecture

```mermaid
flowchart TB
    subgraph Holder
        W[Wallet: claims, salts, keys]
    end
    subgraph Issuer
        M[Maker: drafts] --> C[Checker: approves]
        C --> S[Signer service: holds keys, enforces policy]
    end
    subgraph Ledger
        V1[Validator 1]
        V2[Validator 2]
        V3[Validator 3]
        WL[Witness log]
    end
    subgraph API
        A[FastAPI: auth, certificates, verify, UI]
    end
    S -- signature --> M
    M -- CERT_ANCHORED tx --> V1
    V1 <-- gossip --> V2
    V2 <-- gossip --> V3
    V1 -.checkpoint.-> WL
    W -- selective disclosure + PoP --> Verifier
    Verifier -- resolve trust/anchoring/status --> V1
    A --> UI[4 Jinja2+HTMX pages]
```

## Quick start

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
make check                  # lint + type + test
./scripts/run_demo.sh       # seeds and runs the full demo flow, then serves the API/UI
```

Then visit `http://127.0.0.1:8000/ui/verifier` (also `/issuer`, `/holder`,
`/admin`).

## CLI examples

```sh
credsys crypto caesar "HELLO WORLD" --shift 3
credsys crypto caesar-break "KHOORZRUOG"
credsys hash-digest "some text" --algo sha256 --crypto scratch
credsys keygen --bits 2048 --crypto library
credsys mine-block --difficulty 16 --crypto scratch
credsys serve --port 8000
```

## Switching crypto providers

`CREDSYS_CRYPTO=library|scratch` (env var) or `--crypto library|scratch`
(CLI flags) select the `CryptoProvider` implementation. `library` (the
default for the running system) uses `cryptography`/`hashlib`/`hmac`.
`scratch` uses the from-scratch lab implementations under `crypto/scratch/`.
The full test suite, including the integration test
(`tests/integration/test_full_flow.py`), runs under **both**.

Merkle trees and the PoW block hash are always computed with the scratch
SHA-256/Merkle code regardless of this setting -- see `docs/DECISIONS.md`
for why.

## Documentation map

- `docs/DECISIONS.md` -- running decision log with rationale.
- `docs/THREAT_MODEL.md` -- assets, actors, trust boundaries, STRIDE table.
- `docs/PROTOCOLS.md` -- byte formats, domain tags, sequence diagrams.
- `docs/SYLLABUS_MAPPING.md` -- ICS1711 experiments 1-12 -> files/demos/tests.
- `docs/TEST_PLAN.md` -- what each test suite checks and why.
- `docs/ATTACK_RESULTS.md` -- auto-generated attack demo results.
- `docs/BENCHMARKS.md` -- measured performance numbers.
- `docs/LIMITATIONS.md` -- everything this project is honest about not doing.
- `docs/REPORT_SKELETON.md` -- lab report outline.
- `docs/PROGRESS.md` -- milestone-by-milestone build log.
- `docs/IDS_SETUP.md` -- running Snort or the pyids fallback.

## Project layout

See `docs/DECISIONS.md` for why the repo root is used directly rather than
a nested `credsys/` wrapper directory. Source lives under `src/credsys/`;
tests under `tests/{unit,integration,attacks}/`; runnable attack demos under
`attacks/`; benchmarks under `bench/`; operational scripts under `scripts/`.
