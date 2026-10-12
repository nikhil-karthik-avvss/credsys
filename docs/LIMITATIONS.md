# Limitations

This project is an educational security lab exercise. It is deliberately
honest about what it is and is not; this document is the single place that
collects every such caveat.

## Simulated validators

The brief's "3 validator processes on different ports" are implemented as
three in-process `Validator` objects (`ledger/network.py`), driven by
`services/ledger_service.py` in the running system: every block is gossiped
to all three, each validates it independently and signs its own checkpoint
with its own key, and 2-of-3 signatures make a block final. They are not
three independently-operated machines, nor three separate OS processes --
the API, signer service, validators and witness are separate components with
separate keys, but they all live in the one `credsys serve` process. This is
"simulated validators on one machine," exactly as the brief's Section 0
anticipates and asks to be stated plainly. Any security property that
depends on validators being operated by genuinely independent parties
(mainly: resistance to a colluding-operator full-chain rewrite) does **not**
hold in this deployment -- see "External witness" below.

## PoW energy / permissioning caveats

The proof-of-work difficulty used throughout (demo default: a handful of
leading zero bits, tuned so a block takes well under a second to a few
seconds) is a **teaching difficulty**, not a security margin. It demonstrates
the mechanism (hash puzzle, chain-of-work, longest-valid-chain selection) but
provides no real resistance to a rational attacker with modern hardware. A
production PoW chain at this project's scale would also raise obvious energy
and centralization concerns that this lab does not attempt to address --
this is a demonstration of PoW's *mechanics*, not an endorsement of PoW as
the right consensus mechanism for a credential registry.

## Scratch crypto is not constant-time

Every implementation under `crypto/scratch/` (SHA-1/MD5/SHA-256, DES/3DES,
AES, RSA including keygen/PSS/OAEP, DH, TOTP, Merkle) is written for
correctness and spec-traceability, not for resistance to timing or other
side-channel attacks. Table lookups, branches on secret data, and variable-
time big-integer arithmetic are all present. **Never use `crypto/scratch/`
in anything resembling production.** The system's actual running default is
`CREDSYS_CRYPTO=library`, which uses the vetted `cryptography` library and
stdlib `hashlib`/`hmac` for everything except the project-fixed, scratch-only
Merkle tree and PoW hash (see docs/DECISIONS.md for why those two stay fixed
to scratch regardless of the provider setting).

## Witness is simulated

`ledger/witness.py` is a single additional hash-chained log held by this
same codebase, not a separate organization, auditor, or independent
infrastructure. It demonstrates the *mechanism* by which an independent
witness would catch a full-chain rewrite (attack demo 5), but in this
project's actual deployment it provides no real independence guarantee --
whoever can rewrite the ledger could, in a real deployment shaped exactly
like this one, also control the witness. A real deployment needs the witness
operated by a genuinely separate party (a notary service, a public
timestamping authority, a different legal entity) for this defense to mean
anything.

## Erasure vs. immutability (crypto-shredding scope)

`credential/commitments.py::ClaimShredStore.shred()` deletes a credential's
salts and plaintext claims from off-chain storage. After shredding:

- The claims become **permanently unlinkable**: nothing (including the
  issuer) can reconstruct a leaf hash from the on-chain `claims_root` without
  the salt, so the root is cryptographically meaningless on its own.
- The on-chain `CERT_ANCHORED` transaction, its `claims_root`, and the
  credential's existence **remain on the ledger forever** -- the ledger is
  append-only by design and this project does not implement, and does not
  claim to implement, on-chain erasure.

Whether this satisfies an erasure request under a regime like India's DPDP
Act 2023 (Section 12's right to correction/erasure) is a legal question this
project does not resolve. The honest technical claim is narrower:
crypto-shredding makes the *content* practically unrecoverable while leaving
an unlinkable hash artifact on an immutable ledger. Whether an unlinkable
32-byte hash with no claim data counts as "personal data" for a given
regulator is outside this project's scope.

## Issuer trust ("a signature proves who signed, not that the claim is true")

Nothing in this system verifies that an issuer's *claims* are factually
correct -- a registered, honest-looking university issuer could still sign a
false degree claim, and the system would correctly report `VERIFIED` (the
signature is genuine, the issuer is trusted by the registry, the claim is
exactly what was signed). Trust in claim *content* is a separate, social
question (why was this issuer admitted to the k-of-n trust registry at all);
this project only makes claim *tampering after issuance* detectable, not
claim *falsification at issuance* preventable.

## No HSM

Issuer private keys are generated inside, and never leave, the signer
service; admin, validator, checker and holder keys each live only in the
component that owns them, and the main API package never touches private
key material (enforced by `tests/unit/test_no_keys_in_api.py`). The issuer's
off-chain claim store is envelope-encrypted (`storage/envelope.py`). There is no hardware security
module, no secure enclave, and no key-ceremony tooling. A sufficiently
privileged attacker on the signer service's host can still read keys from
process memory.

## Verifier clock trust

The verification pipeline (`credential/verify.py`) checks validity windows
and PoP nonce TTLs against the *verifier's own* clock. A verifier whose clock
is wrong (or has been tampered with) can be made to accept an expired
credential or reject a currently-valid one, or to mis-time nonce expiry.
No clock-synchronization protocol (e.g. NTS, roughtime) is implemented.

## In-memory state; restart resets the deployment

The running system (`services/system.py`) keeps every piece of state -- the
ledger, accounts, wallets, signer keys, verification sessions -- in process
memory. Restarting `credsys serve` starts a fresh deployment (with `--demo`,
freshly re-seeded). The building blocks for persistence exist and are tested
(`credential/issuance_fsm.py` is SQLite-backed and crash-reconcilable,
`storage/envelope.py` seals documents at rest, `Validator.restart_from_blocks`
re-validates a persisted chain), but the live deployment does not write them
to disk. Signer and wallet keys therefore never touch disk at all.

## Demo mode exposes TOTP codes

`credsys serve --demo` (what `scripts/run_demo.sh` runs) enables
`/ui/authenticator`, a page that shows every MFA user's current TOTP code so
a reviewer can sign in as an admin or checker without a phone. This defeats
MFA by design and exists only in demo mode; without `--demo` the route
returns 404. Seeded accounts also share one published demo password.

## UI session handling

UI sessions are short-lived signed access tokens (4 h) in per-role,
HttpOnly, `SameSite=Strict` cookies. CSRF protection relies on
`SameSite=Strict` alone (no per-form token), and there is no server-side
session revocation for UI cookies before they expire (the API's refresh
tokens do support family revocation). Requests are served over plain HTTP
on localhost; a real deployment needs TLS in front.

## Benchmarks are indicative, not audited

`bench/run_all.py`'s numbers are wall-clock, single-process, small-trial-count
measurements on whatever machine ran them (see docs/BENCHMARKS.md for the
machine spec). They show relative scratch-vs-library cost and rough scaling
shape; they are not a rigorous performance audit. The brief's
100/1,000/10,000-anchored-certificate ledger-scale benchmark was reduced to
a claims-commitment-latency-vs-claim-count benchmark instead, because
building a 10,000-block demo chain was outside this session's time budget --
see the note in docs/BENCHMARKS.md itself.

## IDS has not been run against a live Snort install

`ids/snort/local.rules` follows standard Snort 3 syntax and has been
reviewed, but no Snort binary was available in this project's development
environment to actually run it against a packet capture. The log-based
fallback (`ids/pyids.py`) **is** exercised by automated tests, including a
false-positive check on benign traffic.
