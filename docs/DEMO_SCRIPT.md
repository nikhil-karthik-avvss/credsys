# Live demo script

A click-by-click walkthrough of the running system, about 15 minutes. Every
step uses the real components: the isolated signer, the 3-validator PoW
ledger with checkpoints and witness, the 2-of-3 admin council, holder
wallets with their own keys, and the full 11-step verification pipeline.

## Before the review

```sh
source .venv/bin/activate
./scripts/run_demo.sh          # or: credsys serve --demo
```

The script first prints the scripted full-flow trace (scratch crypto), then
starts the server, which prints the seeded accounts. Open
**http://127.0.0.1:8000/ui/**.

- Password for every seeded account: `demo-pass-123`.
- `admin-1/2/3` and `checker1` need a TOTP code. Keep the
  **Authenticator (demo)** tab open (top nav); it refreshes every 30 s.
- Each role signs in separately, so you can be admin, maker, checker and
  holder at the same time in one browser. The chips at the top right show who
  is signed in; click ✕ to sign out of one role.
- Restarting the server resets everything (state is in memory).

## 1. The starting state: ledger and trust registry (1 min)

**Ledger** tab. Point out:
- Block #1: `ISSUER_REGISTERED` + `KEY_ADDED` for ORG-0001, each carrying
  2 admin approval signatures (2-of-3 council).
- Block #2: `STATUS_LIST_PUBLISHED` + `CERT_ANCHORED` for alice's degree.
- All three validators have the same head, and every block is `final`
  (2-of-3 checkpoint signatures). The witness log has an entry per block.
- Click **proof** on a transaction: the Merkle inclusion proof is checked
  against the block's Merkle root.

## 2. Onboard a new issuer with 2-of-3 admins (2 min)

**Admin** tab → sign in as `admin-1` (password, then the TOTP code).
- *Onboard an issuer*: `ORG-0002` / `IIT Madras` → **Propose**. The
  issuer's signing key is generated *inside the signer service*; only the
  public key goes into the proposal. Status `PENDING`, 1 of 2 approvals.
- The approve button is not offered to admin-1: the same admin cannot count
  twice.
- Sign out admin-1 (✕), sign in as `admin-2`, **Approve** → "executed on
  the ledger in block #3". The Ledger tab shows the new block with both
  approvals.

## 3. Issue a credential with maker-checker (3 min)

**Issuer** tab → sign in as `maker1`.
- Draft for holder `bob` (claims are pre-filled) → **Create draft** →
  **Submit for approval**. State `PENDING_APPROVAL`.
- Sign in as `checker1` (TOTP). Both panels now show (maker and checker are
  signed in side by side). In the *Approval queue* click **Approve, sign &
  anchor**. Explain what happens in that one click:
  1. claims salted + Merkle-committed, PDF rendered and hashed;
  2. the checker's personal key signs an approval token; the signer service
     refuses to sign without one (and refuses if maker = checker);
  3. header signed (RSA-PSS), `CERT_ANCHORED` tx signed, mined, gossiped to
     3 validators, checkpointed (2-of-3), appended to the witness;
  4. the issuance FSM reconciles against the ledger: ANCHORED → ACTIVE;
  5. the credential is delivered to bob's wallet.

## 4. Verify with selective disclosure + proof of possession (3 min)

**Verifier** tab (no login). Name `Acme Corp HR`, claims `degree class` →
**Start session**. Note the 8-character session code; the page waits.

Open the **Holder** tab in a second browser tab → sign in as `bob`.
- Enter the session code, tick only `degree` and `class`, **Present**.
- Back on the verifier tab: **VERIFIED**, with all 11 checks listed. Only
  `degree` and `class` were revealed; name, CGPA and year stay hidden (only
  Merkle sibling hashes were shared).

Points to make: the nonce is single-use and bound to the verifier name; the
PoP signature must come from the key whose fingerprint is in the signed
header (`holder_pub`), so a copied QR or PDF cannot pass this check.

## 5. Tampered document (1 min)

Holder tab → open *QR payload*, copy it; **Download PDF**.
- Verifier → *Check a document*: paste the payload, upload the PDF →
  `VERIFIED_NO_HOLDER_BINDING` (authentic, but nobody proved ownership).
- Edit one byte of the PDF (or upload any other PDF) → `INTEGRITY_FAILED`
  (the PDF hash is inside the signed header).

## 6. Revocation (2 min)

Issuer tab (maker1): on bob's credential pick `REVOKED`, reason → **Request**.
The checker panel shows the pending request → **Approve**. A new signed
status-list version and `CERT_STATUS_CHANGED` are mined together.

New verifier session → bob presents again → **REVOKED**. The verifier gets
the whole status list (it does not reveal which credential it is checking),
and only accepts it if its hash and version match what is anchored on the
ledger.

## 7. Audit, tampering and the IDS (3 min)

Admin tab (admin-1 or `auditor1`):
- **Integrity audit**: every validator re-validates the whole chain from
  genesis (PoW, Merkle roots, every signature and rule); heads agree;
  checkpoints final; witness hash chain intact; signer log hash chain
  intact.
- **Tamper lab** (on a private copy of the chain, so the live ledger is not
  touched):
  - *Edit a transaction inside a block* → caught by the Merkle root; after
    re-mining → caught by the issuer's transaction signature.
  - *Erase a transaction and re-mine* with the `CERT_STATUS_CHANGED`
    selected (erasing bob's revocation): the rewritten chain replays as fully
    valid, and only the **external witness** detects it. This is the
    colluding-operator attack, and why the witness exists.
- **IDS**: sign out, fail the login 6+ times, come back: `login_brute_force`
  alert from the live request feed.

## 8. Key compromise (optional, 2 min)

Admin: *Revoke a signing key* `ORG-0001-KEY-01` with *compromised since
block* set to bob's anchoring block → approve with a second admin. Verifying
bob's credential now gives `NEEDS_REVALIDATION`, while alice's (anchored
earlier) still verifies. The checker can no longer approve new drafts until
the council adds a new key (*Add / rotate a signing key*).

## Also worth showing

- `make check`: ruff, mypy --strict and the full pytest suite, including
  `tests/integration/test_live_system.py`, which runs this whole script over
  HTTP.
- `python attacks/0X_*.py`: the 14 attack demos; `docs/ATTACK_RESULTS.md`.
- `/docs`: interactive OpenAPI for every endpoint.
- `docs/LIMITATIONS.md`: what is simulated (validators in one process, the
  witness, the demo authenticator, in-memory state).
