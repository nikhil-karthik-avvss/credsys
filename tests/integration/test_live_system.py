"""End-to-end test of the running system over HTTP (API and UI), the way the
demo uses it: admin council onboards an issuer (2-of-3), an admin creates
issuer staff, maker drafts -> checker approves (sign in the isolated signer,
anchor on the 3-validator ledger), holder presents selected claims to a
verifier session with proof of possession, revocation via maker request +
checker approval, key revocation with suspected compromise, audit, tamper
lab, and the IDS.
"""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from credsys.api.app import create_app
from credsys.credential.presentation import respond_to_challenge
from credsys.crypto.library_provider import LibraryProvider
from credsys.crypto.scratch.totp import totp_now
from credsys.services.system import CredSystem, SystemConfig, seed_demo

PW = "a-long-password"
FAST = SystemConfig(key_bits=1024, difficulty=4)  # fast-test sizes only


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client: TestClient, user_id: str, mfa_secret: bytes | None = None) -> str:
    r = client.post("/api/v1/auth/login", json={"user_id": user_id, "password": PW})
    assert r.status_code == 200, r.text
    body = r.json()
    if body["mfa_required"]:
        assert mfa_secret is not None
        r = client.post(
            "/api/v1/auth/mfa/verify", json={"user_id": user_id, "code": totp_now(mfa_secret)}
        )
        assert r.status_code == 200, r.text
        body = r.json()
    return str(body["access_token"])


@pytest.fixture(scope="module")
def env() -> tuple[TestClient, CredSystem]:
    system = CredSystem(LibraryProvider(), FAST)
    client = TestClient(create_app(provider=LibraryProvider(), system=system))
    return client, system


def _secret(system: CredSystem, user_id: str) -> bytes:
    user = system.accounts.get(user_id)
    assert user is not None and user.mfa_secret is not None
    return user.mfa_secret


def test_full_flow_over_api(env: tuple[TestClient, CredSystem]) -> None:
    client, system = env
    # --- Bootstrap admins (out of band, as `credsys serve --seed` does) ----
    for aid in ("admin-1", "admin-2", "admin-3"):
        system.accounts.register(aid, PW, "admin")
    a1 = _login(client, "admin-1", _secret(system, "admin-1"))
    a2 = _login(client, "admin-2", _secret(system, "admin-2"))

    # --- 2-of-3 council onboards ORG-0002 ----------------------------------
    r = client.post("/api/v1/admin/proposals", headers=_auth(a1),
                    json={"kind": "REGISTER_ISSUER", "issuer_id": "ORG-0002", "name": "Test U"})
    assert r.status_code == 200, r.text
    pid = r.json()["proposal_id"]
    assert r.json()["status"] == "PENDING"
    # The proposer cannot count twice.
    r = client.post(f"/api/v1/admin/proposals/{pid}/approve", headers=_auth(a1))
    assert r.status_code == 400
    r = client.post(f"/api/v1/admin/proposals/{pid}/approve", headers=_auth(a2))
    assert r.json()["status"] == "EXECUTED"
    registry = client.get("/api/v1/issuers").json()
    assert registry[0]["issuer_id"] == "ORG-0002"
    assert registry[0]["keys"][0]["key_id"] == "ORG-0002-KEY-01"

    # --- Admin creates staff; holder self-registers ------------------------
    for uid, role in (("mk", "issuer_maker"), ("ck", "issuer_checker")):
        r = client.post("/api/v1/admin/users", headers=_auth(a1),
                        json={"user_id": uid, "password": PW, "role": role,
                              "issuer_id": "ORG-0002"})
        assert r.status_code == 200, r.text
    assert "mfa_secret_hex" in r.json()  # checker enrolled in TOTP
    r = client.post("/api/v1/auth/register",
                    json={"user_id": "hol", "password": PW, "role": "holder"})
    assert r.status_code == 200
    mk = _login(client, "mk")
    ck = _login(client, "ck", _secret(system, "ck"))
    hol = _login(client, "hol")

    # --- Maker drafts + submits; checker approves --------------------------
    r = client.post("/api/v1/certificates", headers=_auth(mk), json={
        "cert_id": "C-1", "issuer_id": "ORG-0002", "holder_id": "hol",
        "claims": {"name": "Hol Der", "degree": "BSc", "grade": "A"}, "valid_from": "2024-01-01",
    })
    assert r.status_code == 200, r.text
    assert client.post("/api/v1/certificates/C-1/submit", headers=_auth(mk)).status_code == 200
    r = client.post("/api/v1/certificates/C-1/approve", headers=_auth(ck))
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "ACTIVE"
    anchored_height = r.json()["anchored_height"]
    assert client.get("/api/v1/certificates/C-1").json()["state"] == "ACTIVE"

    # Wallet received it.
    creds = client.get("/api/v1/wallet/credentials", headers=_auth(hol)).json()
    assert creds[0]["cert_id"] == "C-1" and creds[0]["claims"]["grade"] == "A"

    # --- Verifier session + holder presentation (selective disclosure + PoP)
    sess = client.post("/api/v1/verify/sessions", json={"verifier_id": "Acme"}).json()
    r = client.post("/api/v1/wallet/present", headers=_auth(hol),
                    json={"session_id": sess["session_id"], "cert_id": "C-1",
                          "disclose": ["degree"]})
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["report"]["result"] == "VERIFIED", result
    assert result["disclosed"] == {"degree": "BSc"}  # grade and name stay hidden
    # Same session cannot be answered twice.
    r = client.post("/api/v1/wallet/present", headers=_auth(hol),
                    json={"session_id": sess["session_id"], "cert_id": "C-1", "disclose": []})
    assert r.status_code == 409

    # --- Document check: QR payload + PDF ----------------------------------
    qr = client.get("/api/v1/wallet/credentials/C-1/qr-payload", headers=_auth(hol)).json()
    pdf = client.get("/api/v1/wallet/credentials/C-1/pdf", headers=_auth(hol)).content
    assert pdf.startswith(b"%PDF")
    ok = client.post("/api/v1/verify/document", json={
        "qr_payload": qr["qr_payload"], "pdf_base64": base64.b64encode(pdf).decode()}).json()
    assert ok["result"] == "VERIFIED_NO_HOLDER_BINDING"
    bad = client.post("/api/v1/verify/document", json={
        "qr_payload": qr["qr_payload"],
        "pdf_base64": base64.b64encode(pdf.replace(b"BSc", b"PhD")).decode()}).json()
    assert bad["result"] == "INTEGRITY_FAILED"

    # --- Inclusion proof for the anchoring tx ------------------------------
    events = client.get("/api/v1/certificates/C-1").json()["events"]
    anchor_tx = next(e for e in events if e["type"] == "CERT_ANCHORED")
    proof = client.get(f"/api/v1/ledger/tx/{anchor_tx['tx_id']}/proof").json()
    assert proof["verified"] and proof["final"] and proof["block_height"] == anchored_height

    # --- Revocation: maker requests, maker cannot approve, checker approves -
    r = client.post("/api/v1/certificates/C-1/status-requests", headers=_auth(mk),
                    json={"new_status": "REVOKED", "reason": "issued in error"})
    rid = r.json()["request_id"]
    r = client.post(f"/api/v1/status-requests/{rid}/approve", headers=_auth(mk))
    assert r.status_code == 403
    r = client.post(f"/api/v1/status-requests/{rid}/approve", headers=_auth(ck))
    assert r.json()["status"] == "APPROVED"
    sess2 = client.post("/api/v1/verify/sessions", json={"verifier_id": "Acme"}).json()
    r = client.post("/api/v1/wallet/present", headers=_auth(hol),
                    json={"session_id": sess2["session_id"], "cert_id": "C-1", "disclose": []})
    assert r.json()["report"]["result"] == "REVOKED"

    # --- Key revocation with suspected compromise --------------------------
    for cid in ("C-2", "C-3"):
        client.post("/api/v1/certificates", headers=_auth(mk), json={
            "cert_id": cid, "issuer_id": "ORG-0002", "holder_id": "hol", "claims": {"x": cid}})
        client.post(f"/api/v1/certificates/{cid}/submit", headers=_auth(mk))
    client.post("/api/v1/certificates/C-2/approve", headers=_auth(ck))
    c2_height = client.get("/api/v1/certificates/C-2").json()["anchored_height"]
    r = client.post("/api/v1/admin/proposals", headers=_auth(a1), json={
        "kind": "REVOKE_KEY", "key_id": "ORG-0002-KEY-01", "compromised_since_height": c2_height})
    client.post(f"/api/v1/admin/proposals/{r.json()['proposal_id']}/approve", headers=_auth(a2))
    # No active key left: issuance must stop until a new key is added.
    r = client.post("/api/v1/certificates/C-3/approve", headers=_auth(ck))
    assert r.status_code == 409
    sess3 = client.post("/api/v1/verify/sessions", json={"verifier_id": "Acme"}).json()
    r = client.post("/api/v1/wallet/present", headers=_auth(hol),
                    json={"session_id": sess3["session_id"], "cert_id": "C-2", "disclose": []})
    assert r.json()["report"]["result"] == "NEEDS_REVALIDATION"
    r = client.post("/api/v1/admin/proposals", headers=_auth(a1),
                    json={"kind": "ADD_KEY", "issuer_id": "ORG-0002"})
    client.post(f"/api/v1/admin/proposals/{r.json()['proposal_id']}/approve", headers=_auth(a2))
    r = client.post("/api/v1/certificates/C-3/approve", headers=_auth(ck))
    assert r.status_code == 200 and r.json()["key_id"] == "ORG-0002-KEY-02"

    # --- Audit: every validator replays, witness agrees, signer log intact --
    audit = client.get("/api/v1/audit", headers=_auth(a1)).json()
    assert audit["all_ok"], audit["checks"]

    # --- Tamper lab: an erased revocation is caught only by the witness -----
    status_tx = next(e for e in client.get("/api/v1/certificates/C-1").json()["events"]
                     if e["type"] == "CERT_STATUS_CHANGED")
    steps = client.post("/api/v1/admin/tamper/rewrite", headers=_auth(a1),
                        json={"tx_id": status_tx["tx_id"]}).json()
    assert steps[0]["detected"] is False  # rewritten chain is internally valid...
    assert steps[1]["detected"] is True  # ...but disagrees with the witness log
    steps = client.post("/api/v1/admin/tamper/edit", headers=_auth(a1),
                        json={"height": anchored_height}).json()
    assert all(s["detected"] for s in steps)


def test_presentation_replay_and_wrong_holder_fail(env: tuple[TestClient, CredSystem]) -> None:
    client, system = env
    sess = client.post("/api/v1/verify/sessions", json={"verifier_id": "V"}).json()
    presentation = system.wallets.present(
        "hol", "C-3", [], bytes.fromhex(sess["nonce"]), "V"
    ).to_dict()
    r = client.post(f"/api/v1/verify/sessions/{sess['session_id']}/presentation",
                    json={"presentation": presentation})
    assert r.json()["report"]["result"] == "VERIFIED"
    # Replaying the captured presentation into a fresh session: nonce mismatch.
    sess2 = client.post("/api/v1/verify/sessions", json={"verifier_id": "V"}).json()
    r = client.post(f"/api/v1/verify/sessions/{sess2['session_id']}/presentation",
                    json={"presentation": presentation})
    assert r.json()["report"]["result"] == "POP_FAILED"
    # Someone else's key answering the challenge for hol's credential.
    system.accounts.register("thief", PW, "holder")
    sess3 = client.post("/api/v1/verify/sessions", json={"verifier_id": "V"}).json()
    # The thief copied hol's header + signature, and answers the nonce with a
    # valid signature from their OWN key -- holder_pub binding must reject it.
    stolen = system.wallets.present("hol", "C-3", [], bytes.fromhex(sess3["nonce"]), "V")
    thief_key = system.wallets._wallet("thief").key
    thief_pop = respond_to_challenge(
        LibraryProvider(), thief_key, bytes.fromhex(sess3["nonce"]), "C-3", "V"
    )
    forged = stolen.to_dict()
    forged["holder_public_key"] = {"n": format(thief_key.n, "x"), "e": thief_key.e}
    forged["pop"]["signature"] = thief_pop.signature.hex()
    r = client.post(f"/api/v1/verify/sessions/{sess3['session_id']}/presentation",
                    json={"presentation": forged})
    assert r.json()["report"]["result"] == "POP_FAILED"


def test_ids_flags_login_brute_force(env: tuple[TestClient, CredSystem]) -> None:
    client, system = env
    for _ in range(7):
        client.post("/api/v1/auth/login", json={"user_id": "admin-1", "password": "wrong-pass"})
    assert any(a.rule == "login_brute_force" for a in system.ids.alerts)


def test_ui_walkthrough_on_seeded_system() -> None:
    system = CredSystem(LibraryProvider(), SystemConfig(key_bits=1024, difficulty=4,
                                                       demo_mode=True))
    seed_demo(system)
    ui = TestClient(create_app(provider=LibraryProvider(), system=system))
    for page in ("/ui/", "/ui/verifier", "/ui/ledger", "/ui/issuer", "/ui/holder", "/ui/admin",
                 "/ui/authenticator"):
        assert ui.get(page).status_code == 200, page

    # Holder signs in (no MFA) and sees the seeded credential.
    r = ui.post("/ui/login", data={"user_id": "alice", "password": "demo-pass-123",
                                   "next": "/ui/holder"})
    assert r.status_code == 200 and "ORG-0001-2025-0001" in r.text

    # Checker needs TOTP: password step, then the code.
    r = ui.post("/ui/login", data={"user_id": "checker1", "password": "demo-pass-123"})
    assert "Authenticator code" in r.text
    r = ui.post("/ui/mfa", data={"code": totp_now(_secret(system, "checker1"))})
    assert "Signed in as checker1" in r.text
    ui.post("/ui/login", data={"user_id": "maker1", "password": "demo-pass-123"})

    # Maker drafts for bob, submits; checker approves -- all via forms.
    r = ui.post("/ui/issuer/draft", data={"holder_id": "bob", "cert_id": "UI-1",
                                         "claims": "degree: MSc\ngrade: A"})
    assert "Draft UI-1 created" in r.text
    ui.post("/ui/issuer/UI-1/submit")
    r = ui.post("/ui/issuer/UI-1/approve")
    assert "anchored in block" in r.text, r.text

    # Verifier session; bob presents only `degree`.
    r = ui.post("/ui/verifier/session", data={"verifier_id": "Acme HR",
                                              "requested_claims": "degree"})
    code = r.url.path.rsplit("/", 1)[-1]
    ui.post("/ui/login", data={"user_id": "bob", "password": "demo-pass-123"})
    r = ui.post("/ui/holder/present", data={"session_id": code, "cert_id": "UI-1",
                                            "disclose": ["degree"]})
    assert "Verifier result: VERIFIED" in r.text
    r = ui.get(f"/ui/verifier/session/{code}")
    assert "MSc" in r.text and ">A<" not in r.text

    # Ledger explorer, tx proof page, admin audit page all render with data.
    assert "CERT_ANCHORED" in ui.get("/ui/ledger").text
    r = ui.post("/ui/login", data={"user_id": "admin-1", "password": "demo-pass-123"})
    r = ui.post("/ui/mfa", data={"code": totp_now(_secret(system, "admin-1"))})
    assert "Integrity audit" in r.text and "FAIL" not in r.text
