# ICS1711 Syllabus Mapping

Every experiment maps to a from-scratch implementation file, a demo command,
and a test file -- all under the `crypto/scratch/` isolation rule (brief
Section 1) except where noted.

| # | Experiment | File | Demo command | Test |
|---|---|---|---|---|
| 1-2 | Classical ciphers (Caesar, Playfair, Hill, rail fence) | `crypto/scratch/classical.py` | `credsys crypto caesar "HELLO" --shift 3`, `credsys crypto playfair "HELLO" KEY`, `credsys crypto railfence "HELLO" --rails 3` | `tests/unit/test_classical.py` |
| 3 | DES | `crypto/scratch/des.py` | `python -c "from credsys.crypto.scratch.des import DES; print(DES(bytes.fromhex('133457799BBCDFF1')).encrypt_block(bytes.fromhex('0123456789ABCDEF')).hex())"` | `tests/unit/test_des.py` (NIST vector + differential vs `cryptography`) |
| 4 | AES | `crypto/scratch/aes.py` (+ envelope encryption in `storage/envelope.py`) | `credsys hash-digest` uses the same provider path; `python -m pytest tests/unit/test_aes.py -v` shows the FIPS 197 vectors | `tests/unit/test_aes.py`, `tests/unit/test_envelope.py` |
| 5 | RSA | `crypto/scratch/rsa.py`, `pss.py`, `oaep.py` | `credsys keygen --bits 2048 --crypto scratch` | `tests/unit/test_rsa_pss_oaep.py` (cross-verified against `cryptography` in both directions) |
| 6 | Diffie-Hellman | `crypto/scratch/dh.py` (+ authenticated sharing in `dh_authenticated.py`) | `attacks/12_dh_mitm.py` demonstrates both the unauthenticated MITM and the signed-transcript fix | `tests/unit/test_dh.py` |
| 7 | SHA-1 | `crypto/scratch/sha1.py` | `credsys hash-digest "text" --algo sha1 --crypto scratch` | `tests/unit/test_scratch_hashes.py` |
| 8 | MD5 | `crypto/scratch/md5.py` | `credsys hash-digest "text" --algo md5 --crypto scratch`; `attacks/10_hash_weakness_birthday.py` shows the birthday-collision mechanism on a truncated digest | `tests/unit/test_scratch_hashes.py` |
| 9 | Digital signature standard | `crypto/scratch/pss.py` + certificate signing in `credential/issuance.py` | `credsys demo` flow signs a `CredentialHeader` with RSA-PSS | `tests/unit/test_rsa_pss_oaep.py`, `tests/unit/test_issuance_and_domain_tags.py` |
| 10 | Intrusion Detection System | `ids/snort/local.rules`, `ids/pyids.py` | `credsys serve` + `snort -c ids/snort/local.rules -i lo -A alert_fast` (or run `attacks/14_brute_force_enumeration.py` for the no-Snort fallback) | `tests/unit/test_pyids.py`, `tests/attacks/test_all_attacks.py::test_attack_is_detected[14_brute_force_enumeration.py]` |
| 11 | Blockchain / PoW | `ledger/block.py`, `pow.py`, `chain.py`, `network.py`, `checkpoint.py`, `witness.py` | `credsys mine-block --difficulty 16` | `tests/unit/test_ledger_chain.py`, `test_ledger_pow_inclusion.py`, `test_network.py`, `test_checkpoint.py`, `test_witness.py` |
| 12 | Mini project | The whole system: credential model + commitments + ledger + signer + auth + API + UI + IDS + attack demos | `scripts/run_demo.sh` | `tests/integration/test_full_flow.py` |
