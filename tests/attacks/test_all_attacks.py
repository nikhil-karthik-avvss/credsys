"""Runs every attacks/NN_*.py script's run() function and asserts detection
(brief Section 9 gate: 'All Section 9 attacks are detected'). Modules are
loaded by file path since their filenames start with digits (not valid
Python identifiers for a normal `import` statement).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

ATTACKS_DIR = Path(__file__).resolve().parents[2] / "attacks"


def _load(module_filename: str) -> ModuleType:
    path = ATTACKS_DIR / module_filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ATTACK_MODULES = [
    "01_forgery.py",
    "02_document_tampering.py",
    "03_database_tampering.py",
    "04_ledger_rewrite_single_block.py",
    "05_full_chain_rewrite_colluding_operator.py",
    "06_replay.py",
    "07_stolen_certificate.py",
    "08_key_compromise_backdating.py",
    "09_privacy_brute_force_claim.py",
    "10_hash_weakness_birthday.py",
    "11_textbook_rsa_malleability.py",
    "12_dh_mitm.py",
    "13_unauthorized_actions.py",
    "14_brute_force_enumeration.py",
]


@pytest.mark.parametrize("filename", ATTACK_MODULES)
def test_attack_is_detected(filename: str) -> None:
    module = _load(filename)
    result = module.run()
    assert result.detected, f"{result.name}: expected={result.expected!r} actual={result.actual!r}"
