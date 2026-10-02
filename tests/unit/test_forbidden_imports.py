"""Enforces the crypto isolation rule (brief Section 1): nothing under
`src/credsys/crypto/scratch/` may import hashlib, hmac, cryptography, Crypto,
or ssl. Only os.urandom and stdlib arithmetic are allowed for entropy/math.
"""

import ast
from pathlib import Path

FORBIDDEN_MODULES = {"hashlib", "hmac", "cryptography", "Crypto", "ssl", "secrets"}

SCRATCH_DIR = Path(__file__).resolve().parents[2] / "src" / "credsys" / "crypto" / "scratch"


def _imported_root_modules(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def test_scratch_dir_exists() -> None:
    assert SCRATCH_DIR.is_dir(), f"expected scratch crypto dir at {SCRATCH_DIR}"


def test_no_forbidden_imports_in_scratch_crypto() -> None:
    violations: dict[str, set[str]] = {}
    py_files = list(SCRATCH_DIR.rglob("*.py"))
    assert py_files, "no python files found under crypto/scratch/"
    for path in py_files:
        tree = ast.parse(path.read_text(), filename=str(path))
        imported = _imported_root_modules(tree) & FORBIDDEN_MODULES
        if imported:
            violations[str(path)] = imported
    assert not violations, f"forbidden imports found in scratch crypto: {violations}"
