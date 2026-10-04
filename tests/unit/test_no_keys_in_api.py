"""Structural check for brief Section 6.1: the main API process must never
hold private key material -- signing is delegated to the isolated signer
service. This is a static approximation (AST-based), not a runtime proof:
it flags importing the scratch RSA private-key generator/type, or referencing
RSA private-key-only field names, anywhere under src/credsys/api/.
"""

import ast
from pathlib import Path

API_DIR = Path(__file__).resolve().parents[2] / "src" / "credsys" / "api"

FORBIDDEN_IMPORTS = {"generate_keypair", "RSAPrivateKey"}
FORBIDDEN_ATTRS = {"d", "p", "q", "dp", "dq", "qinv", "private_keys"}


def _check_file(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(), filename=str(path))
    violations = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in FORBIDDEN_IMPORTS:
                    violations.append(f"{path}: imports {alias.name}")
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRS:
            violations.append(f"{path}:{node.lineno}: references .{node.attr}")
    return violations


def test_api_package_never_touches_private_key_material() -> None:
    assert API_DIR.is_dir()
    violations: list[str] = []
    for path in API_DIR.rglob("*.py"):
        violations.extend(_check_file(path))
    assert not violations, f"API package appears to touch private key material: {violations}"
