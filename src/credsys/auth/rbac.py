"""RBAC roles (brief Section 7). Deny by default: every API route must
declare its required role(s) explicitly via `require_role` (api/deps.py wires
this into FastAPI as a dependency) -- a route with no declared role is a bug,
caught by a test that enumerates all routes (tests/unit/test_api_rbac.py).
"""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    ISSUER_MAKER = "issuer_maker"
    ISSUER_CHECKER = "issuer_checker"
    HOLDER = "holder"
    VERIFIER = "verifier"
    ADMIN = "admin"
    AUDITOR = "auditor"


class AuthorizationError(PermissionError):
    pass


def check_role(actual_role: str, allowed_roles: frozenset[Role]) -> None:
    if actual_role not in {r.value for r in allowed_roles}:
        allowed = sorted(r.value for r in allowed_roles)
        raise AuthorizationError(f"role {actual_role!r} not permitted; requires one of {allowed}")
