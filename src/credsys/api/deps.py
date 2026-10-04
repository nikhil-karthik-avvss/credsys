"""FastAPI dependencies for authentication/authorization (brief Section 7).
Deny by default: `require_role` is the only way a route is allowed to run for
anyone other than the `PUBLIC` sentinel role, and every route in `app.py`
passes one or the other explicitly -- a test enumerates all routes and fails
if any lacks this dependency (tests/unit/test_api_rbac.py).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from credsys.auth.rbac import Role
from credsys.auth.tokens import AccessTokenClaims, verify_access_token
from credsys.crypto.provider import CryptoProvider

PUBLIC = frozenset[Role]()  # explicit marker: route is intentionally open to anyone


def get_provider(request: Request) -> CryptoProvider:
    return request.app.state.provider  # type: ignore[no-any-return]


def get_hmac_key(request: Request) -> bytes:
    return request.app.state.token_hmac_key  # type: ignore[no-any-return]


def get_current_claims(request: Request) -> AccessTokenClaims | None:
    auth_header = request.headers.get("authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    token = auth_header.removeprefix("Bearer ")
    provider = get_provider(request)
    hmac_key = get_hmac_key(request)
    return verify_access_token(provider, hmac_key, token)


def require_role(*allowed: Role) -> Callable[..., AccessTokenClaims]:
    """Dependency factory: the caller's access token must carry one of
    `allowed` roles. Use `require_role()` with no args only via the `PUBLIC`
    sentinel check in app.py's own bookkeeping, never to silently allow
    everyone through a real dependency (routes meant to be public call
    `Depends(allow_public)` instead, so the exemption is visible at the route).
    """
    allowed_set = frozenset(allowed)

    def _dependency(
        claims: Annotated[AccessTokenClaims | None, Depends(get_current_claims)],
    ) -> AccessTokenClaims:
        if claims is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing or invalid access token")
        if claims.role not in {r.value for r in allowed_set}:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "role not permitted for this action")
        return claims

    return _dependency


def allow_public(
    claims: Annotated[AccessTokenClaims | None, Depends(get_current_claims)],
) -> AccessTokenClaims | None:
    """Explicit no-op dependency marking a route as intentionally public (brief:
    public verify endpoints need no login). Still resolves claims if a token
    IS present, so a route can optionally personalize for logged-in callers.
    """
    return claims
