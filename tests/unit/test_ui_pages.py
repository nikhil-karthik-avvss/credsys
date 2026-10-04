from fastapi.testclient import TestClient

from credsys.api.app import create_app
from credsys.crypto.scratch_provider import ScratchProvider


def _client() -> TestClient:
    return TestClient(create_app(provider=ScratchProvider()))


def test_all_four_pages_render() -> None:
    client = _client()
    for path in ("/ui/verifier", "/ui/issuer", "/ui/holder", "/ui/admin"):
        r = client.get(path)
        assert r.status_code == 200
        assert "text/html" in r.headers["content-type"]


def test_verifier_lookup_unknown_cert() -> None:
    client = _client()
    r = client.get("/ui/verifier/lookup", params={"cert_id": "does-not-exist"})
    assert r.status_code == 200
    assert "UNKNOWN" in r.text


def test_verifier_lookup_requires_no_auth() -> None:
    # No Authorization header at all -- public page.
    client = _client()
    r = client.get("/ui/verifier")
    assert r.status_code == 200
