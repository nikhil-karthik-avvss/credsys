import hashlib
import json
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from credsys.crypto.scratch.md5 import md5
from credsys.crypto.scratch.sha1 import sha1
from credsys.crypto.scratch.sha256 import sha256

VECTORS = json.loads((Path(__file__).resolve().parents[1] / "vectors" / "hashes.json").read_text())

_IMPLS = {"sha1": sha1, "md5": md5, "sha256": sha256}


@pytest.mark.parametrize("algo", ["sha1", "md5", "sha256"])
def test_official_vectors(algo: str) -> None:
    for case in VECTORS[algo]:
        data = (
            bytes.fromhex(case["input_hex"])
            if "input_hex" in case
            else case["input_ascii"].encode()
        )
        assert _IMPLS[algo](data).hexdigest() == case["digest_hex"]


@pytest.mark.slow
@pytest.mark.parametrize("algo", ["sha1", "md5", "sha256"])
def test_million_a_vector(algo: str) -> None:
    data = b"a" * 1_000_000
    assert _IMPLS[algo](data).hexdigest() == hashlib.new(algo, data).hexdigest()


@pytest.mark.parametrize("algo", ["sha1", "md5", "sha256"])
@given(data=st.binary(max_size=500))
def test_differential_vs_hashlib(algo: str, data: bytes) -> None:
    assert _IMPLS[algo](data).hexdigest() == hashlib.new(algo, data).hexdigest()


@pytest.mark.parametrize("algo", ["sha1", "md5", "sha256"])
def test_streaming_update_matches_single_shot(algo: str) -> None:
    data = b"streaming update chunks test payload"
    h = _IMPLS[algo]()
    for i in range(0, len(data), 7):
        h.update(data[i : i + 7])
    assert h.hexdigest() == _IMPLS[algo](data).hexdigest()
