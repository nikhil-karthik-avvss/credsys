#!/usr/bin/env python3
"""Generate demo RSA keypairs (admins + an issuer) and print them as JSON.

This is a DEMO-ONLY convenience script: it prints private key material to
stdout. Never use its output for anything but local experimentation, and
never commit its output to version control (see .gitignore: keys/, *.pem).

Usage: python scripts/gen_keys.py [--bits 2048] [--crypto library|scratch]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from credsys.crypto.provider import get_provider  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bits", type=int, default=2048)
    parser.add_argument("--crypto", choices=["library", "scratch"], default="library")
    parser.add_argument(
        "--admins", type=int, default=3, help="number of admin keys to generate (brief: k-of-n)"
    )
    args = parser.parse_args()

    provider = get_provider(args.crypto)
    result: dict[str, object] = {"admins": {}, "issuer": None}

    for i in range(1, args.admins + 1):
        key = provider.rsa_generate(args.bits)
        result["admins"][f"admin-{i}"] = {"n": key.n, "e": key.e, "d": key.d}

    issuer_key = provider.rsa_generate(args.bits)
    result["issuer"] = {
        "key_id": "ORG-0001-KEY-01", "n": issuer_key.n, "e": issuer_key.e, "d": issuer_key.d,
    }

    print(json.dumps(result, indent=2))
    print(
        "\n# WARNING: the above contains private key material (d). "
        "Demo use only -- do not commit or deploy with these keys.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
