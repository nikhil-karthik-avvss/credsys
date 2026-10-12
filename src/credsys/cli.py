"""Typer CLI (brief Section 7 / Section 15 deliverable checklist).

Scope note: this exposes the crypto/ledger building blocks for demos and
grading convenience (classical ciphers, hash digests, keygen, a toy
mine-a-block command), `serve` to run the API + UI (optionally seeded with
demo data), and `totp` as an authenticator stand-in. The scripted full flow
lives in scripts/demo_seed.py; the interactive one is the UI.
"""

from __future__ import annotations

import time

import typer

from credsys.crypto.provider import get_provider
from credsys.crypto.scratch import classical

app = typer.Typer(help="credsys: tamper-evident verifiable credential system")
crypto_app = typer.Typer(help="Scratch crypto demos (ICS1711 experiments 1-2)")
app.add_typer(crypto_app, name="crypto")


@crypto_app.command("caesar")
def caesar(text: str, shift: int = 3, decrypt: bool = False) -> None:
    fn = classical.caesar_decrypt if decrypt else classical.caesar_encrypt
    typer.echo(fn(text, shift))


@crypto_app.command("caesar-break")
def caesar_break(ciphertext: str) -> None:
    shift = classical.caesar_break_frequency_analysis(ciphertext)
    typer.echo(f"recovered shift: {shift}")
    typer.echo(classical.caesar_decrypt(ciphertext, shift))


@crypto_app.command("playfair")
def playfair(text: str, key: str, decrypt: bool = False) -> None:
    fn = classical.playfair_decrypt if decrypt else classical.playfair_encrypt
    typer.echo(fn(text, key))


@crypto_app.command("railfence")
def railfence(text: str, rails: int = 3, column_major: bool = False, decrypt: bool = False) -> None:
    fn = classical.rail_fence_decrypt if decrypt else classical.rail_fence_encrypt
    typer.echo(fn(text, rails, column_major))


@app.command()
def hash_digest(
    text: str, algo: str = "sha256", crypto: str = typer.Option("library", "--crypto")
) -> None:
    """Digest TEXT with sha1/md5/sha256 under the chosen crypto provider."""
    provider = get_provider(crypto)
    fn = {"sha1": provider.sha1, "md5": provider.md5, "sha256": provider.sha256}.get(algo)
    if fn is None:
        typer.echo(f"unknown algo {algo!r}; expected sha1, md5 or sha256", err=True)
        raise typer.Exit(1)
    typer.echo(fn(text.encode()).hex())


@app.command()
def keygen(bits: int = 2048, crypto: str = typer.Option("library", "--crypto")) -> None:
    """Generate an RSA keypair and print its public modulus/exponent."""
    provider = get_provider(crypto)
    t0 = time.time()
    key = provider.rsa_generate(bits)
    typer.echo(f"generated {bits}-bit RSA key in {time.time() - t0:.2f}s")
    typer.echo(f"n = {key.n}")
    typer.echo(f"e = {key.e}")


@app.command()
def mine_block(difficulty: int = 16, crypto: str = typer.Option("scratch", "--crypto")) -> None:
    """Mine a single demo block at the given PoW difficulty and report timing."""
    from credsys.ledger.block import Block, genesis_block
    from credsys.ledger.pow import mine

    gen = genesis_block()
    block = Block(
        height=1, timestamp=int(time.time()), prev_hash=gen.hash, txs=(), difficulty=difficulty,
        miner_id="cli-demo",
    ).with_merkle_root()
    t0 = time.time()
    mined = mine(block)
    typer.echo(f"mined block at difficulty {difficulty} in {time.time() - t0:.3f}s")
    typer.echo(f"hash = {mined.hash}")
    typer.echo(f"nonce = {mined.nonce}")


@app.command()
def serve(
    host: str = "127.0.0.1",
    port: int = 8000,
    crypto: str = typer.Option("library", "--crypto"),
    seed: bool = typer.Option(False, "--seed/--no-seed", help="Bootstrap demo data on startup."),
    demo: bool = typer.Option(
        False, "--demo/--no-demo", help="Demo mode: seed data + in-browser TOTP authenticator."
    ),
    difficulty: int = typer.Option(8, help="PoW difficulty in leading zero bits."),
    key_bits: int = typer.Option(2048, help="RSA modulus size for every key in the system."),
    access_log: str = typer.Option("", help="Also append IDS access-log JSON lines here."),
) -> None:
    """Run the API + UI with uvicorn."""
    from pathlib import Path

    import uvicorn

    from credsys.api.app import create_app
    from credsys.services.system import DEMO_PASSWORD, CredSystem, SystemConfig, seed_demo

    provider = get_provider(crypto)
    config = SystemConfig(
        key_bits=key_bits, difficulty=difficulty, demo_mode=demo,
        access_log=Path(access_log) if access_log else None,
    )
    system = CredSystem(provider, config)
    if seed or demo:
        typer.echo("Seeding demo data (3 admins, council vote for ORG-0001, staff, holders, "
                   "one issued credential)...")
        t0 = time.time()
        rows = seed_demo(system)
        typer.echo(f"Seeded in {time.time() - t0:.1f}s; ledger height {system.ledger.tip.height}.")
        typer.echo(f"\nDemo accounts (password for all: {DEMO_PASSWORD}):")
        for user_id, role, note in rows:
            typer.echo(f"  {user_id:<10} {role:<15} {note}")
    typer.echo(f"\nOpen http://{host}:{port}/ui/  (API docs: http://{host}:{port}/docs)\n")
    uvicorn.run(create_app(provider=provider, system=system), host=host, port=port)


@app.command()
def totp(secret_hex: str) -> None:
    """Print the current TOTP code for a hex secret (an authenticator app stand-in)."""
    from credsys.crypto.scratch.totp import totp_now

    typer.echo(totp_now(bytes.fromhex(secret_hex)))


if __name__ == "__main__":
    app()
