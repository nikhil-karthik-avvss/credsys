"""AES-128/192/256, from scratch, per FIPS 197.

The S-box is *generated* from GF(2^8) multiplicative inverses plus the FIPS
197 Section 5.1.1 affine transformation -- not pasted from a table -- and a
test asserts the generated box matches the published FIPS 197 Figure 7 S-box.

Block cipher only (single 16-byte block encrypt/decrypt); chaining modes
(CBC, CTR) live in modes.py. Not constant-time (table lookups depend on
secret data); not for production use -- see crypto/scratch package docstring.
"""

from __future__ import annotations

_AES_POLY = 0x11B  # x^8 + x^4 + x^3 + x + 1 (FIPS 197 Section 4.2)


def _gf_mul(a: int, b: int) -> int:
    """Multiplication in GF(2^8) modulo the AES reduction polynomial."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        high_bit = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit:
            a ^= _AES_POLY & 0xFF
        b >>= 1
    return result


def _gf_inverse(a: int) -> int:
    """Multiplicative inverse in GF(2^8) via brute-force search (a=0 -> 0)."""
    if a == 0:
        return 0
    for candidate in range(1, 256):
        if _gf_mul(a, candidate) == 1:
            return candidate
    raise AssertionError("unreachable: GF(2^8)\\{0} is a multiplicative group")


def _affine_transform(b: int) -> int:
    """FIPS 197 Eq. 5.1: s'_i = b_i ^ b_(i+4) ^ b_(i+5) ^ b_(i+6) ^ b_(i+7) ^ c_i,
    c = 0x63, indices mod 8.
    """
    result = 0
    for i in range(8):
        bit = (
            ((b >> i) & 1)
            ^ ((b >> ((i + 4) % 8)) & 1)
            ^ ((b >> ((i + 5) % 8)) & 1)
            ^ ((b >> ((i + 6) % 8)) & 1)
            ^ ((b >> ((i + 7) % 8)) & 1)
            ^ ((0x63 >> i) & 1)
        )
        result |= bit << i
    return result


def _generate_sbox() -> list[int]:
    return [_affine_transform(_gf_inverse(x)) for x in range(256)]


def _generate_inv_sbox(sbox: list[int]) -> list[int]:
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return inv


SBOX = _generate_sbox()
INV_SBOX = _generate_inv_sbox(SBOX)

_RCON = [0x01]
for _i in range(1, 14):
    _RCON.append(_gf_mul(_RCON[-1], 2))

_NK_TO_ROUNDS = {4: 10, 6: 12, 8: 14}


def _sub_word(word: list[int]) -> list[int]:
    return [SBOX[b] for b in word]


def _rot_word(word: list[int]) -> list[int]:
    return word[1:] + word[:1]


def key_expansion(key: bytes) -> list[list[int]]:
    """FIPS 197 Section 5.2. Returns Nb*(Nr+1) 4-byte words."""
    nk = len(key) // 4
    if nk not in _NK_TO_ROUNDS:
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nr = _NK_TO_ROUNDS[nk]
    nb = 4
    w: list[list[int]] = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    for i in range(nk, nb * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = _sub_word(_rot_word(temp))
            temp[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = _sub_word(temp)
        w.append([a ^ b for a, b in zip(w[i - nk], temp, strict=True)])
    return w


def _bytes_to_state(block: bytes) -> list[list[int]]:
    """Column-major 4x4 state array per FIPS 197 Section 3.4."""
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]


def _state_to_bytes(state: list[list[int]]) -> bytes:
    return bytes(state[r][c] for c in range(4) for r in range(4))


def _add_round_key(state: list[list[int]], words: list[list[int]]) -> None:
    for c in range(4):
        for r in range(4):
            state[r][c] ^= words[c][r]


def _sub_bytes(state: list[list[int]], box: list[int]) -> None:
    for r in range(4):
        for c in range(4):
            state[r][c] = box[state[r][c]]


def _shift_rows(state: list[list[int]]) -> None:
    for r in range(1, 4):
        state[r] = state[r][r:] + state[r][:r]


def _inv_shift_rows(state: list[list[int]]) -> None:
    for r in range(1, 4):
        state[r] = state[r][-r:] + state[r][:-r]


def _mix_single_column(col: list[int], matrix: list[list[int]]) -> list[int]:
    return [
        _gf_mul(matrix[r][0], col[0])
        ^ _gf_mul(matrix[r][1], col[1])
        ^ _gf_mul(matrix[r][2], col[2])
        ^ _gf_mul(matrix[r][3], col[3])
        for r in range(4)
    ]


_MIX_MATRIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
_INV_MIX_MATRIX = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]


def _mix_columns(state: list[list[int]], matrix: list[list[int]]) -> None:
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        new_col = _mix_single_column(col, matrix)
        for r in range(4):
            state[r][c] = new_col[r]


def encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    """Encrypt one 16-byte block. `round_keys` is key_expansion(key)'s output."""
    if len(block) != 16:
        raise ValueError("AES block must be exactly 16 bytes")
    nr = len(round_keys) // 4 - 1
    state = _bytes_to_state(block)
    _add_round_key(state, round_keys[0:4])
    for rnd in range(1, nr):
        _sub_bytes(state, SBOX)
        _shift_rows(state)
        _mix_columns(state, _MIX_MATRIX)
        _add_round_key(state, round_keys[4 * rnd : 4 * rnd + 4])
    _sub_bytes(state, SBOX)
    _shift_rows(state)
    _add_round_key(state, round_keys[4 * nr : 4 * nr + 4])
    return _state_to_bytes(state)


def decrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    if len(block) != 16:
        raise ValueError("AES block must be exactly 16 bytes")
    nr = len(round_keys) // 4 - 1
    state = _bytes_to_state(block)
    _add_round_key(state, round_keys[4 * nr : 4 * nr + 4])
    for rnd in range(nr - 1, 0, -1):
        _inv_shift_rows(state)
        _sub_bytes(state, INV_SBOX)
        _add_round_key(state, round_keys[4 * rnd : 4 * rnd + 4])
        _mix_columns(state, _INV_MIX_MATRIX)
    _inv_shift_rows(state)
    _sub_bytes(state, INV_SBOX)
    _add_round_key(state, round_keys[0:4])
    return _state_to_bytes(state)


class AES:
    """AES-128/192/256 single-block cipher (ECB primitive; use modes.py for chaining)."""

    def __init__(self, key: bytes) -> None:
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16 (AES-128), 24 (AES-192) or 32 (AES-256) bytes")
        self._round_keys = key_expansion(key)

    def encrypt_block(self, block: bytes) -> bytes:
        return encrypt_block(block, self._round_keys)

    def decrypt_block(self, block: bytes) -> bytes:
        return decrypt_block(block, self._round_keys)
