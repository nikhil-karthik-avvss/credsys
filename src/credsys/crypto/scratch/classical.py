"""Classical ciphers for ICS1711 experiments 1-2: Caesar, Playfair, Hill, rail fence.

These are pedagogical only and provide no real security; included purely for
syllabus coverage. Operates on uppercase A-Z alphabets (I/J merged for Playfair,
as is conventional).
"""

from __future__ import annotations

from collections import Counter

_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _clean(text: str) -> str:
    return "".join(c for c in text.upper() if c.isalpha())


# --- Caesar ---------------------------------------------------------------


def caesar_encrypt(plaintext: str, shift: int) -> str:
    text = _clean(plaintext)
    return "".join(_ALPHA[(_ALPHA.index(c) + shift) % 26] for c in text)


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    return caesar_encrypt(ciphertext, -shift)


_ENGLISH_FREQ = {
    "E": 12.7, "T": 9.1, "A": 8.2, "O": 7.5, "I": 7.0, "N": 6.7, "S": 6.3,
    "H": 6.1, "R": 6.0, "D": 4.3, "L": 4.0, "C": 2.8, "U": 2.8, "M": 2.4,
    "W": 2.4, "F": 2.2, "G": 2.0, "Y": 2.0, "P": 1.9, "B": 1.5, "V": 1.0,
    "K": 0.8, "J": 0.15, "X": 0.15, "Q": 0.1, "Z": 0.07,
}


def caesar_break_frequency_analysis(ciphertext: str) -> int:
    """Recover the most likely Caesar shift via chi-squared frequency analysis."""
    text = _clean(ciphertext)
    n = len(text)
    if n == 0:
        return 0
    best_shift, best_score = 0, float("inf")
    for shift in range(26):
        candidate = caesar_decrypt(text, shift)
        counts = Counter(candidate)
        score = sum(
            ((counts.get(letter, 0) / n * 100 - expected) ** 2) / expected
            for letter, expected in _ENGLISH_FREQ.items()
        )
        if score < best_score:
            best_score, best_shift = score, shift
    return best_shift


# --- Playfair --------------------------------------------------------------


def _playfair_square(key: str) -> list[str]:
    key = _clean(key).replace("J", "I")
    seen: list[str] = []
    for c in key + _ALPHA.replace("J", ""):
        if c not in seen:
            seen.append(c)
    return seen


def _playfair_digraphs(text: str) -> list[str]:
    text = _clean(text).replace("J", "I")
    digraphs: list[str] = []
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i + 1] if i + 1 < len(text) else "X"
        if a == b:
            digraphs.append(a + "X")
            i += 1
        else:
            digraphs.append(a + b)
            i += 2
    if len(digraphs[-1]) == 1:
        digraphs[-1] += "X"
    return digraphs


def _pos(square: list[str], c: str) -> tuple[int, int]:
    idx = square.index(c)
    return idx // 5, idx % 5


def playfair_encrypt(plaintext: str, key: str) -> str:
    square = _playfair_square(key)
    out = []
    for digraph in _playfair_digraphs(plaintext):
        r1, c1 = _pos(square, digraph[0])
        r2, c2 = _pos(square, digraph[1])
        if r1 == r2:
            out.append(square[r1 * 5 + (c1 + 1) % 5])
            out.append(square[r2 * 5 + (c2 + 1) % 5])
        elif c1 == c2:
            out.append(square[((r1 + 1) % 5) * 5 + c1])
            out.append(square[((r2 + 1) % 5) * 5 + c2])
        else:
            out.append(square[r1 * 5 + c2])
            out.append(square[r2 * 5 + c1])
    return "".join(out)


def playfair_decrypt(ciphertext: str, key: str) -> str:
    square = _playfair_square(key)
    text = _clean(ciphertext)
    out = []
    for i in range(0, len(text), 2):
        a, b = text[i], text[i + 1]
        r1, c1 = _pos(square, a)
        r2, c2 = _pos(square, b)
        if r1 == r2:
            out.append(square[r1 * 5 + (c1 - 1) % 5])
            out.append(square[r2 * 5 + (c2 - 1) % 5])
        elif c1 == c2:
            out.append(square[((r1 - 1) % 5) * 5 + c1])
            out.append(square[((r2 - 1) % 5) * 5 + c2])
        else:
            out.append(square[r1 * 5 + c2])
            out.append(square[r2 * 5 + c1])
    return "".join(out)


# --- Hill cipher (2x2) ------------------------------------------------------

_Matrix2x2 = tuple[tuple[int, int], tuple[int, int]]


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    g, x1, y1 = _egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def _modinv(a: int, m: int) -> int:
    g, x, _ = _egcd(a % m, m)
    if g != 1:
        raise ValueError(f"matrix not invertible mod {m}: det has no inverse")
    return x % m


def hill_encrypt(plaintext: str, key_matrix: _Matrix2x2) -> str:
    text = _clean(plaintext)
    if len(text) % 2 == 1:
        text += "X"
    (a, b), (c, d) = key_matrix
    out = []
    for i in range(0, len(text), 2):
        p1, p2 = _ALPHA.index(text[i]), _ALPHA.index(text[i + 1])
        c1 = (a * p1 + b * p2) % 26
        c2 = (c * p1 + d * p2) % 26
        out.append(_ALPHA[c1])
        out.append(_ALPHA[c2])
    return "".join(out)


def _invert_2x2_mod26(key_matrix: _Matrix2x2) -> _Matrix2x2:
    (a, b), (c, d) = key_matrix
    det = (a * d - b * c) % 26
    det_inv = _modinv(det, 26)
    return (
        ((d * det_inv) % 26, (-b * det_inv) % 26),
        ((-c * det_inv) % 26, (a * det_inv) % 26),
    )


def hill_decrypt(ciphertext: str, key_matrix: _Matrix2x2) -> str:
    inv = _invert_2x2_mod26(key_matrix)
    return hill_encrypt(ciphertext, inv)


# --- Rail fence --------------------------------------------------------------


def _zigzag_rows(n: int, rails: int) -> list[int]:
    pattern = []
    row, direction = 0, 1
    for _ in range(n):
        pattern.append(row)
        if row == 0:
            direction = 1
        elif row == rails - 1:
            direction = -1
        row += direction
    return pattern


def _fence_rows(text: str, rails: int) -> list[list[str]]:
    row_pattern = _zigzag_rows(len(text), rails)
    fence: list[list[str]] = [[] for _ in range(rails)]
    for c, r in zip(text, row_pattern, strict=True):
        fence[r].append(c)
    return fence


def rail_fence_encrypt(plaintext: str, rails: int, column_major: bool = False) -> str:
    """Row-major: classic rail fence, read rail-by-rail (top to bottom).
    Column-major: same zigzag row assignment, but the per-row runs are read
    left-packed column-by-column (row0[0], row1[0], row2[0], row0[1], ...) --
    a distinct permutation from the row-major reading.
    """
    text = _clean(plaintext)
    if rails < 2 or len(text) < 2:
        return text
    fence = _fence_rows(text, rails)
    if not column_major:
        return "".join("".join(r) for r in fence)
    max_len = max(len(r) for r in fence)
    return "".join(
        fence[r][col] for col in range(max_len) for r in range(rails) if col < len(fence[r])
    )


def rail_fence_decrypt(ciphertext: str, rails: int, column_major: bool = False) -> str:
    text = _clean(ciphertext)
    n = len(text)
    if rails < 2 or n < 2:
        return text
    row_pattern = _zigzag_rows(n, rails)
    counts = Counter(row_pattern)

    if not column_major:
        slots: dict[int, list[str]] = {}
        pos = 0
        for r in range(rails):
            slots[r] = list(text[pos : pos + counts[r]])
            pos += counts[r]
    else:
        max_len = max(counts.values())
        slots = {r: [] for r in range(rails)}
        pos = 0
        for col in range(max_len):
            for r in range(rails):
                if col < counts[r]:
                    slots[r].append(text[pos])
                    pos += 1

    cursors = dict.fromkeys(range(rails), 0)
    out = []
    for r in row_pattern:
        out.append(slots[r][cursors[r]])
        cursors[r] += 1
    return "".join(out)
