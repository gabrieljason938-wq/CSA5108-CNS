"""Attacks on the classical schemes."""
from collections import Counter

from .ciphers import caesar_decrypt, det3, hill_inverse_key, vigenere_decrypt

ENGLISH = [8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025, 2.406,
           6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074]


def _letters(text):
    return [ord(c) - 65 for c in text.upper() if "A" <= c <= "Z"]


def chi_square(nums, shift=0):
    n = len(nums)
    if not n:
        return float("inf")
    counts = Counter((x - shift) % 26 for x in nums)
    return sum((counts[i] - n * f / 100) ** 2 / (n * f / 100) for i, f in enumerate(ENGLISH))


def break_caesar(cipher):
    nums = _letters(cipher)
    k = min(range(26), key=lambda s: chi_square(nums, s))
    return k, caesar_decrypt(cipher, k)


def index_of_coincidence(nums):
    n = len(nums)
    if n < 2:
        return 0.0
    return sum(v * (v - 1) for v in Counter(nums).values()) / (n * (n - 1))


def break_vigenere(cipher, max_len=16):
    """Key length from the index of coincidence, then chi-square per column."""
    nums = _letters(cipher)
    lengths = range(1, min(max_len, max(1, len(nums) // 2)) + 1)
    ioc = {m: sum(index_of_coincidence(nums[i::m]) for i in range(m)) / m for m in lengths}
    best = max(ioc.values())
    m = next(m for m in lengths if ioc[m] >= 0.92 * best)  # smallest near-best avoids multiples
    key = "".join(chr(65 + min(range(26), key=lambda s: chi_square(nums[i::m], s))) for i in range(m))
    return key, vigenere_decrypt(cipher, key)


def break_hill_known_plaintext(plain, cipher):
    """Recover the 3x3 key from known plaintext/ciphertext bytes.

    Finds three plaintext blocks whose matrix has an odd determinant: K = C * P^-1 (mod 256).
    """
    n = min(len(plain), len(cipher)) // 3
    basis = []  # indices of blocks that are linearly independent mod 2
    pivots = {}
    for i in range(n):
        v = sum((plain[3 * i + j] & 1) << j for j in range(3))
        while v:
            h = v.bit_length() - 1
            if h not in pivots:
                pivots[h] = v
                basis.append(i)
                break
            v ^= pivots[h]
        if len(basis) == 3:
            break
    if len(basis) < 3:
        raise ValueError("Not enough independent known plaintext")
    p = [[plain[3 * b + r] for b in basis] for r in range(3)]
    c = [[cipher[3 * b + r] for b in basis] for r in range(3)]
    assert det3(p) % 2
    p_inv = hill_inverse_key(p)
    return [[sum(c[r][t] * p_inv[t][j] for t in range(3)) % 256 for j in range(3)] for r in range(3)]
