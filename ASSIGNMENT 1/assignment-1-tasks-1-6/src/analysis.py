"""Task 6: cryptanalysis of the classical ciphers."""
import collections
import json
import math
import os
import random
from functools import reduce
from itertools import permutations, product
from math import gcd

from .classical import A, caesar, columnar_decrypt, mono, vigenere
from .hill import det

FREQ = [8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41,
        6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07]

with open(os.path.join(os.path.dirname(__file__), "..", "data", "quadgrams.json")) as fh:
    _counts = json.load(fh)
_total = sum(_counts.values())
QUAD = {q: math.log10(n / _total) for q, n in _counts.items()}
FLOOR = math.log10(0.01 / _total)


def fitness(text):
    """Higher means more English-like (quadgram log-likelihood)."""
    return sum(QUAD.get(text[i:i + 4], FLOOR) for i in range(len(text) - 3))


def chi_square(text):
    n, c = len(text), collections.Counter(text)
    return sum((c[A[i]] - n * f / 100) ** 2 / (n * f / 100) for i, f in enumerate(FREQ))


def ioc(text):
    n = len(text)
    return sum(v * (v - 1) for v in collections.Counter(text).values()) / (n * (n - 1))


def break_caesar(cipher):
    return min(range(26), key=lambda k: chi_square(caesar(cipher, k, True)))


def kasiski(cipher, size=3):
    """Return (repeat distances, count of distances divisible by 2..12)."""
    seen, dist = {}, []
    for i in range(len(cipher) - size + 1):
        g = cipher[i:i + size]
        if g in seen:
            dist.append(i - seen[g])
        seen[g] = i
    return dist, {f: sum(d % f == 0 for d in dist) for f in range(2, 13)}


def period_ioc(cipher, m):
    return sum(ioc(cipher[i::m]) for i in range(m)) / m


def break_vigenere(cipher, max_len=12):
    vals = {m: period_ioc(cipher, m) for m in range(1, max_len + 1)}
    best = max(vals.values())
    m = min(k for k, v in vals.items() if v >= 0.92 * best)   # smallest strong period
    return "".join(A[break_caesar(cipher[i::m])] for i in range(m))


def break_columnar(cipher, max_cols=7):
    orders = (p for n in range(2, max_cols + 1) for p in permutations(range(n)))
    return max(orders, key=lambda o: fitness(columnar_decrypt(cipher, o)))


def break_mono(cipher, restarts=12, seed=1):
    """Frequency-ordered start, then swap letters while fitness improves."""
    rng = random.Random(seed)
    order = "".join(sorted(A, key=lambda c: -cipher.count(c)))
    eng = "".join(sorted(A, key=lambda c: -FREQ[A.index(c)]))
    table = dict(zip(eng, order))
    start = "".join(table[c] for c in A)
    best_key, best = start, -math.inf
    for r in range(restarts):
        key = list(start)
        if r:
            for _ in range(r % 6 * 2 + 1):
                i, j = rng.sample(range(26), 2)
                key[i], key[j] = key[j], key[i]
        score, improved = fitness(mono(cipher, "".join(key), True)), True
        while improved:
            improved = False
            for i in range(26):
                for j in range(i + 1, 26):
                    key[i], key[j] = key[j], key[i]
                    s = fitness(mono(cipher, "".join(key), True))
                    if s > score:
                        score, improved = s, True
                    else:
                        key[i], key[j] = key[j], key[i]
        if score > best:
            best, best_key = score, "".join(key)
    return best_key


def break_hill(cipher, n, keep=8):
    """Ciphertext-only: each row of K^-1 can be searched on its own (26^n tries)."""
    cut = cipher[:len(cipher) - len(cipher) % n]
    blks = [[A.index(c) for c in cut[i:i + n]] for i in range(0, len(cut), n)]

    def apply(row):
        return "".join(A[sum(r * x for r, x in zip(row, b)) % 26] for b in blks)

    # an invertible matrix needs every row to have a unit modulo 26
    rows = [r for r in product(range(26), repeat=n) if gcd(gcd(*r), 26) == 1]
    top = sorted(rows, key=lambda r: chi_square(apply(r)))[:keep]
    streams = {r: apply(r) for r in top}
    best = max((p for p in permutations(top, n) if gcd(det([list(r) for r in p]), 26) == 1),
               key=lambda p: fitness("".join(map("".join, zip(*(streams[r] for r in p))))),
               default=None)
    return [list(r) for r in best] if best else None
