"""Ciphertext-only and crib attacks on the schemes in ciphers.py."""
import math, random, itertools
from collections import Counter
from functools import reduce
from pathlib import Path
from ciphers import A, clean, caesar, mono, vigenere, columnar_dec

FREQ = [8.17,1.49,2.78,4.25,12.7,2.23,2.02,6.09,6.97,.15,.77,4.03,2.41,6.75,7.51,1.93,.1,5.99,6.33,9.06,2.76,.98,2.36,.15,1.97,.07]
REF = clean((Path(__file__).parent.parent / "data" / "reference.txt").read_text())
TRI = Counter(REF[i:i + 3] for i in range(len(REF) - 2))
TOTAL = sum(TRI.values())
LOG = {k: math.log10(v / TOTAL) for k, v in TRI.items()}
FLOOR = math.log10(0.01 / TOTAL)

def score(t):
    return sum(LOG.get(t[i:i + 3], FLOOR) for i in range(len(t) - 2))

def chi2(t):
    n, c = len(t), Counter(t)
    return sum((c[A[i]] - n * f / 100) ** 2 / (n * f / 100) for i, f in enumerate(FREQ))

def ic(t):
    n = len(t)
    return sum(v * (v - 1) for v in Counter(t).values()) / (n * (n - 1))

def break_caesar(c):
    return min(range(26), key=lambda k: chi2(caesar(c, k, True)))

def kasiski(c, size=3):
    seen, dist = {}, []
    for i in range(len(c) - size + 1):
        g = c[i:i + size]
        if g in seen:
            dist.append(i - seen[g])
        seen[g] = i
    votes = Counter(f for d in dist for f in range(3, 13) if d % f == 0)
    return votes.most_common(4)

def break_vigenere(c, maxlen=12):
    avg = {m: sum(ic(c[i::m]) for i in range(m)) / m for m in range(1, maxlen + 1)}
    best = max(avg.values())
    m = min(m for m in avg if avg[m] > 0.92 * best)
    key = "".join(A[break_caesar(c[i::m])] for i in range(m))
    return m, key, avg

def crib_vigenere(c, crib):
    return "".join(A[(A.index(x) - A.index(p)) % 26] for x, p in zip(c, crib))

def break_mono(c, restarts=12, seed=1):
    rng = random.Random(seed)
    by_freq = [x for x, _ in Counter(c).most_common()]
    by_freq += [x for x in A if x not in by_freq]
    start = dict(zip(by_freq, sorted(A, key=lambda x: -FREQ[A.index(x)])))
    best_all, best_key = -1e18, None
    for r in range(restarts):
        dkey = [start[x] for x in A]            # dkey[i] = plaintext of cipher letter i
        if r:
            for _ in range(6):
                i, j = rng.sample(range(26), 2)
                dkey[i], dkey[j] = dkey[j], dkey[i]
        best = score(c.translate(str.maketrans(A, "".join(dkey))))
        improved = True
        while improved:
            improved = False
            for i, j in itertools.combinations(range(26), 2):
                dkey[i], dkey[j] = dkey[j], dkey[i]
                s = score(c.translate(str.maketrans(A, "".join(dkey))))
                if s > best + 1e-9:
                    best, improved = s, True
                else:
                    dkey[i], dkey[j] = dkey[j], dkey[i]
        if best > best_all:
            best_all, best_key = best, "".join(dkey)
    return c.translate(str.maketrans(A, best_key))

def break_columnar(c, maxw=8):
    best = (-1e18, None, None)
    for w in range(2, maxw + 1):
        for p in itertools.permutations(range(w)):
            key = "".join(A[i] for i in p)
            pt = columnar_dec(c, key)
            s = score(pt)
            if s > best[0]:
                best = (s, key, pt)
    return best[1], best[2]
