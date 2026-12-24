"""Classical ciphers and their key spaces (educational use only)."""
import math, string
A = string.ascii_uppercase

def clean(t):
    return "".join(c for c in t.upper() if c in A)

def caesar(t, k, dec=False):
    k = -k if dec else k
    return "".join(A[(A.index(c) + k) % 26] for c in t)

def mono(t, key, dec=False):
    src, dst = (key, A) if dec else (A, key)
    return t.translate(str.maketrans(src, dst))

def vigenere(t, key, dec=False):
    s = -1 if dec else 1
    return "".join(A[(A.index(c) + s * A.index(key[i % len(key)])) % 26] for i, c in enumerate(t))

def _order(key):
    return sorted(range(len(key)), key=lambda i: (key[i], i))

def columnar(t, key):
    return "".join(t[i::len(key)] for i in _order(key))

def columnar_dec(c, key):
    n, w = len(c), len(key)
    out, p = [""] * n, 0
    for i in _order(key):
        size = len(range(i, n, w))
        out[i::w] = c[p:p + size]
        p += size
    return "".join(out)

def key_spaces(m=8):
    sizes = {"Caesar": 26, "Monoalphabetic": math.factorial(26),
             f"Vigenere (length {m})": 26 ** m, f"Columnar (width {m})": math.factorial(m)}
    return {k: (v, math.log2(v)) for k, v in sizes.items()}
