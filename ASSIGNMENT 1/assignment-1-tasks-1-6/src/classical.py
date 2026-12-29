"""Task 4: five classical ciphers (A-Z, mod 26)."""
import string

A = string.ascii_uppercase


def clean(text):
    return "".join(c for c in text.upper() if c in A)


def caesar(text, k, decrypt=False):
    k = -k if decrypt else k
    return "".join(A[(A.index(c) + k) % 26] for c in text)


def mono(text, key, decrypt=False):
    """key: a permutation of A-Z; plain A maps to key[0]."""
    src, dst = (key, A) if decrypt else (A, key)
    return text.translate(str.maketrans(src, dst))


def keyword_alphabet(word):
    return "".join(dict.fromkeys(clean(word) + A))


def vigenere(text, key, decrypt=False):
    sign = -1 if decrypt else 1
    return "".join(A[(A.index(c) + sign * A.index(key[i % len(key)])) % 26]
                   for i, c in enumerate(text))


def column_order(key):
    return sorted(range(len(key)), key=lambda i: (key[i], i))


def columnar_encrypt(text, order):
    n = len(order)
    return "".join(text[c::n] for c in order)


def columnar_decrypt(cipher, order):
    n, length = len(order), len(cipher)
    out, pos = [""] * length, 0
    for c in order:
        size = len(range(c, length, n))
        out[c::n] = cipher[pos:pos + size]
        pos += size
    return "".join(out)
