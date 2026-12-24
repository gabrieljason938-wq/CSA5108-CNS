"""Schemes under test: Caesar, Vigenere, Hill (classical) and AES-256-GCM, RSA-OAEP hybrid (modern).

Caesar/Vigenere shift A-Z and a-z only; digits, spaces and punctuation pass through unchanged.
Hill works on UTF-8 bytes modulo 256 (3x3 key) with PKCS#7 padding, so any text round-trips.
The classical schemes are for study only and are NOT secure.
"""
import math
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _is_letter(c):
    return c.isascii() and c.isalpha()


def _shift(c, k):
    base = 65 if c.isupper() else 97
    return chr((ord(c) - base + k) % 26 + base)


def caesar_encrypt(text, k):
    return "".join(_shift(c, k) if _is_letter(c) else c for c in text)


def caesar_decrypt(text, k):
    return caesar_encrypt(text, -k)


def vigenere_encrypt(text, key, sign=1):
    if not key or not all(_is_letter(c) for c in key):
        raise ValueError("Vigenere key must be letters A-Z")
    shifts = [ord(c) - 65 for c in key.upper()]
    out, i = [], 0
    for c in text:
        if _is_letter(c):
            out.append(_shift(c, sign * shifts[i % len(shifts)]))
            i += 1
        else:
            out.append(c)
    return "".join(out)


def vigenere_decrypt(text, key):
    return vigenere_encrypt(text, key, -1)


HILL_KEY = [[6, 24, 1], [13, 16, 10], [20, 17, 15]]


def det3(m):
    (a, b, c), (d, e, f), (g, h, i) = m
    return a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)


def hill_inverse_key(k):
    """Inverse of a 3x3 matrix mod 256; exists only when the determinant is odd."""
    d = det3(k)
    if math.gcd(d % 256, 256) != 1:
        raise ValueError("Key matrix is not invertible mod 256")
    inv_d = pow(d % 256, -1, 256)
    adj = [[k[(j + 1) % 3][(i + 1) % 3] * k[(j + 2) % 3][(i + 2) % 3]
            - k[(j + 1) % 3][(i + 2) % 3] * k[(j + 2) % 3][(i + 1) % 3]
            for j in range(3)] for i in range(3)]
    return [[(inv_d * v) % 256 for v in row] for row in adj]


def _hill_apply(data, k):
    out = bytearray()
    for i in range(0, len(data), 3):
        block = data[i:i + 3]
        out.extend(sum(k[r][c] * block[c] for c in range(3)) % 256 for r in range(3))
    return bytes(out)


def hill_encrypt(text, k=HILL_KEY):
    hill_inverse_key(k)  # reject unusable keys before encrypting
    data = text.encode("utf-8")
    pad = 3 - len(data) % 3
    return _hill_apply(data + bytes([pad]) * pad, k)


def hill_decrypt(blob, k=HILL_KEY):
    if not blob or len(blob) % 3:
        raise ValueError("Invalid Hill ciphertext length")
    data = _hill_apply(blob, hill_inverse_key(k))
    pad = data[-1]
    if pad not in (1, 2, 3) or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("Bad padding (wrong key or corrupted data)")
    return data[:-pad].decode("utf-8")


def aes_new_key():
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(text, key):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, text.encode("utf-8"), None)


def aes_decrypt(blob, key):
    return AESGCM(key).decrypt(blob[:12], blob[12:], None).decode("utf-8")


def rsa_new_keypair():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def hybrid_encrypt(text, public_key):
    """RSA-OAEP wraps a fresh AES key; AES-GCM encrypts the data."""
    key = aes_new_key()
    return public_key.encrypt(key, _oaep()) + aes_encrypt(text, key)


def hybrid_decrypt(blob, private_key):
    n = private_key.key_size // 8
    return aes_decrypt(blob[n:], private_key.decrypt(blob[:n], _oaep()))
