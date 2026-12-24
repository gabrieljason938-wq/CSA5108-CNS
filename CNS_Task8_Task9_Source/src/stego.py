"""Encrypt-then-embed LSB steganography for 8-bit or 16-bit greyscale medical images.

Payload layout: 4-byte length | 16-byte salt | 12-byte nonce | AES-256-GCM ciphertext+tag
Bit positions are a password-seeded pseudo-random permutation of the eligible pixels.
"""
import hashlib
import os

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OVERHEAD = 4 + 16 + 12 + 16


def _kdf(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


def _positions(shape_size, password, mask):
    seed = int.from_bytes(_kdf(password, b"stego-positions-v1"), "big")
    idx = np.arange(shape_size) if mask is None else np.flatnonzero(mask.ravel())
    return np.random.Generator(np.random.PCG64(seed)).permutation(idx)


def capacity_bytes(image, mask=None):
    usable = image.size if mask is None else int(mask.sum())
    return max(0, usable // 8 - OVERHEAD)


def embed(image, message, password, mask=None):
    """Return a stego copy. `mask` (True = may modify) can protect a region of interest.

    The same mask must be supplied to extract().
    """
    data = message.encode("utf-8")
    if len(data) > capacity_bytes(image, mask):
        raise ValueError(f"Message is {len(data)} bytes; capacity is {capacity_bytes(image, mask)}")
    salt, nonce = os.urandom(16), os.urandom(12)
    body = salt + nonce + AESGCM(_kdf(password, salt)).encrypt(nonce, data, None)
    payload = len(body).to_bytes(4, "big") + body
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))
    pos = _positions(image.size, password, mask)[:bits.size]
    flat = image.ravel().copy()
    flat[pos] = (flat[pos] >> 1 << 1) | bits.astype(image.dtype)
    return flat.reshape(image.shape)


def extract(stego, password, mask=None):
    """Recover the message; raises if the password is wrong or the payload was altered."""
    pos = _positions(stego.size, password, mask)
    flat = stego.ravel()

    def read(start, count):
        return np.packbits((flat[pos[start * 8:(start + count) * 8]] & 1).astype(np.uint8)).tobytes()

    length = int.from_bytes(read(0, 4), "big")
    if not 44 <= length <= pos.size // 8 - 4:
        raise ValueError("No valid payload (wrong password or damaged image)")
    body = read(4, length)
    return AESGCM(_kdf(password, body[:16])).decrypt(body[16:28], body[28:], None).decode("utf-8")
