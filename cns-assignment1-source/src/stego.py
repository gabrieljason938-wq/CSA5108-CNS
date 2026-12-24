"""LSB image steganography, word-spacing text steganography and measurements."""
import io, re
import numpy as np
from PIL import Image

def to_bits(msg):
    data = len(msg).to_bytes(2, "big") + msg.encode()
    return np.unpackbits(np.frombuffer(data, np.uint8))

def from_bits(bits):
    n = int.from_bytes(np.packbits(bits[:16]).tobytes(), "big")
    return np.packbits(bits[16:16 + 8*n]).tobytes().decode(errors="replace")

def embed(img, msg):
    bits, flat = to_bits(msg), img.ravel().copy()
    assert bits.size <= flat.size, "message too long"
    flat[:bits.size] = (flat[:bits.size] & 0xFE) | bits
    return flat.reshape(img.shape)

def extract(img):
    return from_bits(img.ravel() & 1)

def psnr(a, b):
    mse = np.mean((a.astype(float) - b.astype(float)) ** 2)
    return float("inf") if mse == 0 else float(10*np.log10(255**2/mse))

def chi_square_p(img, count=None):
    """Westfeld pairs-of-values test. p near 1 suggests LSB embedding."""
    from math import erfc, sqrt
    h = np.bincount(img.ravel()[:count], minlength=256).astype(float)
    exp = (h[0::2] + h[1::2]) / 2
    m = exp > 4
    x = float((((h[0::2] - exp) ** 2)[m] / exp[m]).sum())
    k = int(m.sum()) - 1
    z = ((x/k) ** (1/3) - (1 - 2/(9*k))) / sqrt(2/(9*k))   # Wilson-Hilferty
    return 0.5 * erfc(z / sqrt(2))

def jpeg_trip(img, q):
    b = io.BytesIO()
    Image.fromarray(img).save(b, "JPEG", quality=q)
    return np.array(Image.open(b))

def text_hide(cover, msg):
    words, bits = cover.split(), to_bits(msg)
    assert bits.size <= len(words) - 1, "cover text too short"
    out = words[0]
    for i, w in enumerate(words[1:]):
        out += ("  " if i < bits.size and bits[i] else " ") + w
    return out

def text_extract(t):
    return from_bits(np.array([len(g) - 1 for g in re.findall(r" +", t)], np.uint8))
