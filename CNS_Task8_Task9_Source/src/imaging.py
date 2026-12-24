"""Synthetic 12-bit scan phantom (no patient data) and image quality / steganalysis measures."""
import numpy as np
from skimage.metrics import structural_similarity

SIZE, PEAK = 512, 4095
LESION = (280, 190, 9)  # row, column, radius


def phantom(seed=2026):
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[:SIZE, :SIZE]
    img = np.zeros((SIZE, SIZE))
    body = ((x - 256) / 180) ** 2 + ((y - 256) / 220) ** 2 <= 1
    img[body] = 1200
    img[((x - 190) / 50) ** 2 + ((y - 240) / 100) ** 2 <= 1] = 500
    img[((x - 325) / 50) ** 2 + ((y - 240) / 100) ** 2 <= 1] = 500
    row, col, r = LESION
    img[(y - row) ** 2 + (x - col) ** 2 <= r * r] += 60  # faint lesion
    img[body] += rng.normal(0, 12, body.sum())
    return np.clip(np.rint(img), 0, PEAK).astype(np.uint16), body


def lesion_cnr(img):
    """Contrast-to-noise ratio of the lesion against the ring around it."""
    y, x = np.mgrid[:SIZE, :SIZE]
    row, col, r = LESION
    d = np.hypot(y - row, x - col)
    inside, ring = img[d <= r].astype(float), img[(d > r + 2) & (d <= r + 12)].astype(float)
    return (inside.mean() - ring.mean()) / ring.std()


def quality(a, b, peak=PEAK):
    diff = a.astype(np.int64) - b.astype(np.int64)
    mse = np.mean(diff ** 2)
    return {
        "changed": int(np.count_nonzero(diff)),
        "max_diff": int(np.abs(diff).max()),
        "psnr": float("inf") if mse == 0 else 10 * np.log10(peak ** 2 / mse),
        "ssim": structural_similarity(a, b, data_range=peak),
    }


def sample_pair_rate(img):
    """Sample Pairs Analysis (Dumitrescu et al.): estimated fraction of pixels carrying LSB data."""
    u = img[:, :-1].astype(np.int64).ravel()
    v = img[:, 1:].astype(np.int64).ravel()
    keep = (u > 0) | (v > 0)  # ignore the flat black background
    u, v = u[keep], v[keep]
    even = v % 2 == 0
    x = np.sum((even & (u < v)) | (~even & (u > v)))
    y = np.sum((even & (u > v)) | (~even & (u < v)))
    w = np.sum((u != v) & (u >> 1 == v >> 1))
    z = np.sum(u == v)
    a, b, c = (w + z) / 2, 2 * x - u.size, y - x
    if a == 0:
        return 0.0
    disc = max(b * b - 4 * a * c, 0.0)
    roots = [(-b + s * np.sqrt(disc)) / (2 * a) for s in (1, -1)]
    return float(min(roots, key=abs))
