"""Intensity shift and keyed pixel permutation on a grayscale image."""
import numpy as np
from PIL import Image

def phantom(n=256, seed=3):
    """Synthetic CT-like test image (no real patient data)."""
    y, x = np.mgrid[-1:1:n*1j, -1:1:n*1j]
    img = np.full((n, n), 12.0)
    for cx, cy, rx, ry, v in [(0,0,.8,.92,200),(0,.02,.72,.84,90),(-.28,-.1,.2,.4,40),(.28,-.1,.2,.4,40),(0,.45,.14,.12,170),(.3,-.2,.07,.07,230)]:
        img[((x-cx)/rx)**2 + ((y-cy)/ry)**2 <= 1] = v
    img += np.random.default_rng(seed).normal(0, 4, img.shape)
    return np.clip(img, 0, 255).astype(np.uint8)

def shift(img, k):
    return ((img.astype(int) + k) % 256).astype(np.uint8)

def permute(img, seed):
    idx = np.random.default_rng(seed).permutation(img.size)
    return img.ravel()[idx].reshape(img.shape)

def unpermute(enc, seed):
    idx = np.random.default_rng(seed).permutation(enc.size)
    out = np.empty(enc.size, np.uint8)
    out[idx] = enc.ravel()
    return out.reshape(enc.shape)

def entropy(img):
    p = np.bincount(img.ravel(), minlength=256) / img.size
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())

def adjacent_corr(img):
    return float(np.corrcoef(img[:, :-1].ravel(), img[:, 1:].ravel())[0, 1])
