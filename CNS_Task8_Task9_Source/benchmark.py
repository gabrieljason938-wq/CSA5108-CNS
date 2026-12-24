"""Reproducible experiments. Run: python benchmark.py  (writes results/results.json and images)."""
import hashlib
import json
import platform
import random
import statistics
import time

import numpy as np
from PIL import Image
from skimage.transform import resize

from src import ciphers as c, cryptanalysis as ca, stego
from src.imaging import PEAK, lesion_cnr, phantom, quality, sample_pair_rate

SEED, SIZES, REPEATS = 2026, [100, 1000, 10000, 100000], 7
WORDS = ("the patient scan shows a small nodule in left lung no acute fracture is seen follow up "
         "advised after three months blood pressure normal mild fever and cough reported").split()


def plaintext(n):
    rng = random.Random(SEED + n)
    out = ""
    while len(out) < n:
        out += " ".join(rng.choices(WORDS, k=8)).capitalize() + f". ID {rng.randint(1000, 9999)}. "
    return out[:n]


def timed(fn):
    times = []
    for _ in range(REPEATS):
        t = time.perf_counter()
        result = fn()
        times.append((time.perf_counter() - t) * 1000)
    return result, statistics.median(times)


def accuracy(a, b):
    return 100 * sum(x == y for x, y in zip(a, b)) / len(a)


def schemes():
    aes, rsa = c.aes_new_key(), c.rsa_new_keypair()
    return {
        "Caesar": (lambda m: c.caesar_encrypt(m, 7), lambda x: c.caesar_decrypt(x, 7)),
        "Vigenere": (lambda m: c.vigenere_encrypt(m, "LEMON"), lambda x: c.vigenere_decrypt(x, "LEMON")),
        "Hill 3x3": (c.hill_encrypt, c.hill_decrypt),
        "AES-256-GCM": (lambda m: c.aes_encrypt(m, aes), lambda x: c.aes_decrypt(x, aes)),
        "RSA-2048 + AES": (lambda m: c.hybrid_encrypt(m, rsa.public_key()), lambda x: c.hybrid_decrypt(x, rsa)),
    }


def main():
    res = {"python": platform.python_version(), "performance": [], "attacks": [], "plaintext_sha256": {}}
    table = schemes()
    for n in SIZES:
        m = plaintext(n)
        res["plaintext_sha256"][n] = hashlib.sha256(m.encode()).hexdigest()[:16]
        for name, (enc, dec) in table.items():
            ct, te = timed(lambda: enc(m))
            pt, td = timed(lambda: dec(ct))
            assert pt == m
            res["performance"].append([name, n, round(te, 3), round(td, 3), len(ct)])
        k, p = ca.break_caesar(c.caesar_encrypt(m, 7))
        res["attacks"].append(["Caesar", n, k == 7, round(accuracy(m, p), 1)])
        k, p = ca.break_vigenere(c.vigenere_encrypt(m, "LEMON"))
        res["attacks"].append(["Vigenere", n, k == "LEMON", round(accuracy(m, p), 1)])
        k = ca.break_hill_known_plaintext(m.encode()[:60], c.hill_encrypt(m)[:60])
        p = c.hill_decrypt(c.hill_encrypt(m), k)
        res["attacks"].append(["Hill (known plaintext)", n, k == c.HILL_KEY, round(accuracy(m, p), 1)])

    img, body = phantom(SEED)
    res["capacity"] = {"whole": stego.capacity_bytes(img), "background": stego.capacity_bytes(img, ~body)}
    res["cnr_original"] = round(float(lesion_cnr(img)), 4)
    res["spa_original"] = round(sample_pair_rate(img), 3)
    res["embedding"] = []
    for n in SIZES:
        m = plaintext(n)
        for label, mask in (("Whole image", None), ("Background only", ~body)):
            if len(m.encode()) > stego.capacity_bytes(img, mask):
                res["embedding"].append([label, n, None])
                continue
            s = stego.embed(img, m, "demo-password", mask)
            assert stego.extract(s, "demo-password", mask) == m
            q = quality(img, s)
            q.update(cnr=float(lesion_cnr(s)), spa=sample_pair_rate(s),
                     body_changed=int((s[body] != img[body]).sum()))
            res["embedding"].append([label, n, q])

    # Detectability over 30 independent phantoms: can SPA tell stego from cover?
    covers = [phantom(SEED + i)[0] for i in range(30)]
    base = [sample_pair_rate(x) for x in covers]
    res["detect"] = [["0 (cover)", float(np.mean(base)), float(np.std(base)), 0.5]]
    for n in SIZES[:3]:
        r = [sample_pair_rate(stego.embed(x, plaintext(n), "demo-password")) for x in covers]
        auc = np.mean([(a > b) + 0.5 * (a == b) for a in r for b in base])
        res["detect"].append([str(n), float(np.mean(r)), float(np.std(r)), float(auc)])

    # Effect of replacing deeper bit planes with random data (why only bit 0 is used)
    rng = np.random.default_rng(SEED)
    res["planes"] = []
    for k in (1, 2, 4, 6):
        s = ((img >> k) << k) | rng.integers(0, 2 ** k, img.shape, dtype=np.uint16)
        q = quality(img, s)
        res["planes"].append([k, q["max_diff"], q["psnr"], q["ssim"], float(lesion_cnr(s))])

    # Robustness: does the message survive common processing?
    m = plaintext(1000)
    s = stego.embed(img, m, "demo-password")
    Image.fromarray((s >> 4).astype(np.uint8)).save("results/tmp.jpg", quality=95)
    one = s.copy()
    one.ravel()[stego._positions(s.size, "demo-password", None)[500]] ^= 1
    attacks = {
        "Lossless copy (PNG, 16-bit)": s.copy(),
        "One payload bit flipped": one,
        "Gaussian noise (sigma = 1)": np.clip(np.rint(s + rng.normal(0, 1, s.shape)), 0, PEAK).astype(np.uint16),
        "JPEG quality 95 (8-bit export)": np.array(Image.open("results/tmp.jpg")).astype(np.uint16) << 4,
        "Crop 8-pixel border": np.pad(s[8:-8, 8:-8], 8),
        "Resize 50% and back": np.rint(resize(resize(s, (256, 256), preserve_range=True), s.shape,
                                               preserve_range=True)).astype(np.uint16),
    }
    res["robustness"] = []
    for name, x in attacks.items():
        try:
            ok = stego.extract(x, "demo-password") == m
        except Exception:
            ok = False
        res["robustness"].append([name, ok])

    import os
    os.remove("results/tmp.jpg")
    big = stego.embed(img, plaintext(10000), "demo-password")
    Image.fromarray(img).save("results/cover.png")
    Image.fromarray(big).save("results/stego.png")
    view = lambda a: np.clip(a / 1500 * 255, 0, 255).astype(np.uint8)
    panel = np.hstack([view(img), view(big), ((img != big) * 255).astype(np.uint8)])
    Image.fromarray(panel).save("results/comparison.png")
    with open("results/results.json", "w") as f:
        json.dump(res, f, indent=1, default=float)
    print(json.dumps(res, default=float))


if __name__ == "__main__":
    main()
