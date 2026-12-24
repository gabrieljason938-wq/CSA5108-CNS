"""Run every experiment; writes outputs/results.json, images and console log."""
import sys, json, random
from pathlib import Path
ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))
import numpy as np
from PIL import Image
from ciphers import *
from cryptanalysis import *
import hill, integrity as ig, image_crypto as ic_, stego, access
OUT = ROOT / "outputs"; OUT.mkdir(exist_ok=True)
R = {}

NOTE = ("patient id twenty thousand four hundred and eighty one diagnosis the patient has a lower respiratory infection with fever and cough "
 "prescription amoxicillin after food three times a day for seven days the nurse should record temperature and blood pressure every four hours "
 "the laboratory report shows that the white cell count is higher than normal and the sugar level is within the expected range "
 "the doctor advised rest and plenty of fluids and asked the family to return to the clinic if breathing becomes difficult "
 "specialist opinion is requested from the central hospital because the patient has a history of high pressure and an irregular heart rhythm "
 "the clinic will send the scan image and the billing details with the discharge summary after the next review of the patient")
P = clean(NOTE)
mkey = "".join(random.Random(11).sample(A, 26))
C = {"Caesar": caesar(P, 7), "Monoalphabetic": mono(P, mkey),
     "Vigenere": vigenere(P, "HEALTH"), "Columnar": columnar(P, "CLINIC")}
for name, dec in [("Caesar", caesar(C["Caesar"], 7, True)), ("Monoalphabetic", mono(C["Monoalphabetic"], mkey, True)),
                  ("Vigenere", vigenere(C["Vigenere"], "HEALTH", True)), ("Columnar", columnar_dec(C["Columnar"], "CLINIC"))]:
    assert dec == P
acc = lambda x: round(100 * sum(a == b for a, b in zip(x, P)) / len(P), 1)
k = break_caesar(C["Caesar"])
m, vkey, avg = break_vigenere(C["Vigenere"])
mp = break_mono(C["Monoalphabetic"])
ckey, cp = break_columnar(C["Columnar"])
R.update(length=len(P), plain=P[:60], mono_key=mkey, cipher={n: v[:60] for n, v in C.items()},
    spaces={n: [f"{v:.3e}" if v > 1e6 else str(v), round(b, 1)] for n, (v, b) in key_spaces().items()},
    ic={"plain": round(ic(P), 4), **{n: round(ic(v), 4) for n, v in C.items()}},
    caesar_break={"key": k, "accuracy": acc(caesar(C["Caesar"], k, True))},
    vig_break={"kasiski": kasiski(C["Vigenere"]), "length": m, "key": vkey, "accuracy": acc(vigenere(C["Vigenere"], vkey, True)),
               "avg_ic": {str(i): round(v, 4) for i, v in avg.items()}},
    mono_break={"accuracy": acc(mp), "sample": mp[:60]},
    col_break={"key": ckey, "accuracy": acc(cp), "sample": cp[:60]},
    crib=crib_vigenere(C["Vigenere"], "PATIENTID"))

# Hill cipher
K = [[3, 10, 20], [20, 9, 17], [9, 4, 17]]
if __import__("math").gcd(hill.det(K) % 36, 36) != 1:
    rng = random.Random(5)
    while __import__("math").gcd(hill.det(K) % 36, 36) != 1:
        K = [[rng.randrange(36) for _ in range(3)] for _ in range(3)]
Ki = hill.inverse(K)
ex = {}
for t in ["PT-20481", "AMOX 500MG"]:
    p = hill.prepare(t); c = hill.apply(p, K); assert hill.apply(c, Ki) == p
    ex[t] = [p, c]
kp = hill.prepare("PATIENTIDPT20481DIAGNOSIS PRESCRIPTION AMOX500MG DOSE 2 TABLETS")
kc = hill.apply(kp, K)
rec, blocks, Pm, tried = hill.known_plaintext(kp, kc)
assert rec == K
R["hill"] = {"K": K, "det": hill.det(K), "det36": hill.det(K) % 36, "detinv": pow(hill.det(K) % 36, -1, 36), "Kinv": Ki,
  "identity": hill.matmul(K, Ki), "examples": ex, "blocks": blocks, "cblocks": [hill.apply(b, K) for b in blocks],
  "P": Pm, "recovered": rec, "tried": tried, "space": f"{hill.KEY_SPACE:.3e}", "bits": round(float(np.log2(hill.KEY_SPACE)), 1)}

# Integrity
rows = ig.make_table(); ct = ig.encrypt(rows); assert ig.decrypt(ct) == rows
cs = ig.checksum(rows)
# cell change made directly in the ciphertext (position of a value digit in row 3)
target = 2 * ig.W + rows[2].rindex("|") + 4
flat = list(range(len(rows) * ig.W))
cpos = ig.columnar("".join(chr(1000 + i) for i in flat), ig.KEY).index(chr(1000 + target))
bad = list(ct); bad[cpos] = str((int(bad[cpos]) + 5) % 10); t1 = ig.decrypt("".join(bad))
t2 = rows.copy(); t2[0], t2[6] = t2[6], t2[0]; t2d = ig.decrypt(ig.encrypt(t2))
forged = ig.forge_collision(rows[0], 0)
t3 = [forged] + rows[1:] if forged else rows
R["integrity"] = {"rows": rows, "cipher": ct[:72], "cell": [rows[2], t1[2], ig.verify(t1, cs)],
  "swap": [rows[0], t2d[0], ig.verify(t2d, cs)], "forge": [rows[0], forged, bool(forged) and ig.verify(t3, cs)],
  "recompute": ig.verify(t1, ig.checksum(t1)), "total": cs[1]}

# Image encryption
img = ic_.phantom(); s = ic_.shift(img, 97); pm = ic_.permute(img, 2026)
assert np.array_equal(ic_.shift(s, -97), img) and np.array_equal(ic_.unpermute(pm, 2026), img)
for n, a in [("original", img), ("shift", s), ("permuted", pm)]:
    Image.fromarray(a).save(OUT / f"{n}.png")
R["image"] = {n: [round(ic_.entropy(a), 4), round(ic_.adjacent_corr(a), 4), round(stego.psnr(img, a), 2)]
              for n, a in [("Original", img), ("Shift +97", s), ("Permutation", pm)]}

# Steganography
msg = "REPORT PT20481: LOWER LOBE OPACITY, REVIEW IN 48H"
st = stego.embed(img, msg); assert stego.extract(st) == msg
Image.fromarray(st).save(OUT / "stego.png")
full = img.copy(); full = (full & 0xFE) | np.random.default_rng(1).integers(0, 2, img.shape, dtype=np.uint8)
bits = stego.to_bits(msg).size
jp = {}
for q in [95, 75, 50]:
    j = stego.jpeg_trip(st, q)
    err = float(np.mean((j.ravel()[:bits] & 1) != stego.to_bits(msg)))
    jp[str(q)] = [round(100 * err, 1), stego.extract(j) == msg]
short = "ICU BED 4"
cover = (ROOT / "data" / "reference.txt").read_text()
th = stego.text_hide(cover, short); assert stego.text_extract(th) == short
(OUT / "circular_stego.txt").write_text(th)
R["stego"] = {"msg": msg, "bits": int(bits), "capacity": img.size // 8 - 2, "psnr": round(stego.psnr(img, st), 2),
  "p": {n: [round(stego.chi_square_p(a), 4), round(stego.chi_square_p(a, bits), 4)] for n, a in [("Clean", img), ("Short report", st), ("Fully embedded", full)]},
  "jpeg": jp, "text_msg": short, "text_capacity": len(cover.split()) - 1,
  "text_normalised": stego.text_extract(" ".join(th.split())) == short}

R["access"] = [[r[0], r[1], r[2], "Yes" if len(r) > 3 and r[3] else "No", *access.decide(*r)] for r in access.REQUESTS]
(OUT / "results.json").write_text(json.dumps(R, indent=1))
for key in ["length", "spaces", "ic", "caesar_break", "vig_break", "mono_break", "col_break", "crib", "hill", "image", "stego"]:
    print(key, "=", R[key])
print({k: v for k, v in R["integrity"].items() if k != "rows"})
for a in R["access"]: print(a)
