"""Run every worked example, key-space figure and attack used in the report."""
import collections
import math
import os

from . import analysis as an
from . import hill
from .classical import (clean, caesar, mono, keyword_alphabet, vigenere,
                        column_order, columnar_encrypt, columnar_decrypt)

NOTE = clean(open(os.path.join(os.path.dirname(__file__), "..", "data",
                               "clinical_note.txt")).read())
MSG = "PATIENTNEEDSAMOXICILLINTODAY"
K2 = [[3, 3], [2, 5]]
MKEY = keyword_alphabet("HOSPITAL")
MONO_KEY = "QWERTYUIOPASDFGHJKLZXCVBNM"
VKEY = "HEALTH"
ORDER = column_order("DOCTOR")


def match(a, b):
    return 100 * sum(x == y for x, y in zip(a, b)) / len(b)


def examples():
    print("== Task 4: worked examples ==")
    print("Plaintext:", MSG, len(MSG), "letters")
    for name, c, p in [
        ("Caesar k=3", caesar(MSG, 3), caesar(caesar(MSG, 3), 3, True)),
        ("Mono HOSPITAL", mono(MSG, MKEY), mono(mono(MSG, MKEY), MKEY, True)),
        ("Vigenere HEALTH", vigenere(MSG, VKEY), vigenere(vigenere(MSG, VKEY), VKEY, True)),
        ("Columnar DOCTOR", columnar_encrypt(MSG, ORDER),
         columnar_decrypt(columnar_encrypt(MSG, ORDER), ORDER)),
        ("Hill 2x2", hill.encrypt(MSG, K2), hill.decrypt(hill.encrypt(MSG, K2), K2)),
    ]:
        print(f"{name:<17}{c}  verified={p == MSG}")
    print("Mono alphabet:", MKEY, "| column order:", [i + 1 for i in ORDER])


def keyspaces():
    print("\n== Task 5: key spaces ==")
    gl = lambda n, p: math.prod(p ** n - p ** i for i in range(n))
    spaces = {"Caesar": 25, "Monoalphabetic 26!": math.factorial(26),
              "Vigenere m=6": 26 ** 6, "Columnar n=6": math.factorial(6),
              "Hill 2x2 mod 26": gl(2, 2) * gl(2, 13),
              "Hill 3x3 mod 26": gl(3, 2) * gl(3, 13),
              "Hill 3x3 mod 36": gl(3, 2) * 2 ** 9 * gl(3, 3) * 3 ** 9}
    for k, v in spaces.items():
        print(f"{k:<20}{v:<32}{math.log2(v):6.1f} bits")


def attacks():
    print("\n== Task 6: attacks on a", len(NOTE), "letter note ==")
    c = caesar(NOTE, 11)
    k = an.break_caesar(c)
    print("Caesar: recovered k =", k, "chi-square =", round(an.chi_square(caesar(c, k, True)), 1))

    c = mono(NOTE, MONO_KEY)
    print("Mono top letters :", collections.Counter(c).most_common(6))
    print("Mono top digrams :", collections.Counter(c[i:i + 2] for i in range(len(c) - 1)).most_common(5))
    found = an.break_mono(c)
    print(f"Mono: {match(mono(c, found, True), NOTE):.1f}% of text recovered")
    print("  ", mono(c, found, True)[:80])

    c = vigenere(NOTE, VKEY)
    dist, factors = an.kasiski(c, 4)
    print("Kasiski: repeats =", len(dist), "first distances", dist[:8])
    print("  divisible by:", factors)
    print("IoC by period:", {m: round(an.period_ioc(c, m), 4) for m in range(1, 13)})
    print("Vigenere: recovered key =", an.break_vigenere(c))

    c = columnar_encrypt(NOTE, ORDER)
    o = an.break_columnar(c)
    print("Columnar: recovered order =", [i + 1 for i in o],
          f"{match(columnar_decrypt(c, o), NOTE):.1f}% recovered")

    for n, key in [(2, K2), (3, [[6, 24, 1], [13, 16, 10], [20, 17, 15]])]:
        known = "PATIENTIDTWENTYFOUREIGHT"
        got, pick = hill.known_plaintext(known, hill.encrypt(known, key), n)
        print(f"Hill {n}x{n} known-plaintext: blocks {pick} -> K = {got} correct={got == key}")


def hill_ciphertext_only():
    print("\n== Hill ciphertext-only row attack (% text recovered) ==")
    K3 = [[6, 24, 1], [13, 16, 10], [20, 17, 15]]
    for name, key in [("2x2", K2), ("3x3", K3)]:
        for n in (100, 200, 400, len(NOTE)):
            p = NOTE[:n - n % len(key)]
            c = hill.encrypt(p, key)
            inv = an.break_hill(c, len(key))
            got = hill.encrypt(c, inv) if inv else ""
            print(f"Hill {name} n={len(p):<5} {match(got, p):5.1f}")


def header_cribs():
    print("\n== Known headers against Vigenere and monoalphabetic ==")
    crib = "PATIENTID"
    c = vigenere(NOTE, VKEY)
    stream = "".join(chr((ord(x) - ord(p)) % 26 + 65) for x, p in zip(c, crib))
    print("Vigenere key stream from", crib, "->", stream)
    seen = set("PATIENTIDDIAGNOSISPRESCRIPTION")
    cover = 100 * sum(ch in seen for ch in NOTE) / len(NOTE)
    print(f"Mono: headers reveal {len(seen)} of 26 letters, covering {cover:.1f}% of the note")


def mod36():
    print("\n== Extension: Hill 3x3 mod 36 ==")
    K = [[1, 1, 0], [0, 1, 1], [1, 0, 4]]
    d = hill.det(K)
    print("det =", d, "mod 36 =", d % 36, "gcd =", math.gcd(d, 36))
    print("inverse =", hill.inverse(K, 36))
    for msg in ["PT20481", "AMOX500MG"]:
        c = hill.encrypt(msg, K, hill.A36)
        print(msg, "->", c, "->", hill.decrypt(c, K, hill.A36))
    known = "PT20481AMOX500MGPT31975PARA650MG"
    got, pick = hill.known_plaintext(known, hill.encrypt(known, K, hill.A36), 3, hill.A36)
    print("Known-plaintext: blocks", pick, "-> K =", got, "correct =", got == K)


def lengths():
    print("\n== Ciphertext-only success by length (% text recovered) ==")
    for n in (100, 200, 400, len(NOTE)):
        p = NOTE[:n]
        c = caesar(p, 11)
        r1 = match(caesar(c, an.break_caesar(c), True), p)
        c = columnar_encrypt(p, ORDER)
        r2 = match(columnar_decrypt(c, an.break_columnar(c)), p)
        c = vigenere(p, VKEY)
        r3 = match(vigenere(c, an.break_vigenere(c), True), p)
        c = mono(p, MONO_KEY)
        r4 = match(mono(c, an.break_mono(c), True), p)
        print(f"n={n:<5} Caesar {r1:5.1f}  Columnar {r2:5.1f}  Vigenere {r3:5.1f}  Mono {r4:5.1f}")


if __name__ == "__main__":
    examples(); keyspaces(); attacks(); header_cribs(); mod36(); lengths(); hill_ciphertext_only()
