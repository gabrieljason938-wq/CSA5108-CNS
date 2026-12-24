"""Columnar-encrypted lab table, tamper tests and a classical checksum."""
import random
from ciphers import columnar, columnar_dec
KEY = "LABKEYS"
W = 24  # fixed record width

def make_table(n=24, seed=7):
    rng = random.Random(seed)
    tests = [("HB", 90, 170), ("WBC", 40, 110), ("GLUCOSE", 70, 220), ("UREA", 15, 45), ("SODIUM", 130, 148), ("K", 34, 55)]
    rows = []
    for i in range(n):
        name, lo, hi = tests[i % len(tests)]
        rows.append(f"PT{20481+i}|{name:<8}|{rng.randint(lo, hi):04d}".ljust(W, "."))
    return rows

def encrypt(rows):
    return columnar("".join(rows), KEY)

def decrypt(c):
    p = columnar_dec(c, KEY)
    return [p[i:i+W] for i in range(0, len(p), W)]

def row_check(row, number):
    return (number * 31 + sum((i + 1) * ord(ch) for i, ch in enumerate(row))) % 97

def checksum(rows):
    per = [row_check(r, i + 1) for i, r in enumerate(rows)]
    total = sum((i + 1) * v for i, v in enumerate(per)) % 9973
    return per, total

def verify(rows, cs):
    return checksum(rows) == cs

def forge_collision(row, pos_value):
    """Change one value digit, then repair the weighted sum using another digit."""
    target = row_check(row, 1)
    start = row.rindex("|") + 1
    for d1 in "0123456789":
        for d2 in "0123456789":
            for d3 in "0123456789":
                for d4 in "0123456789":
                    new = row[:start] + d1 + d2 + d3 + d4 + row[start+4:]
                    if new != row and row_check(new, 1) == target:
                        return new
    return None
