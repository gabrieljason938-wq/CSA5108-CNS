"""Tasks 4-6: Hill cipher modulo m, matrix inverse and known-plaintext attack."""
from itertools import combinations
from math import gcd

A26 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
A36 = A26 + "0123456789"


def det(M):
    if len(M) == 1:
        return M[0][0]
    return sum((-1) ** j * M[0][j] * det([r[:j] + r[j + 1:] for r in M[1:]])
               for j in range(len(M)))


def inverse(M, m):
    d = det(M) % m
    if gcd(d, m) != 1:
        raise ValueError("matrix is not invertible mod %d" % m)
    di, n = pow(d, -1, m), len(M)
    cof = [[(-1) ** (i + j) * det([r[:j] + r[j + 1:] for k, r in enumerate(M) if k != i])
            for j in range(n)] for i in range(n)]
    return [[di * cof[j][i] % m for j in range(n)] for i in range(n)]


def matmul(X, Y, m):
    return [[sum(a * b for a, b in zip(row, col)) % m for col in zip(*Y)] for row in X]


def blocks(text, n, alphabet):
    text += "X" * (-len(text) % n)
    return [[alphabet.index(c) for c in text[i:i + n]] for i in range(0, len(text), n)]


def encrypt(text, K, alphabet=A26):
    m = len(alphabet)
    return "".join(alphabet[sum(k * p for k, p in zip(row, b)) % m]
                   for b in blocks(text, len(K), alphabet) for row in K)


def decrypt(cipher, K, alphabet=A26):
    return encrypt(cipher, inverse(K, len(alphabet)), alphabet)


def known_plaintext(plain, cipher, n, alphabet=A26):
    """Find n plaintext blocks forming an invertible matrix P, then K = C P^-1."""
    m = len(alphabet)
    P, C = blocks(plain, n, alphabet), blocks(cipher, n, alphabet)
    for pick in combinations(range(len(P)), n):
        Pm = [list(r) for r in zip(*(P[i] for i in pick))]
        if gcd(det(Pm) % m, m) == 1:
            Cm = [list(r) for r in zip(*(C[i] for i in pick))]
            return matmul(Cm, inverse(Pm, m), m), pick
    return None, None
