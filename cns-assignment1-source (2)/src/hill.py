"""3x3 Hill cipher over Z36 (A-Z then 0-9)."""
import itertools, math, string
S = string.ascii_uppercase + string.digits
M = 36
KEY = None

def det(m):
    a, b, c = m
    return (a[0]*(b[1]*c[2]-b[2]*c[1]) - a[1]*(b[0]*c[2]-b[2]*c[0]) + a[2]*(b[0]*c[1]-b[1]*c[0]))

def adjugate(m):
    cof = [[((m[(i+1)%3][(j+1)%3]*m[(i+2)%3][(j+2)%3]) - (m[(i+1)%3][(j+2)%3]*m[(i+2)%3][(j+1)%3])) for j in range(3)] for i in range(3)]
    return [list(r) for r in zip(*cof)]

def inverse(m):
    d = det(m) % M
    if math.gcd(d, M) != 1:
        raise ValueError("matrix not invertible mod 36")
    di = pow(d, -1, M)
    return [[(di * x) % M for x in r] for r in adjugate(m)]

def matmul(a, b):
    return [[sum(x*y for x, y in zip(r, col)) % M for col in zip(*b)] for r in a]

def prepare(t):
    t = "".join(ch for ch in t.upper() if ch in S)
    return t + "X" * (-len(t) % 3)

def apply(t, key):
    out = ""
    for i in range(0, len(t), 3):
        v = [S.index(ch) for ch in t[i:i+3]]
        out += "".join(S[sum(k*x for k, x in zip(r, v)) % M] for r in key)
    return out

def known_plaintext(p, c):
    """Find 3 plaintext blocks with an invertible matrix, then K = C * P^-1."""
    blocks = [(p[i:i+3], c[i:i+3]) for i in range(0, len(p), 3)]
    for n, trio in enumerate(itertools.combinations(blocks, 3), 1):
        P = [list(r) for r in zip(*[[S.index(x) for x in b] for b, _ in trio])]
        C = [list(r) for r in zip(*[[S.index(x) for x in b] for _, b in trio])]
        if math.gcd(det(P) % M, M) == 1:
            return matmul(C, inverse(P)), [b for b, _ in trio], P, n
    raise ValueError("need more known plaintext")

KEY_SPACE = (168 * 2**9) * (11232 * 3**9)   # |GL3(Z4)| * |GL3(Z9)|
