"""Tasks 4 and 5: Vigenere, Hill (mod 26) and columnar transposition."""
import math, string

A = string.ascii_uppercase
num = lambda t: [A.index(c) for c in t]
txt = lambda n: "".join(A[x % 26] for x in n)
clean = lambda t: "".join(c for c in t.upper() if c in A)

def vigenere(t, key, decrypt=False):
    s = -1 if decrypt else 1
    return txt(p + s * A.index(key[i % len(key)]) for i, p in enumerate(num(t)))

def det3(m):
    (a,b,c),(d,e,f),(g,h,i) = m
    return a*(e*i-f*h) - b*(d*i-f*g) + c*(d*h-e*g)

def adjugate(m):
    cof = [[m[(r+1)%3][(c+1)%3]*m[(r+2)%3][(c+2)%3] - m[(r+1)%3][(c+2)%3]*m[(r+2)%3][(c+1)%3]
            for c in range(3)] for r in range(3)]
    return [list(x) for x in zip(*cof)]

def inverse(m):
    d = det3(m) % 26
    if math.gcd(d, 26) != 1:
        raise ValueError("key matrix is not invertible mod 26")
    return [[pow(d, -1, 26) * x % 26 for x in row] for row in adjugate(m)]

def hill(t, key):
    if len(t) % 3:
        t += "X" * (3 - len(t) % 3)
    return "".join(txt(sum(k*p for k, p in zip(row, num(t[i:i+3]))) for row in key)
                   for i in range(0, len(t), 3))

def order(key):
    return sorted(range(len(key)), key=lambda i: (key[i], i))

def columnar(t, key):
    return "".join(t[i::len(key)] for i in order(key))

def columnar_decrypt(c, key):
    out, pos = [""] * len(c), 0
    for i in order(key):
        size = len(range(i, len(c), len(key)))
        out[i::len(key)] = c[pos:pos+size]
        pos += size
    return "".join(out)

def gl_size(n):
    """Invertible n x n matrices mod 26 = |GL_n(Z2)| * |GL_n(Z13)|."""
    return math.prod(p**n - p**i for p in (2, 13) for i in range(n))

V_MSG, V_KEY = "PATIENT NEEDS AMOXICILLIN TABLETS", "CLINIC"
H_MSG, H_KEY = "DIAGNOSIS ACUTE BRONCHITIS", [[6,24,1],[13,16,10],[20,17,15]]
C_MSG, C_KEY = "SEND THE SCAN REPORT TO CENTRAL HOSPITAL", "DOCTOR"

def results():
    vp, hp, cp = clean(V_MSG), clean(H_MSG), clean(C_MSG)
    vc, hc, cc = vigenere(vp, V_KEY), hill(hp, H_KEY), columnar(cp, C_KEY)
    hi = inverse(H_KEY)
    assert vigenere(vc, V_KEY, True) == vp
    assert hill(hc, hi) == hp
    assert columnar_decrypt(cc, C_KEY) == cp
    return dict(vp=vp, vc=vc, hp=hp, hc=hc, hi=hi, cp=cp, cc=cc)

if __name__ == "__main__":
    for k, v in results().items():
        print(k, "=", v)
    print("det =", det3(H_KEY), "mod 26 =", det3(H_KEY) % 26)
    print("adj =", adjugate(H_KEY))
    for name, size in [("Caesar", 25), ("Monoalphabetic", math.factorial(26)), ("Vigenere m=6", 26**6),
                       ("Hill 2x2", gl_size(2)), ("Hill 3x3", gl_size(3)), ("Columnar n=6", math.factorial(6))]:
        print(f"{name:15} {size:.4e}  {math.log2(size):.1f} bits")
