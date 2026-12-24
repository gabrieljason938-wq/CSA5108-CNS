"""Task 2: shows that correct decryption proves neither sender nor integrity."""
import string

S = string.ascii_uppercase + string.digits          # mod 36 alphabet
KEY = "WARD7KEY"                                    # shared by clinic and hospital

def vig(text, key, dec=False):
    sign = -1 if dec else 1
    return "".join(S[(S.index(c) + sign * S.index(key[i % len(key)])) % 36]
                   for i, c in enumerate(text))

def tamper(cipher, position, old, new):
    """Change one plaintext character WITHOUT knowing the key."""
    delta = S.index(new) - S.index(old)
    c = list(cipher)
    c[position] = S[(S.index(c[position]) + delta) % 36]
    return "".join(c)

def demo():
    order = "PT20481AMOX500MG"

    print("1. Sender is not proven")
    by_doctor = vig(order, KEY)
    by_impostor = vig(order, KEY)                   # anyone holding the key
    print("   doctor   :", by_doctor)
    print("   impostor :", by_impostor)
    print("   identical:", by_doctor == by_impostor)

    print("2. Dosage is not protected")
    pos = order.index("500MG")
    changed = tamper(by_doctor, pos, "5", "9")      # attacker never uses KEY
    print("   sent     :", by_doctor, "->", vig(by_doctor, KEY, True))
    print("   altered  :", changed, "->", vig(changed, KEY, True))

    assert by_doctor == by_impostor
    assert vig(changed, KEY, True) == "PT20481AMOX900MG"

if __name__ == "__main__":
    demo()
