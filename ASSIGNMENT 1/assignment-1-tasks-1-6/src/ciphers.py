"""Task 2: show why successful decryption proves neither origin nor integrity."""
import string

ALPHABET = string.ascii_uppercase + string.digits   # mod 36


def vigenere(text, key, decrypt=False):
    """Vigenere over A-Z0-9; other characters pass through unchanged."""
    out, k = [], 0
    for ch in text:
        if ch in ALPHABET:
            shift = ALPHABET.index(key[k % len(key)])
            if decrypt:
                shift = -shift
            out.append(ALPHABET[(ALPHABET.index(ch) + shift) % 36])
            k += 1
        else:
            out.append(ch)
    return "".join(out)


def tamper(cipher, position, old, new):
    """Change one plaintext character WITHOUT knowing the key."""
    delta = ALPHABET.index(new) - ALPHABET.index(old)
    changed = ALPHABET[(ALPHABET.index(cipher[position]) + delta) % 36]
    return cipher[:position] + changed + cipher[position + 1:]


def main():
    key = "CLINIC7"
    order = "PATIENT PT-20481 AMOX DOSE 100MG"
    sent = vigenere(order, key)
    forged = tamper(sent, order.index("100MG"), "1", "9")
    print("Original order :", order)
    print("Ciphertext     :", sent)
    print("Tampered       :", forged)
    print("Receiver reads :", vigenere(forged, key, decrypt=True))
    fake = vigenere("PT-20481 STOP INSULIN DR RAO", key)
    print("Insider forgery:", vigenere(fake, key, decrypt=True))
    print("Replayed order :", vigenere(sent, key, decrypt=True))


if __name__ == "__main__":
    main()
