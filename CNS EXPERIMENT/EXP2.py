def monoalphabetic_cipher(text, key):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    result = ""

    for char in text:
        if char.isupper():
            result += key[alphabet.index(char)]
        elif char.islower():
            result += key[alphabet.index(char.upper())].lower()
        else:
            result += char

    return result


text = input("Enter the plaintext: ")
key = input("Enter the 26-letter substitution key: ").upper()

if len(key) == 26 and len(set(key)) == 26 and key.isalpha():
    encrypted = monoalphabetic_cipher(text, key)
    print("Encrypted text:", encrypted)
else:
    print("Invalid key! Enter 26 unique alphabet letters.")
