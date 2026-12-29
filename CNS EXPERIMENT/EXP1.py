def caesar_cipher(text, key):
    result = ""

    for char in text:
        if char.isupper():
            result += chr((ord(char) - 65 + key) % 26 + 65)
        elif char.islower():
            result += chr((ord(char) - 97 + key) % 26 + 97)
        else:
            result += char

    return result


text = input("Enter the plaintext: ")
key = int(input("Enter the key (1-25): "))

if 1 <= key <= 25:
    encrypted = caesar_cipher(text, key)
    print("Encrypted text:", encrypted)
else:
    print("Invalid key! Enter a key between 1 and 25.")
