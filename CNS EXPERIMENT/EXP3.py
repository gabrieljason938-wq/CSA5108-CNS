def playfair(text, key):
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    key = "".join(dict.fromkeys(key.upper().replace("J", "I") + alphabet))
    matrix = [list(key[i:i+5]) for i in range(0, 25, 5)]

    text = text.upper().replace("J", "I").replace(" ", "")
    result = ""

    if len(text) % 2:
        text += "X"

    for i in range(0, len(text), 2):
        a, b = text[i], text[i+1]

        r1, c1 = next((r, c) for r in range(5) for c in range(5) if matrix[r][c] == a)
        r2, c2 = next((r, c) for r in range(5) for c in range(5) if matrix[r][c] == b)

        if r1 == r2:
            result += matrix[r1][(c1+1)%5] + matrix[r2][(c2+1)%5]
        elif c1 == c2:
            result += matrix[(r1+1)%5][c1] + matrix[(r2+1)%5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]

    return result


key = input("Enter key: ")
text = input("Enter plaintext: ")

print("Encrypted text:", playfair(text, key))
