"""Caesar Cipher encryption and decryption."""


def caesar_encrypt(plaintext: str, shift: int = 3) -> str:
    """Encrypt text using Caesar cipher with given shift."""
    result = []
    for char in plaintext:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base + shift) % 26 + base))
        else:
            result.append(char)
    return "".join(result)


def caesar_decrypt(ciphertext: str, shift: int = 3) -> str:
    """Decrypt text using Caesar cipher with given shift."""
    return caesar_encrypt(ciphertext, -shift)
