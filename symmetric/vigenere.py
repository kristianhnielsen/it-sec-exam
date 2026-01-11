"""Vigenère Cipher encryption and decryption."""


def vigenere_encrypt(plaintext: str, key: str) -> str:
    """Encrypt text using Vigenère cipher with given key."""
    if not key or not key.isalpha():
        raise ValueError("Key must be a non-empty alphabetic string")

    key = key.upper()
    result = []
    key_index = 0

    for char in plaintext:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            shift = ord(key[key_index % len(key)]) - ord("A")
            result.append(chr((ord(char) - base + shift) % 26 + base))
            key_index += 1
        else:
            result.append(char)
    return "".join(result)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt text using Vigenère cipher with given key."""
    if not key or not key.isalpha():
        raise ValueError("Key must be a non-empty alphabetic string")

    key = key.upper()
    result = []
    key_index = 0

    for char in ciphertext:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            shift = ord(key[key_index % len(key)]) - ord("A")
            result.append(chr((ord(char) - base - shift) % 26 + base))
            key_index += 1
        else:
            result.append(char)
    return "".join(result)
