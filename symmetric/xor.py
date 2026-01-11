"""XOR Cipher encryption and decryption."""

import base64


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    """Encrypt data using XOR cipher with given key."""
    if not key:
        raise ValueError("Key cannot be empty")
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])


def xor_decrypt(data: bytes, key: bytes) -> bytes:
    """Decrypt data using XOR cipher (same as encrypt - XOR is symmetric)."""
    return xor_encrypt(data, key)


def xor_encrypt_str(plaintext: str, key: str) -> str:
    """Encrypt string using XOR and return base64 encoded result."""
    encrypted = xor_encrypt(plaintext.encode("utf-8"), key.encode("utf-8"))
    return base64.b64encode(encrypted).decode("utf-8")


def xor_decrypt_str(ciphertext_b64: str, key: str) -> str:
    """Decrypt base64 encoded XOR ciphertext to string."""
    ciphertext = base64.b64decode(ciphertext_b64)
    decrypted = xor_decrypt(ciphertext, key.encode("utf-8"))
    return decrypted.decode("utf-8")
