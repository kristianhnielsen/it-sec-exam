"""
RC4 (Rivest Cipher 4) Stream Cipher.

WARNING: RC4 is cryptographically broken and should NOT be used for security.
This implementation is for educational purposes only.
"""

import base64


def _rc4_keystream(key: bytes, length: int) -> bytes:
    """Generate RC4 keystream of specified length."""
    # Key-scheduling algorithm (KSA)
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]

    # Pseudo-random generation algorithm (PRGA)
    keystream = []
    i = j = 0
    for _ in range(length):
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        keystream.append(S[(S[i] + S[j]) % 256])

    return bytes(keystream)


def rc4_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt data using RC4 stream cipher.

    WARNING: RC4 is insecure. Use for educational purposes only.

    Args:
        plaintext: Data to encrypt
        key: Encryption key (1-256 bytes)

    Returns:
        Ciphertext
    """
    if not key or len(key) > 256:
        raise ValueError("Key must be 1-256 bytes")

    keystream = _rc4_keystream(key, len(plaintext))
    return bytes([p ^ k for p, k in zip(plaintext, keystream)])


def rc4_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypt data using RC4 stream cipher.
    RC4 is symmetric - encryption and decryption are the same operation.

    Args:
        ciphertext: Data to decrypt
        key: Decryption key

    Returns:
        Plaintext
    """
    return rc4_encrypt(ciphertext, key)


def rc4_encrypt_str(plaintext: str, key: str) -> str:
    """Encrypt string using RC4 and return base64 encoded result."""
    encrypted = rc4_encrypt(plaintext.encode("utf-8"), key.encode("utf-8"))
    return base64.b64encode(encrypted).decode("utf-8")


def rc4_decrypt_str(ciphertext_b64: str, key: str) -> str:
    """Decrypt base64 encoded RC4 ciphertext to string."""
    ciphertext = base64.b64decode(ciphertext_b64)
    decrypted = rc4_decrypt(ciphertext, key.encode("utf-8"))
    return decrypted.decode("utf-8")
