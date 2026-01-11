"""
Triple DES (3DES) Block Cipher.

3DES applies DES three times with different keys.
It provides better security than single DES but is slower than AES.
"""

import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def triple_des_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt data using Triple DES (CBC mode).

    Args:
        plaintext: Data to encrypt
        key: 24-byte key (three 8-byte DES keys)

    Returns:
        Tuple of (ciphertext, iv)
    """
    if len(key) != 24:
        raise ValueError("3DES key must be exactly 24 bytes")

    # Pad plaintext to multiple of 8 bytes (PKCS7)
    pad_len = 8 - (len(plaintext) % 8)
    padded = plaintext + bytes([pad_len] * pad_len)

    iv = os.urandom(8)
    cipher = Cipher(algorithms.TripleDES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return ciphertext, iv


def triple_des_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypt data using Triple DES (CBC mode).

    Args:
        ciphertext: Encrypted data
        key: 24-byte key
        iv: Initialization vector

    Returns:
        Plaintext
    """
    if len(key) != 24:
        raise ValueError("3DES key must be exactly 24 bytes")

    cipher = Cipher(algorithms.TripleDES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove PKCS7 padding
    pad_len = padded[-1]
    return padded[:-pad_len]


def triple_des_encrypt_str(plaintext: str, key: str) -> dict:
    """Encrypt string using 3DES, returns dict with base64 encoded ciphertext and iv."""
    key_bytes = key.encode("utf-8")[:24].ljust(24, b"\0")
    ciphertext, iv = triple_des_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
    }


def triple_des_decrypt_str(ciphertext_b64: str, key: str, iv_b64: str) -> str:
    """Decrypt base64 encoded 3DES ciphertext to string."""
    key_bytes = key.encode("utf-8")[:24].ljust(24, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    iv = base64.b64decode(iv_b64)
    return triple_des_decrypt(ciphertext, key_bytes, iv).decode("utf-8")
