"""DES (Data Encryption Standard) encryption and decryption."""

import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def des_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt data using DES (CBC mode).
    Returns (ciphertext, iv).
    Key must be exactly 8 bytes.
    """
    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 bytes")

    # Pad plaintext to multiple of 8 bytes (PKCS7)
    pad_len = 8 - (len(plaintext) % 8)
    padded = plaintext + bytes([pad_len] * pad_len)

    iv = os.urandom(8)
    cipher = Cipher(
        algorithms.TripleDES(key + key + key), modes.CBC(iv), backend=default_backend()
    )
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return ciphertext, iv


def des_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypt data using DES (CBC mode).
    Key must be exactly 8 bytes.
    """
    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 bytes")

    cipher = Cipher(
        algorithms.TripleDES(key + key + key), modes.CBC(iv), backend=default_backend()
    )
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove PKCS7 padding
    pad_len = padded[-1]
    return padded[:-pad_len]


def des_encrypt_str(plaintext: str, key: str) -> dict:
    """Encrypt string using DES, returns dict with base64 encoded ciphertext and iv."""
    key_bytes = key.encode("utf-8")[:8].ljust(8, b"\0")
    ciphertext, iv = des_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
    }


def des_decrypt_str(ciphertext_b64: str, key: str, iv_b64: str) -> str:
    """Decrypt base64 encoded DES ciphertext to string."""
    key_bytes = key.encode("utf-8")[:8].ljust(8, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    iv = base64.b64decode(iv_b64)
    return des_decrypt(ciphertext, key_bytes, iv).decode("utf-8")
