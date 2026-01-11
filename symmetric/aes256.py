"""AES-256 encryption and decryption."""

import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def aes256_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt data using AES-256 (CBC mode).
    Returns (ciphertext, iv).
    Key must be exactly 32 bytes.
    """
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")

    # Pad plaintext to multiple of 16 bytes (PKCS7)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)

    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return ciphertext, iv


def aes256_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypt data using AES-256 (CBC mode).
    Key must be exactly 32 bytes.
    """
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove PKCS7 padding
    pad_len = padded[-1]
    return padded[:-pad_len]


def aes256_encrypt_str(plaintext: str, key: str) -> dict:
    """Encrypt string using AES-256, returns dict with base64 encoded ciphertext and iv."""
    key_bytes = key.encode("utf-8")[:32].ljust(32, b"\0")
    ciphertext, iv = aes256_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
    }


def aes256_decrypt_str(ciphertext_b64: str, key: str, iv_b64: str) -> str:
    """Decrypt base64 encoded AES-256 ciphertext to string."""
    key_bytes = key.encode("utf-8")[:32].ljust(32, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    iv = base64.b64decode(iv_b64)
    return aes256_decrypt(ciphertext, key_bytes, iv).decode("utf-8")
