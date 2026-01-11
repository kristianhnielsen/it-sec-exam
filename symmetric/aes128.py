"""AES-128 encryption and decryption."""

import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def aes128_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt data using AES-128 (CBC mode).
    Returns (ciphertext, iv).
    Key must be exactly 16 bytes.
    """
    if len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")

    # Pad plaintext to multiple of 16 bytes (PKCS7)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)

    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return ciphertext, iv


def aes128_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypt data using AES-128 (CBC mode).
    Key must be exactly 16 bytes.
    """
    if len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove PKCS7 padding
    pad_len = padded[-1]
    return padded[:-pad_len]


def aes128_encrypt_str(plaintext: str, key: str) -> dict:
    """Encrypt string using AES-128, returns dict with base64 encoded ciphertext and iv."""
    key_bytes = key.encode("utf-8")[:16].ljust(16, b"\0")
    ciphertext, iv = aes128_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
    }


def aes128_decrypt_str(ciphertext_b64: str, key: str, iv_b64: str) -> str:
    """Decrypt base64 encoded AES-128 ciphertext to string."""
    key_bytes = key.encode("utf-8")[:16].ljust(16, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    iv = base64.b64decode(iv_b64)
    return aes128_decrypt(ciphertext, key_bytes, iv).decode("utf-8")
