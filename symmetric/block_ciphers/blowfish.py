"""
Blowfish Block Cipher.

Blowfish is a symmetric block cipher with variable key length (32-448 bits).
It uses 64-bit blocks and is known for its speed and effectiveness.
"""

import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def blowfish_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt data using Blowfish (CBC mode).

    Args:
        plaintext: Data to encrypt
        key: 4-56 byte key

    Returns:
        Tuple of (ciphertext, iv)
    """
    if len(key) < 4 or len(key) > 56:
        raise ValueError("Blowfish key must be 4-56 bytes")

    # Pad plaintext to multiple of 8 bytes (PKCS7)
    pad_len = 8 - (len(plaintext) % 8)
    padded = plaintext + bytes([pad_len] * pad_len)

    iv = os.urandom(8)
    cipher = Cipher(algorithms.Blowfish(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return ciphertext, iv


def blowfish_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypt data using Blowfish (CBC mode).

    Args:
        ciphertext: Encrypted data
        key: 4-56 byte key
        iv: Initialization vector

    Returns:
        Plaintext
    """
    if len(key) < 4 or len(key) > 56:
        raise ValueError("Blowfish key must be 4-56 bytes")

    cipher = Cipher(algorithms.Blowfish(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove PKCS7 padding
    pad_len = padded[-1]
    return padded[:-pad_len]


def blowfish_encrypt_str(plaintext: str, key: str) -> dict:
    """Encrypt string using Blowfish, returns dict with base64 encoded ciphertext and iv."""
    key_bytes = key.encode("utf-8")
    if len(key_bytes) < 4:
        key_bytes = key_bytes.ljust(4, b"\0")
    elif len(key_bytes) > 56:
        key_bytes = key_bytes[:56]
    ciphertext, iv = blowfish_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
    }


def blowfish_decrypt_str(ciphertext_b64: str, key: str, iv_b64: str) -> str:
    """Decrypt base64 encoded Blowfish ciphertext to string."""
    key_bytes = key.encode("utf-8")
    if len(key_bytes) < 4:
        key_bytes = key_bytes.ljust(4, b"\0")
    elif len(key_bytes) > 56:
        key_bytes = key_bytes[:56]
    ciphertext = base64.b64decode(ciphertext_b64)
    iv = base64.b64decode(iv_b64)
    return blowfish_decrypt(ciphertext, key_bytes, iv).decode("utf-8")
