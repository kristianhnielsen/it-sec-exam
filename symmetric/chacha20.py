"""ChaCha20 encryption and decryption."""

import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.backends import default_backend


def chacha20_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt data using ChaCha20.
    Returns (ciphertext, nonce).
    Key must be exactly 32 bytes.
    """
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be exactly 32 bytes")

    nonce = os.urandom(16)
    cipher = Cipher(
        algorithms.ChaCha20(key, nonce), mode=None, backend=default_backend()
    )
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    return ciphertext, nonce


def chacha20_decrypt(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Decrypt data using ChaCha20.
    Key must be exactly 32 bytes.
    """
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be exactly 32 bytes")

    cipher = Cipher(
        algorithms.ChaCha20(key, nonce), mode=None, backend=default_backend()
    )
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    return plaintext


def chacha20_encrypt_str(plaintext: str, key: str) -> dict:
    """Encrypt string using ChaCha20, returns dict with base64 encoded ciphertext and nonce."""
    key_bytes = key.encode("utf-8")[:32].ljust(32, b"\0")
    ciphertext, nonce = chacha20_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
    }


def chacha20_decrypt_str(ciphertext_b64: str, key: str, nonce_b64: str) -> str:
    """Decrypt base64 encoded ChaCha20 ciphertext to string."""
    key_bytes = key.encode("utf-8")[:32].ljust(32, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    return chacha20_decrypt(ciphertext, key_bytes, nonce).decode("utf-8")
