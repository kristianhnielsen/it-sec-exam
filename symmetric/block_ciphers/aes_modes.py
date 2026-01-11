"""
AES Block Cipher Modes of Operation.

This module provides AES with different modes of operation:
- ECB (Electronic Codebook) - Simplest mode, NOT recommended for security
- CBC (Cipher Block Chaining) - Standard secure mode
- CTR (Counter) - Turns block cipher into stream cipher
- GCM (Galois/Counter Mode) - Authenticated encryption
"""

import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# =============================================================================
# AES-ECB (Electronic Codebook) - WARNING: Insecure for most uses
# =============================================================================
def aes_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt data using AES-ECB mode.

    WARNING: ECB mode is insecure as identical plaintext blocks produce
    identical ciphertext blocks. Use for educational purposes only.

    Args:
        plaintext: Data to encrypt
        key: 16, 24, or 32 byte key (AES-128, AES-192, AES-256)

    Returns:
        Ciphertext
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    # Pad plaintext to multiple of 16 bytes (PKCS7)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)

    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return ciphertext


def aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt data using AES-ECB mode."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove PKCS7 padding
    pad_len = padded[-1]
    return padded[:-pad_len]


# =============================================================================
# AES-CTR (Counter Mode) - Turns AES into a stream cipher
# =============================================================================
def aes_ctr_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt data using AES-CTR mode.

    CTR mode turns the block cipher into a stream cipher.
    No padding is required.

    Args:
        plaintext: Data to encrypt
        key: 16, 24, or 32 byte key

    Returns:
        Tuple of (ciphertext, nonce)
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    nonce = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    return ciphertext, nonce


def aes_ctr_decrypt(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    """Decrypt data using AES-CTR mode."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce), backend=default_backend())
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    return plaintext


# =============================================================================
# AES-GCM (Galois/Counter Mode) - Authenticated Encryption
# =============================================================================
def aes_gcm_encrypt(
    plaintext: bytes, key: bytes, associated_data: bytes = b""
) -> tuple[bytes, bytes, bytes]:
    """
    Encrypt data using AES-GCM mode (authenticated encryption).

    GCM provides both confidentiality and authenticity.

    Args:
        plaintext: Data to encrypt
        key: 16, 24, or 32 byte key
        associated_data: Additional data to authenticate but not encrypt

    Returns:
        Tuple of (ciphertext, nonce, tag)
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    nonce = os.urandom(12)  # GCM recommends 12-byte nonce
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend())
    encryptor = cipher.encryptor()
    encryptor.authenticate_additional_data(associated_data)
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    return ciphertext, nonce, encryptor.tag


def aes_gcm_decrypt(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    tag: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """
    Decrypt data using AES-GCM mode.

    Args:
        ciphertext: Encrypted data
        key: 16, 24, or 32 byte key
        nonce: Nonce used during encryption
        tag: Authentication tag
        associated_data: Additional authenticated data

    Returns:
        Plaintext

    Raises:
        InvalidTag: If authentication fails
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    cipher = Cipher(
        algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend()
    )
    decryptor = cipher.decryptor()
    decryptor.authenticate_additional_data(associated_data)
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    return plaintext


# =============================================================================
# String convenience functions
# =============================================================================
def aes_ecb_encrypt_str(plaintext: str, key: str, key_size: int = 256) -> str:
    """Encrypt string using AES-ECB and return base64 encoded result."""
    key_len = key_size // 8
    key_bytes = key.encode("utf-8")[:key_len].ljust(key_len, b"\0")
    ciphertext = aes_ecb_encrypt(plaintext.encode("utf-8"), key_bytes)
    return base64.b64encode(ciphertext).decode("utf-8")


def aes_ecb_decrypt_str(ciphertext_b64: str, key: str, key_size: int = 256) -> str:
    """Decrypt base64 encoded AES-ECB ciphertext to string."""
    key_len = key_size // 8
    key_bytes = key.encode("utf-8")[:key_len].ljust(key_len, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    return aes_ecb_decrypt(ciphertext, key_bytes).decode("utf-8")


def aes_ctr_encrypt_str(plaintext: str, key: str, key_size: int = 256) -> dict:
    """Encrypt string using AES-CTR, returns dict with base64 encoded values."""
    key_len = key_size // 8
    key_bytes = key.encode("utf-8")[:key_len].ljust(key_len, b"\0")
    ciphertext, nonce = aes_ctr_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
    }


def aes_ctr_decrypt_str(
    ciphertext_b64: str, key: str, nonce_b64: str, key_size: int = 256
) -> str:
    """Decrypt base64 encoded AES-CTR ciphertext to string."""
    key_len = key_size // 8
    key_bytes = key.encode("utf-8")[:key_len].ljust(key_len, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    return aes_ctr_decrypt(ciphertext, key_bytes, nonce).decode("utf-8")


def aes_gcm_encrypt_str(plaintext: str, key: str, key_size: int = 256) -> dict:
    """Encrypt string using AES-GCM, returns dict with base64 encoded values."""
    key_len = key_size // 8
    key_bytes = key.encode("utf-8")[:key_len].ljust(key_len, b"\0")
    ciphertext, nonce, tag = aes_gcm_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
    }


def aes_gcm_decrypt_str(
    ciphertext_b64: str, key: str, nonce_b64: str, tag_b64: str, key_size: int = 256
) -> str:
    """Decrypt base64 encoded AES-GCM ciphertext to string."""
    key_len = key_size // 8
    key_bytes = key.encode("utf-8")[:key_len].ljust(key_len, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    tag = base64.b64decode(tag_b64)
    return aes_gcm_decrypt(ciphertext, key_bytes, nonce, tag).decode("utf-8")
