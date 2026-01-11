"""
Salsa20 Stream Cipher.

Salsa20 is a stream cipher designed by Daniel J. Bernstein.
It's the predecessor to ChaCha20 and is still considered secure.

This is a pure Python implementation for educational purposes.
"""

import os
import base64
import struct


def _rotl32(v: int, c: int) -> int:
    """32-bit left rotation."""
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _quarter_round(y: list, a: int, b: int, c: int, d: int) -> None:
    """Salsa20 quarter round operation."""
    y[b] ^= _rotl32((y[a] + y[d]) & 0xFFFFFFFF, 7)
    y[c] ^= _rotl32((y[b] + y[a]) & 0xFFFFFFFF, 9)
    y[d] ^= _rotl32((y[c] + y[b]) & 0xFFFFFFFF, 13)
    y[a] ^= _rotl32((y[d] + y[c]) & 0xFFFFFFFF, 18)


def _salsa20_block(key: bytes, nonce: bytes, counter: int) -> bytes:
    """Generate one 64-byte block of Salsa20 keystream."""
    # Constants for 256-bit key
    sigma = b"expand 32-byte k"

    # Build state
    state = [
        struct.unpack("<I", sigma[0:4])[0],
        struct.unpack("<I", key[0:4])[0],
        struct.unpack("<I", key[4:8])[0],
        struct.unpack("<I", key[8:12])[0],
        struct.unpack("<I", key[12:16])[0],
        struct.unpack("<I", sigma[4:8])[0],
        struct.unpack("<I", nonce[0:4])[0],
        struct.unpack("<I", nonce[4:8])[0],
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        struct.unpack("<I", sigma[8:12])[0],
        struct.unpack("<I", key[16:20])[0],
        struct.unpack("<I", key[20:24])[0],
        struct.unpack("<I", key[24:28])[0],
        struct.unpack("<I", key[28:32])[0],
        struct.unpack("<I", sigma[12:16])[0],
    ]

    working = state.copy()

    # 20 rounds (10 double rounds)
    for _ in range(10):
        # Column rounds
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 5, 9, 13, 1)
        _quarter_round(working, 10, 14, 2, 6)
        _quarter_round(working, 15, 3, 7, 11)
        # Row rounds
        _quarter_round(working, 0, 1, 2, 3)
        _quarter_round(working, 5, 6, 7, 4)
        _quarter_round(working, 10, 11, 8, 9)
        _quarter_round(working, 15, 12, 13, 14)

    # Add original state
    output = []
    for i in range(16):
        output.append(struct.pack("<I", (working[i] + state[i]) & 0xFFFFFFFF))

    return b"".join(output)


def _salsa20_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate Salsa20 keystream of specified length."""
    keystream = b""
    counter = 0
    while len(keystream) < length:
        keystream += _salsa20_block(key, nonce, counter)
        counter += 1
    return keystream[:length]


def salsa20_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt data using Salsa20 stream cipher.

    Args:
        plaintext: Data to encrypt
        key: 32-byte key

    Returns:
        Tuple of (ciphertext, nonce)
    """
    if len(key) != 32:
        raise ValueError("Salsa20 key must be exactly 32 bytes")

    nonce = os.urandom(8)  # Salsa20 uses 8-byte nonce
    keystream = _salsa20_keystream(key, nonce + b"\x00" * 8, len(plaintext))
    ciphertext = bytes([p ^ k for p, k in zip(plaintext, keystream)])

    return ciphertext, nonce


def salsa20_decrypt(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Decrypt data using Salsa20 stream cipher.

    Args:
        ciphertext: Encrypted data
        key: 32-byte key
        nonce: 8-byte nonce used during encryption

    Returns:
        Plaintext
    """
    if len(key) != 32:
        raise ValueError("Salsa20 key must be exactly 32 bytes")

    keystream = _salsa20_keystream(key, nonce + b"\x00" * 8, len(ciphertext))
    plaintext = bytes([c ^ k for c, k in zip(ciphertext, keystream)])

    return plaintext


def salsa20_encrypt_str(plaintext: str, key: str) -> dict:
    """Encrypt string using Salsa20, returns dict with base64 encoded ciphertext and nonce."""
    key_bytes = key.encode("utf-8")[:32].ljust(32, b"\0")
    ciphertext, nonce = salsa20_encrypt(plaintext.encode("utf-8"), key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
    }


def salsa20_decrypt_str(ciphertext_b64: str, key: str, nonce_b64: str) -> str:
    """Decrypt base64 encoded Salsa20 ciphertext to string."""
    key_bytes = key.encode("utf-8")[:32].ljust(32, b"\0")
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    return salsa20_decrypt(ciphertext, key_bytes, nonce).decode("utf-8")
