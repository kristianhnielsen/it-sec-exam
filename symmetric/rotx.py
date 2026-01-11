"""ROTX (Generalized rotation cipher) encryption and decryption."""

from .caesar import caesar_encrypt


def rotx_encrypt(plaintext: str, x: int) -> str:
    """Encrypt text using ROT-X cipher (rotation by X positions)."""
    return caesar_encrypt(plaintext, x)


def rotx_decrypt(ciphertext: str, x: int) -> str:
    """Decrypt text using ROT-X cipher (rotation by X positions)."""
    return caesar_encrypt(ciphertext, -x)


def rot13(text: str) -> str:
    """ROT13 - symmetric rotation (encrypt and decrypt are the same)."""
    return rotx_encrypt(text, 13)
