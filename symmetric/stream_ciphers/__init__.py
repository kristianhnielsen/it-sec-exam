"""
Stream Ciphers - encrypt data one bit/byte at a time using a keystream.

Stream ciphers XOR plaintext with a pseudo-random keystream generated from a key.
They are typically faster than block ciphers and suitable for streaming data.
"""

from .rc4 import rc4_encrypt, rc4_decrypt, rc4_encrypt_str, rc4_decrypt_str
from .salsa20 import (
    salsa20_encrypt,
    salsa20_decrypt,
    salsa20_encrypt_str,
    salsa20_decrypt_str,
)

# Re-export ChaCha20 from parent (it's also a stream cipher)
from ..chacha20 import (
    chacha20_encrypt,
    chacha20_decrypt,
    chacha20_encrypt_str,
    chacha20_decrypt_str,
)

__all__ = [
    # RC4 (insecure, educational only)
    "rc4_encrypt",
    "rc4_decrypt",
    "rc4_encrypt_str",
    "rc4_decrypt_str",
    # Salsa20
    "salsa20_encrypt",
    "salsa20_decrypt",
    "salsa20_encrypt_str",
    "salsa20_decrypt_str",
    # ChaCha20 (re-exported)
    "chacha20_encrypt",
    "chacha20_decrypt",
    "chacha20_encrypt_str",
    "chacha20_decrypt_str",
]
