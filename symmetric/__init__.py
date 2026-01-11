# Symmetric Encryption Algorithms
# =============================================================================
# CLASSIC CIPHERS
# =============================================================================
from .caesar import caesar_encrypt, caesar_decrypt
from .rotx import rotx_encrypt, rotx_decrypt, rot13
from .vigenere import vigenere_encrypt, vigenere_decrypt
from .xor import xor_encrypt, xor_decrypt, xor_encrypt_str, xor_decrypt_str

# =============================================================================
# BLOCK CIPHERS (encrypt fixed-size blocks)
# =============================================================================
from .des import des_encrypt, des_decrypt, des_encrypt_str, des_decrypt_str
from .aes128 import (
    aes128_encrypt,
    aes128_decrypt,
    aes128_encrypt_str,
    aes128_decrypt_str,
)
from .aes256 import (
    aes256_encrypt,
    aes256_decrypt,
    aes256_encrypt_str,
    aes256_decrypt_str,
)

# Additional block ciphers and modes
from .block_ciphers import (
    triple_des_encrypt,
    triple_des_decrypt,
    triple_des_encrypt_str,
    triple_des_decrypt_str,
    blowfish_encrypt,
    blowfish_decrypt,
    blowfish_encrypt_str,
    blowfish_decrypt_str,
    aes_ecb_encrypt,
    aes_ecb_decrypt,
    aes_ecb_encrypt_str,
    aes_ecb_decrypt_str,
    aes_ctr_encrypt,
    aes_ctr_decrypt,
    aes_ctr_encrypt_str,
    aes_ctr_decrypt_str,
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    aes_gcm_encrypt_str,
    aes_gcm_decrypt_str,
)

# =============================================================================
# STREAM CIPHERS (encrypt one byte at a time using keystream)
# =============================================================================
from .chacha20 import (
    chacha20_encrypt,
    chacha20_decrypt,
    chacha20_encrypt_str,
    chacha20_decrypt_str,
)

# Additional stream ciphers
from .stream_ciphers import (
    rc4_encrypt,
    rc4_decrypt,
    rc4_encrypt_str,
    rc4_decrypt_str,
    salsa20_encrypt,
    salsa20_decrypt,
    salsa20_encrypt_str,
    salsa20_decrypt_str,
)

__all__ = [
    # ==========================================================================
    # CLASSIC CIPHERS
    # ==========================================================================
    # Caesar
    "caesar_encrypt",
    "caesar_decrypt",
    # ROTX
    "rotx_encrypt",
    "rotx_decrypt",
    "rot13",
    # Vigenère
    "vigenere_encrypt",
    "vigenere_decrypt",
    # XOR
    "xor_encrypt",
    "xor_decrypt",
    "xor_encrypt_str",
    "xor_decrypt_str",
    # ==========================================================================
    # BLOCK CIPHERS
    # ==========================================================================
    # DES (64-bit block)
    "des_encrypt",
    "des_decrypt",
    "des_encrypt_str",
    "des_decrypt_str",
    # Triple DES (64-bit block)
    "triple_des_encrypt",
    "triple_des_decrypt",
    "triple_des_encrypt_str",
    "triple_des_decrypt_str",
    # Blowfish (64-bit block)
    "blowfish_encrypt",
    "blowfish_decrypt",
    "blowfish_encrypt_str",
    "blowfish_decrypt_str",
    # AES-128 CBC (128-bit block)
    "aes128_encrypt",
    "aes128_decrypt",
    "aes128_encrypt_str",
    "aes128_decrypt_str",
    # AES-256 CBC (128-bit block)
    "aes256_encrypt",
    "aes256_decrypt",
    "aes256_encrypt_str",
    "aes256_decrypt_str",
    # AES ECB mode (insecure, educational)
    "aes_ecb_encrypt",
    "aes_ecb_decrypt",
    "aes_ecb_encrypt_str",
    "aes_ecb_decrypt_str",
    # AES CTR mode (counter mode, stream-like)
    "aes_ctr_encrypt",
    "aes_ctr_decrypt",
    "aes_ctr_encrypt_str",
    "aes_ctr_decrypt_str",
    # AES GCM mode (authenticated encryption)
    "aes_gcm_encrypt",
    "aes_gcm_decrypt",
    "aes_gcm_encrypt_str",
    "aes_gcm_decrypt_str",
    # ==========================================================================
    # STREAM CIPHERS
    # ==========================================================================
    # ChaCha20
    "chacha20_encrypt",
    "chacha20_decrypt",
    "chacha20_encrypt_str",
    "chacha20_decrypt_str",
    # Salsa20
    "salsa20_encrypt",
    "salsa20_decrypt",
    "salsa20_encrypt_str",
    "salsa20_decrypt_str",
    # RC4 (insecure, educational)
    "rc4_encrypt",
    "rc4_decrypt",
    "rc4_encrypt_str",
    "rc4_decrypt_str",
]
