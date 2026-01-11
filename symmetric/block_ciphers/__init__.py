"""
Block Ciphers - encrypt fixed-size blocks of data.

Block ciphers encrypt data in fixed-size blocks (e.g., 64 or 128 bits).
Different modes of operation determine how blocks are chained together.
"""

from .triple_des import (
    triple_des_encrypt,
    triple_des_decrypt,
    triple_des_encrypt_str,
    triple_des_decrypt_str,
)
from .blowfish import (
    blowfish_encrypt,
    blowfish_decrypt,
    blowfish_encrypt_str,
    blowfish_decrypt_str,
)
from .aes_modes import (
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

# Re-export existing block ciphers from parent
from ..des import des_encrypt, des_decrypt, des_encrypt_str, des_decrypt_str
from ..aes128 import (
    aes128_encrypt,
    aes128_decrypt,
    aes128_encrypt_str,
    aes128_decrypt_str,
)
from ..aes256 import (
    aes256_encrypt,
    aes256_decrypt,
    aes256_encrypt_str,
    aes256_decrypt_str,
)

__all__ = [
    # Triple DES
    "triple_des_encrypt",
    "triple_des_decrypt",
    "triple_des_encrypt_str",
    "triple_des_decrypt_str",
    # Blowfish
    "blowfish_encrypt",
    "blowfish_decrypt",
    "blowfish_encrypt_str",
    "blowfish_decrypt_str",
    # AES ECB (insecure, educational)
    "aes_ecb_encrypt",
    "aes_ecb_decrypt",
    "aes_ecb_encrypt_str",
    "aes_ecb_decrypt_str",
    # AES CTR
    "aes_ctr_encrypt",
    "aes_ctr_decrypt",
    "aes_ctr_encrypt_str",
    "aes_ctr_decrypt_str",
    # AES GCM (authenticated encryption)
    "aes_gcm_encrypt",
    "aes_gcm_decrypt",
    "aes_gcm_encrypt_str",
    "aes_gcm_decrypt_str",
    # Re-exported block ciphers
    "des_encrypt",
    "des_decrypt",
    "des_encrypt_str",
    "des_decrypt_str",
    "aes128_encrypt",
    "aes128_decrypt",
    "aes128_encrypt_str",
    "aes128_decrypt_str",
    "aes256_encrypt",
    "aes256_decrypt",
    "aes256_encrypt_str",
    "aes256_decrypt_str",
]
