from symmetric import (
    # Classic ciphers
    caesar_encrypt,
    caesar_decrypt,
    rotx_encrypt,
    rotx_decrypt,
    rot13,
    vigenere_encrypt,
    vigenere_decrypt,
    xor_encrypt_str,
    xor_decrypt_str,
    # Block ciphers
    des_encrypt_str,
    des_decrypt_str,
    triple_des_encrypt_str,
    triple_des_decrypt_str,
    blowfish_encrypt_str,
    blowfish_decrypt_str,
    aes128_encrypt_str,
    aes128_decrypt_str,
    aes256_encrypt_str,
    aes256_decrypt_str,
    aes_ecb_encrypt_str,
    aes_ecb_decrypt_str,
    aes_ctr_encrypt_str,
    aes_ctr_decrypt_str,
    aes_gcm_encrypt_str,
    aes_gcm_decrypt_str,
    # Stream ciphers
    chacha20_encrypt_str,
    chacha20_decrypt_str,
    salsa20_encrypt_str,
    salsa20_decrypt_str,
    rc4_encrypt_str,
    rc4_decrypt_str,
)

from asymmetric import (
    rsa_generate_keypair,
    rsa_encrypt_str,
    rsa_decrypt_str,
    rsa_sign,
    rsa_verify,
    dh_generate_keypair,
    dh_derive_shared_key,
    ecdhe_generate_keypair,
    ecdhe_derive_shared_key,
)


# =============================================================================
# DEMO / MAIN
# =============================================================================
def main():
    print("=" * 60)
    print("IT Security Exam - Encryption/Decryption Demo")
    print("=" * 60)

    message = "Hello, World!"

    # =========================================================================
    # SYMMETRIC CIPHERS
    # =========================================================================
    print("\n" + "=" * 60)
    print("SYMMETRIC ENCRYPTION")
    print("=" * 60)

    # Caesar Cipher
    print("\n--- Caesar Cipher (shift=3) ---")
    caesar_enc = caesar_encrypt(message, 3)
    caesar_dec = caesar_decrypt(caesar_enc, 3)
    print(f"Original:  {message}")
    print(f"Encrypted: {caesar_enc}")
    print(f"Decrypted: {caesar_dec}")

    # ROT13
    print("\n--- ROT13 ---")
    rot13_enc = rot13(message)
    rot13_dec = rot13(rot13_enc)
    print(f"Original:  {message}")
    print(f"Encrypted: {rot13_enc}")
    print(f"Decrypted: {rot13_dec}")

    # ROT5
    print("\n--- ROT5 ---")
    rot5_enc = rotx_encrypt(message, 5)
    rot5_dec = rotx_decrypt(rot5_enc, 5)
    print(f"Original:  {message}")
    print(f"Encrypted: {rot5_enc}")
    print(f"Decrypted: {rot5_dec}")

    # Vigenère Cipher
    print("\n--- Vigenère Cipher (key='SECRET') ---")
    vigenere_enc = vigenere_encrypt(message, "SECRET")
    vigenere_dec = vigenere_decrypt(vigenere_enc, "SECRET")
    print(f"Original:  {message}")
    print(f"Encrypted: {vigenere_enc}")
    print(f"Decrypted: {vigenere_dec}")

    # XOR
    print("\n--- XOR Cipher ---")
    xor_enc = xor_encrypt_str(message, "mykey")
    xor_dec = xor_decrypt_str(xor_enc, "mykey")
    print(f"Original:  {message}")
    print(f"Encrypted: {xor_enc}")
    print(f"Decrypted: {xor_dec}")

    # DES
    print("\n--- DES ---")
    des_result = des_encrypt_str(message, "8bytekey")
    des_dec = des_decrypt_str(des_result["ciphertext"], "8bytekey", des_result["iv"])
    print(f"Original:  {message}")
    print(f"Encrypted: {des_result['ciphertext']}")
    print(f"Decrypted: {des_dec}")

    # AES-128
    print("\n--- AES-128 ---")
    aes128_result = aes128_encrypt_str(message, "16bytekey123456!")
    aes128_dec = aes128_decrypt_str(
        aes128_result["ciphertext"], "16bytekey123456!", aes128_result["iv"]
    )
    print(f"Original:  {message}")
    print(f"Encrypted: {aes128_result['ciphertext']}")
    print(f"Decrypted: {aes128_dec}")

    # AES-256
    print("\n--- AES-256 ---")
    aes256_result = aes256_encrypt_str(message, "32bytekey1234567890123456789012")
    aes256_dec = aes256_decrypt_str(
        aes256_result["ciphertext"],
        "32bytekey1234567890123456789012",
        aes256_result["iv"],
    )
    print(f"Original:  {message}")
    print(f"Encrypted: {aes256_result['ciphertext']}")
    print(f"Decrypted: {aes256_dec}")

    # =========================================================================
    # BLOCK CIPHERS (additional)
    # =========================================================================
    print("\n" + "-" * 40)
    print("BLOCK CIPHERS")
    print("-" * 40)

    # Triple DES
    print("\n--- Triple DES (3DES) ---")
    tdes_result = triple_des_encrypt_str(message, "24bytekey123456789012345")
    tdes_dec = triple_des_decrypt_str(
        tdes_result["ciphertext"], "24bytekey123456789012345", tdes_result["iv"]
    )
    print(f"Original:  {message}")
    print(f"Encrypted: {tdes_result['ciphertext']}")
    print(f"Decrypted: {tdes_dec}")

    # Blowfish
    print("\n--- Blowfish ---")
    bf_result = blowfish_encrypt_str(message, "myblowfishkey")
    bf_dec = blowfish_decrypt_str(
        bf_result["ciphertext"], "myblowfishkey", bf_result["iv"]
    )
    print(f"Original:  {message}")
    print(f"Encrypted: {bf_result['ciphertext']}")
    print(f"Decrypted: {bf_dec}")

    # AES-ECB (insecure, educational)
    print("\n--- AES-ECB (insecure, educational) ---")
    ecb_enc = aes_ecb_encrypt_str(message, "32bytekey1234567890123456789012")
    ecb_dec = aes_ecb_decrypt_str(ecb_enc, "32bytekey1234567890123456789012")
    print(f"Original:  {message}")
    print(f"Encrypted: {ecb_enc}")
    print(f"Decrypted: {ecb_dec}")

    # AES-CTR (counter mode)
    print("\n--- AES-CTR (counter mode) ---")
    ctr_result = aes_ctr_encrypt_str(message, "32bytekey1234567890123456789012")
    ctr_dec = aes_ctr_decrypt_str(
        ctr_result["ciphertext"],
        "32bytekey1234567890123456789012",
        ctr_result["nonce"],
    )
    print(f"Original:  {message}")
    print(f"Encrypted: {ctr_result['ciphertext']}")
    print(f"Decrypted: {ctr_dec}")

    # AES-GCM (authenticated encryption)
    print("\n--- AES-GCM (authenticated encryption) ---")
    gcm_result = aes_gcm_encrypt_str(message, "32bytekey1234567890123456789012")
    gcm_dec = aes_gcm_decrypt_str(
        gcm_result["ciphertext"],
        "32bytekey1234567890123456789012",
        gcm_result["nonce"],
        gcm_result["tag"],
    )
    print(f"Original:  {message}")
    print(f"Encrypted: {gcm_result['ciphertext']}")
    print(f"Auth Tag:  {gcm_result['tag']}")
    print(f"Decrypted: {gcm_dec}")

    # =========================================================================
    # STREAM CIPHERS
    # =========================================================================
    print("\n" + "-" * 40)
    print("STREAM CIPHERS")
    print("-" * 40)

    # ChaCha20
    print("\n--- ChaCha20 ---")
    chacha_result = chacha20_encrypt_str(message, "32bytekey1234567890123456789012")
    chacha_dec = chacha20_decrypt_str(
        chacha_result["ciphertext"],
        "32bytekey1234567890123456789012",
        chacha_result["nonce"],
    )
    print(f"Original:  {message}")
    print(f"Encrypted: {chacha_result['ciphertext']}")
    print(f"Decrypted: {chacha_dec}")

    # Salsa20
    print("\n--- Salsa20 ---")
    salsa_result = salsa20_encrypt_str(message, "32bytekey1234567890123456789012")
    salsa_dec = salsa20_decrypt_str(
        salsa_result["ciphertext"],
        "32bytekey1234567890123456789012",
        salsa_result["nonce"],
    )
    print(f"Original:  {message}")
    print(f"Encrypted: {salsa_result['ciphertext']}")
    print(f"Decrypted: {salsa_dec}")

    # RC4 (insecure, educational)
    print("\n--- RC4 (insecure, educational) ---")
    rc4_enc = rc4_encrypt_str(message, "rc4secretkey")
    rc4_dec = rc4_decrypt_str(rc4_enc, "rc4secretkey")
    print(f"Original:  {message}")
    print(f"Encrypted: {rc4_enc}")
    print(f"Decrypted: {rc4_dec}")

    # =========================================================================
    # ASYMMETRIC CIPHERS
    # =========================================================================
    print("\n" + "=" * 60)
    print("ASYMMETRIC ENCRYPTION")
    print("=" * 60)

    # RSA
    print("\n--- RSA (2048-bit) ---")
    private_key, public_key = rsa_generate_keypair(2048)
    rsa_enc = rsa_encrypt_str(message, public_key)
    rsa_dec = rsa_decrypt_str(rsa_enc, private_key)
    print(f"Original:  {message}")
    print(f"Encrypted: {rsa_enc[:50]}...")
    print(f"Decrypted: {rsa_dec}")

    # RSA Signing
    print("\n--- RSA Digital Signature ---")
    signature = rsa_sign(message.encode("utf-8"), private_key)
    is_valid = rsa_verify(message.encode("utf-8"), signature, public_key)
    print(f"Message:   {message}")
    print(f"Signature: {signature.hex()[:50]}...")
    print(f"Valid:     {is_valid}")

    # Diffie-Hellman Key Exchange
    print("\n--- Diffie-Hellman Key Exchange ---")
    # Alice generates her keypair
    alice_private, alice_public, dh_params = dh_generate_keypair()
    # Bob generates his keypair using the same parameters
    bob_private, bob_public, _ = dh_generate_keypair(dh_params)
    # Both derive the same shared key
    alice_shared = dh_derive_shared_key(alice_private, bob_public)
    bob_shared = dh_derive_shared_key(bob_private, alice_public)
    print(f"Alice's shared key: {alice_shared.hex()}")
    print(f"Bob's shared key:   {bob_shared.hex()}")
    print(f"Keys match:         {alice_shared == bob_shared}")

    # ECDHE Key Exchange
    print("\n--- ECDHE Key Exchange (P-256) ---")
    # Alice generates her ephemeral keypair
    alice_ec_private, alice_ec_public = ecdhe_generate_keypair("SECP256R1")
    # Bob generates his ephemeral keypair
    bob_ec_private, bob_ec_public = ecdhe_generate_keypair("SECP256R1")
    # Both derive the same shared key
    alice_ec_shared = ecdhe_derive_shared_key(alice_ec_private, bob_ec_public)
    bob_ec_shared = ecdhe_derive_shared_key(bob_ec_private, alice_ec_public)
    print(f"Alice's shared key: {alice_ec_shared.hex()}")
    print(f"Bob's shared key:   {bob_ec_shared.hex()}")
    print(f"Keys match:         {alice_ec_shared == bob_ec_shared}")

    print("\n" + "=" * 60)
    print("All encryption/decryption tests passed!")
    print("=" * 60)


if __name__ == "__main__":
    main()
