"""RSA (Rivest–Shamir–Adleman) encryption, decryption, and signing."""

import base64
from typing import Optional
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend


def rsa_generate_keypair(key_size: int = 2048) -> tuple:
    """
    Generate an RSA key pair.

    Args:
        key_size: Key size in bits (1024, 2048, 4096). Default is 2048.

    Returns:
        Tuple of (private_key, public_key)
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=key_size, backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


def rsa_encrypt(plaintext: bytes, public_key) -> bytes:
    """
    Encrypt data using RSA public key with OAEP padding.

    Args:
        plaintext: Data to encrypt (max size depends on key size)
        public_key: RSA public key

    Returns:
        Encrypted ciphertext
    """
    ciphertext = public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return ciphertext


def rsa_decrypt(ciphertext: bytes, private_key) -> bytes:
    """
    Decrypt data using RSA private key.

    Args:
        ciphertext: Encrypted data
        private_key: RSA private key

    Returns:
        Decrypted plaintext
    """
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return plaintext


def rsa_encrypt_str(plaintext: str, public_key) -> str:
    """
    Encrypt a string using RSA and return base64 encoded result.

    Args:
        plaintext: String to encrypt
        public_key: RSA public key

    Returns:
        Base64 encoded ciphertext
    """
    ciphertext = rsa_encrypt(plaintext.encode("utf-8"), public_key)
    return base64.b64encode(ciphertext).decode("utf-8")


def rsa_decrypt_str(ciphertext_b64: str, private_key) -> str:
    """
    Decrypt a base64 encoded RSA ciphertext to string.

    Args:
        ciphertext_b64: Base64 encoded ciphertext
        private_key: RSA private key

    Returns:
        Decrypted string
    """
    ciphertext = base64.b64decode(ciphertext_b64)
    plaintext = rsa_decrypt(ciphertext, private_key)
    return plaintext.decode("utf-8")


def rsa_sign(message: bytes, private_key) -> bytes:
    """
    Sign a message using RSA private key.

    Args:
        message: Message to sign
        private_key: RSA private key

    Returns:
        Signature bytes
    """
    signature = private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )
    return signature


def rsa_verify(message: bytes, signature: bytes, public_key) -> bool:
    """
    Verify an RSA signature.

    Args:
        message: Original message
        signature: Signature to verify
        public_key: RSA public key

    Returns:
        True if signature is valid, False otherwise
    """
    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def rsa_export_public_key(public_key, format: str = "PEM") -> bytes:
    """
    Export RSA public key to PEM or DER format.

    Args:
        public_key: RSA public key
        format: "PEM" or "DER"

    Returns:
        Serialized public key
    """
    encoding = (
        serialization.Encoding.PEM if format == "PEM" else serialization.Encoding.DER
    )
    return public_key.public_bytes(
        encoding=encoding, format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def rsa_export_private_key(
    private_key, password: Optional[bytes] = None, format: str = "PEM"
) -> bytes:
    """
    Export RSA private key to PEM or DER format.

    Args:
        private_key: RSA private key
        password: Optional password for encryption
        format: "PEM" or "DER"

    Returns:
        Serialized private key
    """
    encoding = (
        serialization.Encoding.PEM if format == "PEM" else serialization.Encoding.DER
    )
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=encoding,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def rsa_load_public_key(key_data: bytes):
    """
    Load RSA public key from PEM or DER format.

    Args:
        key_data: Serialized public key

    Returns:
        RSA public key object
    """
    try:
        return serialization.load_pem_public_key(key_data, backend=default_backend())
    except Exception:
        return serialization.load_der_public_key(key_data, backend=default_backend())


def rsa_load_private_key(key_data: bytes, password: Optional[bytes] = None):
    """
    Load RSA private key from PEM or DER format.

    Args:
        key_data: Serialized private key
        password: Password if key is encrypted

    Returns:
        RSA private key object
    """
    try:
        return serialization.load_pem_private_key(
            key_data, password=password, backend=default_backend()
        )
    except Exception:
        return serialization.load_der_private_key(
            key_data, password=password, backend=default_backend()
        )
