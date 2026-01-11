"""ECDHE (Elliptic Curve Diffie-Hellman Ephemeral) key exchange."""

from typing import Optional
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend


# Available curves
CURVES = {
    "SECP256R1": ec.SECP256R1(),  # Also known as P-256, most common
    "SECP384R1": ec.SECP384R1(),  # Also known as P-384
    "SECP521R1": ec.SECP521R1(),  # Also known as P-521
    "SECP256K1": ec.SECP256K1(),  # Bitcoin curve
}


def ecdhe_generate_keypair(curve: str = "SECP256R1") -> tuple:
    """
    Generate an ECDHE ephemeral key pair.

    Args:
        curve: Elliptic curve to use. Options:
            - "SECP256R1" (P-256, default, most common)
            - "SECP384R1" (P-384)
            - "SECP521R1" (P-521)
            - "SECP256K1" (Bitcoin curve)

    Returns:
        Tuple of (private_key, public_key)
    """
    if curve not in CURVES:
        raise ValueError(
            f"Unsupported curve: {curve}. Use one of: {list(CURVES.keys())}"
        )

    private_key = ec.generate_private_key(CURVES[curve], backend=default_backend())
    public_key = private_key.public_key()

    return private_key, public_key


def ecdhe_derive_shared_key(
    private_key,
    peer_public_key,
    key_length: int = 32,
    salt: Optional[bytes] = None,
    info: bytes = b"ecdhe-shared-key",
) -> bytes:
    """
    Derive a shared secret key from ECDHE key exchange.

    Args:
        private_key: Your EC private key
        peer_public_key: The other party's EC public key
        key_length: Desired length of derived key in bytes (default 32 for AES-256)
        salt: Optional salt for HKDF
        info: Optional context info for HKDF

    Returns:
        Derived shared key
    """
    # Perform the ECDH key exchange
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)

    # Derive a key using HKDF
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=key_length,
        salt=salt,
        info=info,
        backend=default_backend(),
    ).derive(shared_secret)

    return derived_key


def ecdhe_export_public_key(public_key, format: str = "PEM") -> bytes:
    """
    Export EC public key to PEM or DER format.

    Args:
        public_key: EC public key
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


def ecdhe_export_private_key(
    private_key, password: Optional[bytes] = None, format: str = "PEM"
) -> bytes:
    """
    Export EC private key to PEM or DER format.

    Args:
        private_key: EC private key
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


def ecdhe_load_public_key(key_data: bytes):
    """
    Load EC public key from PEM or DER format.

    Args:
        key_data: Serialized public key

    Returns:
        EC public key object
    """
    try:
        return serialization.load_pem_public_key(key_data, backend=default_backend())
    except Exception:
        return serialization.load_der_public_key(key_data, backend=default_backend())


def ecdhe_load_private_key(key_data: bytes, password: Optional[bytes] = None):
    """
    Load EC private key from PEM or DER format.

    Args:
        key_data: Serialized private key
        password: Password if key is encrypted

    Returns:
        EC private key object
    """
    try:
        return serialization.load_pem_private_key(
            key_data, password=password, backend=default_backend()
        )
    except Exception:
        return serialization.load_der_private_key(
            key_data, password=password, backend=default_backend()
        )


def ecdhe_get_curve_name(public_key) -> str:
    """
    Get the curve name from an EC public key.

    Args:
        public_key: EC public key

    Returns:
        Curve name string
    """
    return public_key.curve.name
