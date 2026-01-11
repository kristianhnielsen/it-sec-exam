"""Diffie-Hellman (DH) key exchange."""

from typing import Optional
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend


# Pre-defined safe DH parameters (RFC 3526 - 2048-bit MODP Group)
def dh_generate_parameters(key_size: int = 2048):
    """
    Generate DH parameters.

    Args:
        key_size: Key size in bits (1024, 2048, 4096). Default is 2048.

    Returns:
        DH parameters object

    Note: This is a slow operation. Consider using pre-generated parameters.
    """
    parameters = dh.generate_parameters(
        generator=2, key_size=key_size, backend=default_backend()
    )
    return parameters


def dh_generate_keypair(parameters=None):
    """
    Generate a DH key pair.

    Args:
        parameters: DH parameters. If None, generates new 2048-bit parameters.

    Returns:
        Tuple of (private_key, public_key, parameters)
    """
    if parameters is None:
        parameters = dh_generate_parameters()

    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()

    return private_key, public_key, parameters


def dh_derive_shared_key(
    private_key,
    peer_public_key,
    key_length: int = 32,
    salt: Optional[bytes] = None,
    info: bytes = b"dh-shared-key",
) -> bytes:
    """
    Derive a shared secret key from DH key exchange.

    Args:
        private_key: Your DH private key
        peer_public_key: The other party's DH public key
        key_length: Desired length of derived key in bytes (default 32 for AES-256)
        salt: Optional salt for HKDF
        info: Optional context info for HKDF

    Returns:
        Derived shared key
    """
    # Perform the DH key exchange
    shared_secret = private_key.exchange(peer_public_key)

    # Derive a key using HKDF
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=key_length,
        salt=salt,
        info=info,
        backend=default_backend(),
    ).derive(shared_secret)

    return derived_key


def dh_export_public_key(public_key, format: str = "PEM") -> bytes:
    """
    Export DH public key to PEM or DER format.

    Args:
        public_key: DH public key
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


def dh_export_parameters(parameters, format: str = "PEM") -> bytes:
    """
    Export DH parameters to PEM or DER format.

    Args:
        parameters: DH parameters
        format: "PEM" or "DER"

    Returns:
        Serialized parameters
    """
    encoding = (
        serialization.Encoding.PEM if format == "PEM" else serialization.Encoding.DER
    )
    return parameters.parameter_bytes(
        encoding=encoding, format=serialization.ParameterFormat.PKCS3
    )


def dh_load_public_key(key_data: bytes):
    """
    Load DH public key from PEM or DER format.

    Args:
        key_data: Serialized public key

    Returns:
        DH public key object
    """
    try:
        return serialization.load_pem_public_key(key_data, backend=default_backend())
    except Exception:
        return serialization.load_der_public_key(key_data, backend=default_backend())


def dh_load_parameters(param_data: bytes):
    """
    Load DH parameters from PEM or DER format.

    Args:
        param_data: Serialized parameters

    Returns:
        DH parameters object
    """
    try:
        return serialization.load_pem_parameters(param_data, backend=default_backend())
    except Exception:
        return serialization.load_der_parameters(param_data, backend=default_backend())
