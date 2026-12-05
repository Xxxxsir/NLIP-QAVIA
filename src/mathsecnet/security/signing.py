"""Signature algorithms. A public key names its own algorithm, so a verifier never takes the algorithm from a message.

Public keys are written as lowercase hex of the raw key. Ed25519 keys stay untagged, exactly as before
algorithms became selectable; every other algorithm is tagged '<algorithm>:<hex>'. Signatures are
plain hex: the key that verifies them fixes their algorithm. Ed25519 private key files keep the raw
32 bytes; other private keys are stored as PKCS#8 PEM, which names its algorithm.
"""
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

ED25519 = 'ed25519'
ML_DSA_65 = 'ml-dsa-65'  # post-quantum, FIPS 204
KEY_ALGORITHMS = (ED25519, ML_DSA_65)


class UnsupportedKeyAlgorithm(ValueError):
    """A public key tagged with an algorithm this implementation does not provide."""


def configured_key_algorithm():
    """Algorithm for keys generated from now on (MATHSECNET_KEY_ALGORITHM); existing keys keep theirs."""
    key_algorithm = os.environ.get('MATHSECNET_KEY_ALGORITHM', ED25519)
    if key_algorithm not in KEY_ALGORITHMS:
        raise UnsupportedKeyAlgorithm(key_algorithm)
    return key_algorithm


def generate_private_key(key_algorithm):
    if key_algorithm == ED25519:
        return Ed25519PrivateKey.generate()
    if key_algorithm == ML_DSA_65:
        return MLDSA65PrivateKey.generate()
    raise UnsupportedKeyAlgorithm(key_algorithm)


def private_key_file_bytes(private_key):
    if isinstance(private_key, Ed25519PrivateKey):
        return private_key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def load_private_key_file_bytes(file_bytes):
    if file_bytes.startswith(b'-----BEGIN'):
        return serialization.load_pem_private_key(file_bytes, password=None)
    return Ed25519PrivateKey.from_private_bytes(file_bytes)


def public_key_text(public_key):
    raw_public_key_hex = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    if isinstance(public_key, Ed25519PublicKey):
        return raw_public_key_hex
    return ML_DSA_65 + ':' + raw_public_key_hex


def load_public_key(public_key_text):
    """Raises UnsupportedKeyAlgorithm for an unknown algorithm tag and ValueError for a malformed key."""
    if not isinstance(public_key_text, str):
        raise ValueError('a public key is a string')
    if ':' not in public_key_text:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_text))
    key_algorithm, raw_public_key_hex = public_key_text.split(':', 1)
    if key_algorithm == ML_DSA_65:
        return MLDSA65PublicKey.from_public_bytes(bytes.fromhex(raw_public_key_hex))
    raise UnsupportedKeyAlgorithm(key_algorithm)
