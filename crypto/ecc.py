import base64
import os

from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDH,
    ECDSA,
    SECP256R1,
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
    generate_private_key,
)
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
)


def generate_key_pair() -> tuple[EllipticCurvePrivateKey, EllipticCurvePublicKey]:
    private_key = generate_private_key(SECP256R1())
    return private_key, private_key.public_key()


def ecdh_shared_secret(private_key: EllipticCurvePrivateKey,
                       peer_public_key: EllipticCurvePublicKey) -> bytes:
    return private_key.exchange(ECDH(), peer_public_key)


def hkdf_derive(shared_secret: bytes, length: int = 16) -> bytes:
    return HKDF(algorithm=SHA256(), length=length, salt=None, info=b"ehr-aes-key").derive(shared_secret)


def ecdsa_sign(private_key: EllipticCurvePrivateKey, data: bytes) -> bytes:
    return private_key.sign(data, ECDSA(SHA256()))


def ecdsa_verify(public_key: EllipticCurvePublicKey, data: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, data, ECDSA(SHA256()))
        return True
    except Exception:
        return False


def pub_key_to_b64(public_key: EllipticCurvePublicKey) -> str:
    der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def b64_to_pub_key(s: str) -> EllipticCurvePublicKey:
    der = base64.b64decode(s)
    return load_der_public_key(der)
