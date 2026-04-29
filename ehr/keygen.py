import os

from cryptography.hazmat.primitives.asymmetric.ec import (
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from crypto.ecc import generate_key_pair

_KEYS_ROOT = os.path.join(os.path.dirname(os.path.dirname(__file__)), "keys")


def _key_dir(name: str, role: str) -> str:
    return os.path.join(_KEYS_ROOT, role, name)


def generate_and_save(name: str, role: str) -> None:
    """Generate an ECC P-256 key pair and save PEM files under keys/{role}/{name}/."""
    key_dir = _key_dir(name, role)
    priv_path = os.path.join(key_dir, "private.pem")
    pub_path = os.path.join(key_dir, "public.pem")

    if os.path.exists(priv_path) and os.path.exists(pub_path):
        return

    os.makedirs(key_dir, exist_ok=True)
    private_key, public_key = generate_key_pair()

    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))

    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))


def load_private_key(name: str, role: str) -> EllipticCurvePrivateKey:
    path = os.path.join(_key_dir(name, role), "private.pem")
    with open(path, "rb") as f:
        return load_pem_private_key(f.read(), password=None)


def load_public_key(name: str, role: str) -> EllipticCurvePublicKey:
    path = os.path.join(_key_dir(name, role), "public.pem")
    with open(path, "rb") as f:
        return load_pem_public_key(f.read())
