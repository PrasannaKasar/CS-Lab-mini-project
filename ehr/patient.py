import base64
import json
import os

from crypto import aes_cipher
from crypto.ecc import (
    b64_to_pub_key,
    ecdh_shared_secret,
    ecdsa_verify,
    hkdf_derive,
)
from ehr.keygen import load_private_key, load_public_key


def _build_payload(sender: str, recipient: str, timestamp: str,
                   filename: str, enc_bytes: bytes, key_bytes: bytes) -> bytes:
    meta = f"{sender}\n{recipient}\n{timestamp}\n{filename}\n".encode()
    return meta + enc_bytes + key_bytes


def download_and_decrypt(
    enc_path: str,
    key_path: str,
    sig_path: str,
    recipient_name: str,
    sender_name: str,
    output_dir: str = "output",
) -> str:
    """
    Verify signature and decrypt an EHR record from three cloud files.

    Raises ValueError if the digital signature is invalid.
    Returns the path to the decrypted output file.
    """
    with open(enc_path, "rb") as f:
        enc_bytes = f.read()
    with open(key_path, "rb") as f:
        key_bytes = f.read()
    with open(sig_path) as f:
        sig_data = json.load(f)

    # ── 1. Verify signature over both .enc and .key files ────────────────
    sender_pub = load_public_key(sender_name, "staff")
    payload = _build_payload(
        sig_data["sender"], sig_data["recipient"],
        sig_data["timestamp"], sig_data["original_filename"],
        enc_bytes, key_bytes,
    )
    signature = base64.b64decode(sig_data["signature"])
    if not ecdsa_verify(sender_pub, payload, signature):
        raise ValueError("Signature verification failed: file may have been tampered with.")

    # ── 2. Unwrap the AES session key using patient's ECC private key ─────
    key_data = json.loads(key_bytes)
    recipient_priv = load_private_key(recipient_name, "patients")
    eph_pub = b64_to_pub_key(key_data["ephemeral_pub_key"])
    shared_secret = ecdh_shared_secret(recipient_priv, eph_pub)
    wrapping_key = hkdf_derive(shared_secret, length=16)
    encrypted_aes_key = base64.b64decode(key_data["encrypted_aes_key"])
    aes_session_key = aes_cipher.decrypt(encrypted_aes_key, wrapping_key)

    # ── 3. Decrypt the EHR data ───────────────────────────────────────────
    # enc_bytes is now raw binary containing IV + ciphertext
    plaintext = aes_cipher.decrypt(enc_bytes, aes_session_key)

    os.makedirs(output_dir, exist_ok=True)
    out_path = os.path.join(output_dir, sig_data["original_filename"])
    with open(out_path, "wb") as f:
        f.write(plaintext)

    return out_path
