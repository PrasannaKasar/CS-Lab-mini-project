import base64
import json
import os
from datetime import datetime, timezone

from crypto import aes_cipher
from crypto.ecc import (
    ecdh_shared_secret,
    ecdsa_sign,
    generate_key_pair,
    hkdf_derive,
    pub_key_to_b64,
)
from ehr.keygen import load_private_key, load_public_key


def _build_payload(sender: str, recipient: str, timestamp: str,
                   filename: str, enc_bytes: bytes, key_bytes: bytes) -> bytes:
    meta = f"{sender}\n{recipient}\n{timestamp}\n{filename}\n".encode()
    return meta + enc_bytes + key_bytes


def encrypt_and_sign(
    file_path: str,
    sender_name: str,
    recipient_name: str,
    cloud_dir: str = "cloud",
) -> tuple[str, str, str]:
    """
    Encrypt a file for a patient and sign it as a staff member.

    Produces three separate files in cloud/records/<recipient>/:
      <base>.enc  — AES-128-CBC encrypted data
      <base>.key  — AES session key wrapped with patient's ECC public key
      <base>.sig  — ECDSA-SHA256 digital signature over both files

    Returns (enc_path, key_path, sig_path).
    """
    with open(file_path, "rb") as f:
        plaintext = f.read()

    sender_priv = load_private_key(sender_name, "staff")
    recipient_pub = load_public_key(recipient_name, "patients")

    # ── 1. Encrypt data with a fresh random AES-128 session key ──────────
    aes_session_key = os.urandom(16)
    iv_and_ct = aes_cipher.encrypt(plaintext, aes_session_key)
    enc_bytes = iv_and_ct  # Save raw binary instead of JSON/Base64

    # ── 2. Wrap the AES session key with patient's ECC public key ─────────
    eph_priv, eph_pub = generate_key_pair()
    shared_secret = ecdh_shared_secret(eph_priv, recipient_pub)
    wrapping_key = hkdf_derive(shared_secret, length=16)
    encrypted_aes_key = aes_cipher.encrypt(aes_session_key, wrapping_key)
    key_json = {
        "ephemeral_pub_key": pub_key_to_b64(eph_pub),
        "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode(),
    }
    key_bytes = json.dumps(key_json, indent=2).encode()

    # ── 3. Sign both files together ───────────────────────────────────────
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    original_filename = os.path.basename(file_path)
    payload = _build_payload(sender_name, recipient_name, timestamp,
                             original_filename, enc_bytes, key_bytes)
    signature = ecdsa_sign(sender_priv, payload)
    sig_json = {
        "sender": sender_name,
        "recipient": recipient_name,
        "timestamp": timestamp,
        "original_filename": original_filename,
        "signature": base64.b64encode(signature).decode(),
    }
    sig_bytes = json.dumps(sig_json, indent=2).encode()

    # ── 4. Save to cloud ──────────────────────────────────────────────────
    out_dir = os.path.join(cloud_dir, "records", recipient_name)
    os.makedirs(out_dir, exist_ok=True)
    base = f"{timestamp}_{original_filename}"

    enc_path = os.path.join(out_dir, base + ".enc")
    key_path = os.path.join(out_dir, base + ".key")
    sig_path = os.path.join(out_dir, base + ".sig")

    for path, data in ((enc_path, enc_bytes), (key_path, key_bytes), (sig_path, sig_bytes)):
        with open(path, "wb") as f:
            f.write(data)

    return enc_path, key_path, sig_path
