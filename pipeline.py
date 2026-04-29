"""
Pipeline — register / encrypt_file / decrypt_file

register()       Generate a random 128-bit key, embed it into a cover
                 image using LSB steganography, return the key.

encrypt_file()   Split the file into 4 parts, encrypt each part with a
                 different cipher (AES → Blowfish → RC6 → BRA) using the
                 key recovered from the stego image.  Returns encrypted
                 parts + SHA1 of the original plaintext.

decrypt_file()   Recover the key from the stego image, decrypt every
                 part with its corresponding cipher, reassemble, and
                 verify SHA1 integrity.
"""

import os

from crypto import aes_cipher, blowfish_cipher, rc6_cipher, bra_cipher
from stego.lsb import embed, extract
from integrity.sha1_check import hash_bytes, verify

KEY_SIZE = 16
N_PARTS = 4

_CIPHERS = [
    ('AES',      aes_cipher),
    ('Blowfish', blowfish_cipher),
    ('RC6',      rc6_cipher),
    ('BRA',      bra_cipher),
]


def register(cover_img_path: str, output_stego_path: str) -> bytes:
    """Embed a freshly-generated random key into the cover image."""
    key = os.urandom(KEY_SIZE)
    embed(cover_img_path, key, output_stego_path)
    return key


def encrypt_file(file_path: str, stego_img_path: str) -> dict:
    """
    Returns:
        {
          'parts':   list of encrypted bytes (one per cipher),
          'sha1':    hex SHA1 of the original plaintext,
          'ciphers': list of cipher names matching each part,
        }
    """
    with open(file_path, 'rb') as f:
        data = f.read()

    original_sha1 = hash_bytes(data)
    key = extract(stego_img_path, KEY_SIZE)

    parts_plain = _split(data, N_PARTS)

    encrypted_parts = []
    cipher_names = []
    for plain_part, (name, mod) in zip(parts_plain, _CIPHERS):
        encrypted_parts.append(mod.encrypt(plain_part, key))
        cipher_names.append(name)

    return {
        'parts':   encrypted_parts,
        'sha1':    original_sha1,
        'ciphers': cipher_names,
    }


def decrypt_file(
    parts: list,
    ciphers: list,
    stego_img_path: str,
    expected_sha1: str,
) -> bytes:
    """Decrypt all parts, reassemble, and verify SHA1."""
    key = extract(stego_img_path, KEY_SIZE)
    cipher_map = {name: mod for name, mod in _CIPHERS}

    decrypted_parts = []
    for enc_part, name in zip(parts, ciphers):
        decrypted_parts.append(cipher_map[name].decrypt(enc_part, key))

    data = b''.join(decrypted_parts)
    if not verify(data, expected_sha1):
        raise ValueError("SHA1 integrity check FAILED — data may be corrupted.")
    return data


# ── helpers ────────────────────────────────────────────────────────────────

def _split(data: bytes, n: int) -> list:
    """Split data into n roughly-equal parts; remainder goes in the last part."""
    size = max(1, len(data) // n)
    parts = []
    for i in range(n):
        if i < n - 1:
            parts.append(data[i * size:(i + 1) * size])
        else:
            parts.append(data[i * size:])
    return parts
