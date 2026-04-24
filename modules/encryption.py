"""
modules/encryption.py
---------------------
AES-256-CBC and Blowfish-CBC symmetric encryption for the secure LMS.

Responsibilities
----------------
- Generate a cryptographically secure random key.
- Encrypt a bytes object (a single file chunk) with AES or Blowfish.
- Decrypt a previously encrypted bytes object.

Design notes
------------
- Both ciphers use CBC mode with a random IV generated fresh for every
  encrypt call.  The IV is prepended to the ciphertext so the decrypt
  function can extract it without any separate storage.

  Ciphertext layout:
      [ IV (16 bytes AES / 8 bytes Blowfish) ][ encrypted payload ]

- PKCS7 padding (via pycryptodome's Crypto.Util.Padding) ensures the
  plaintext is always a multiple of the block size before encryption.
  Padding is removed automatically during decryption.

- The key is NEVER written to disk. It is generated in memory, immediately
  embedded into a PNG via LSB steganography (steganography.py), and then
  used in-memory here.  This module has no knowledge of how the key is stored.

- pycryptodome is used (not pycrypto).  Import path is `Crypto.*`.

Block sizes
-----------
  AES       : 16 bytes
  Blowfish  : 8 bytes
"""

import os
from Crypto.Cipher import AES, Blowfish
from Crypto.Util.Padding import pad, unpad

from config import DEFAULT_CIPHER, KEY_BYTE_LENGTH


# ── Key generation ────────────────────────────────────────────────────────────

def generate_key(length: int = KEY_BYTE_LENGTH) -> bytes:
    """
    Generate a cryptographically secure random key using os.urandom.

    Parameters
    ----------
    length : Key length in bytes (default 32 → 256-bit key).

    Returns
    -------
    Raw bytes of the requested length.

    Security note
    -------------
    os.urandom() delegates to the operating system's CSPRNG (/dev/urandom on
    macOS/Linux, CryptGenRandom on Windows). This is the correct source for
    key material — do NOT use random or secrets for this purpose.
    """
    return os.urandom(length)


# ── AES-256-CBC ───────────────────────────────────────────────────────────────

def _aes_encrypt(data: bytes, key: bytes) -> bytes:
    """
    Encrypt *data* with AES-256-CBC.

    Returns
    -------
    16-byte random IV  +  PKCS7-padded ciphertext.
    """
    iv = os.urandom(AES.block_size)          # 16 random bytes, unique per call
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = pad(data, AES.block_size)
    return iv + cipher.encrypt(padded)


def _aes_decrypt(data: bytes, key: bytes) -> bytes:
    """
    Decrypt AES-256-CBC ciphertext produced by _aes_encrypt.

    Parameters
    ----------
    data : IV (first 16 bytes) + ciphertext (remaining bytes).
    key  : Same 32-byte key used during encryption.

    Returns
    -------
    Original plaintext bytes with padding removed.
    """
    iv = data[:AES.block_size]
    ciphertext = data[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)


# ── Blowfish-CBC ──────────────────────────────────────────────────────────────

# Blowfish block size is 8 bytes.
_BLOWFISH_BLOCK_SIZE = 8


def _blowfish_encrypt(data: bytes, key: bytes) -> bytes:
    """
    Encrypt *data* with Blowfish-CBC.

    Returns
    -------
    8-byte random IV  +  PKCS7-padded ciphertext.
    """
    iv = os.urandom(_BLOWFISH_BLOCK_SIZE)
    cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
    padded = pad(data, _BLOWFISH_BLOCK_SIZE)
    return iv + cipher.encrypt(padded)


def _blowfish_decrypt(data: bytes, key: bytes) -> bytes:
    """
    Decrypt Blowfish-CBC ciphertext produced by _blowfish_encrypt.

    Parameters
    ----------
    data : IV (first 8 bytes) + ciphertext (remaining bytes).
    key  : Same key used during encryption.

    Returns
    -------
    Original plaintext bytes with padding removed.
    """
    iv = data[:_BLOWFISH_BLOCK_SIZE]
    ciphertext = data[_BLOWFISH_BLOCK_SIZE:]
    cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), _BLOWFISH_BLOCK_SIZE)


# ── Public API ────────────────────────────────────────────────────────────────

def encrypt_chunk(data: bytes, key: bytes, cipher: str = DEFAULT_CIPHER) -> bytes:
    """
    Encrypt a single file chunk using the specified cipher.

    Parameters
    ----------
    data   : Plaintext bytes of the chunk (produced by file_processor.split_file).
    key    : 32-byte encryption key (from generate_key, held in memory only).
    cipher : "AES" (default) or "BLOWFISH".

    Returns
    -------
    Encrypted bytes (IV prepended) ready to write to disk as a .enc file.

    Raises
    ------
    ValueError — if an unsupported cipher name is provided.
    """
    cipher_upper = cipher.upper()
    if cipher_upper == "AES":
        return _aes_encrypt(data, key)
    elif cipher_upper == "BLOWFISH":
        return _blowfish_encrypt(data, key)
    else:
        raise ValueError(
            f"Unsupported cipher '{cipher}'. Choose 'AES' or 'BLOWFISH'."
        )


def decrypt_chunk(data: bytes, key: bytes, cipher: str = DEFAULT_CIPHER) -> bytes:
    """
    Decrypt a single encrypted chunk (.enc file content).

    Parameters
    ----------
    data   : Encrypted bytes (IV + ciphertext) read from a .enc file.
    key    : 32-byte key extracted from the steganographic image (in memory).
    cipher : Must match the cipher used during encryption.

    Returns
    -------
    Original plaintext bytes for this chunk.

    Raises
    ------
    ValueError — if an unsupported cipher name is provided.
    """
    cipher_upper = cipher.upper()
    if cipher_upper == "AES":
        return _aes_decrypt(data, key)
    elif cipher_upper == "BLOWFISH":
        return _blowfish_decrypt(data, key)
    else:
        raise ValueError(
            f"Unsupported cipher '{cipher}'. Choose 'AES' or 'BLOWFISH'."
        )
