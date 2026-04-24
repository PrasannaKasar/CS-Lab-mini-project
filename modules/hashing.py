"""
modules/hashing.py
------------------
SHA-256 integrity layer for the secure LMS.

Responsibilities
----------------
- Generate a hex SHA-256 digest for a file on disk (streamed, memory-safe).
- Generate a hex SHA-256 digest for an in-memory bytes object.
- Verify a file against a previously stored digest.
- Persist and load digest values to/from .hash files on disk.

Design notes
------------
- hashlib is part of Python's standard library — no external dependency.
- Files are read in 64 KB blocks so arbitrarily large files never load
  fully into memory.
- The hash is always computed on the ORIGINAL plaintext file (before splitting
  and before encryption). This lets us detect tampering regardless of whether
  a single chunk or the reassembled file is modified.
"""

import hashlib
import os
from config import HASH_ALGORITHM, CHUNK_SIZE_BYTES


# ── Core digest functions ─────────────────────────────────────────────────────

def hash_file(file_path: str) -> str:
    """
    Compute and return the SHA-256 hex digest of a file.

    The file is read in CHUNK_SIZE_BYTES blocks so even large files are
    handled without loading the whole content into memory.

    Parameters
    ----------
    file_path : Absolute or relative path to the file to hash.

    Returns
    -------
    64-character lowercase hex digest string.

    Raises
    ------
    FileNotFoundError — if file_path does not exist.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Cannot hash — file not found: {file_path}")

    h = hashlib.new(HASH_ALGORITHM)
    with open(file_path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE_BYTES):
            h.update(chunk)
    return h.hexdigest()


def hash_bytes(data: bytes) -> str:
    """
    Compute and return the SHA-256 hex digest of an in-memory bytes object.

    Parameters
    ----------
    data : Raw bytes to hash.

    Returns
    -------
    64-character lowercase hex digest string.
    """
    return hashlib.new(HASH_ALGORITHM, data).hexdigest()


# ── Verification ──────────────────────────────────────────────────────────────

def verify_file(file_path: str, expected_hash: str) -> bool:
    """
    Recompute the SHA-256 digest of *file_path* and compare it to
    *expected_hash*.

    Parameters
    ----------
    file_path     : Path to the reassembled plaintext file.
    expected_hash : The hex digest stored at upload time.

    Returns
    -------
    True  — digests match; file is intact.
    False — digests differ; file has been tampered with or is corrupted.
    """
    actual_hash = hash_file(file_path)
    return actual_hash.lower() == expected_hash.lower()


# ── Persistence ───────────────────────────────────────────────────────────────

def save_hash(hash_value: str, hash_file_path: str) -> None:
    """
    Write a hex digest string to a plain-text .hash file on disk.

    The directory is created automatically if it does not exist.

    Parameters
    ----------
    hash_value     : 64-char hex digest to persist.
    hash_file_path : Destination path (e.g. storage/alice/hashes/report.hash).
    """
    os.makedirs(os.path.dirname(hash_file_path), exist_ok=True)
    with open(hash_file_path, "w") as f:
        f.write(hash_value)


def load_hash(hash_file_path: str) -> str:
    """
    Read and return the hex digest stored in a .hash file.

    Parameters
    ----------
    hash_file_path : Path to the .hash file written by save_hash().

    Returns
    -------
    64-character hex digest string.

    Raises
    ------
    FileNotFoundError — if the .hash file is missing.
    """
    if not os.path.isfile(hash_file_path):
        raise FileNotFoundError(f"Hash file not found: {hash_file_path}")
    with open(hash_file_path, "r") as f:
        return f.read().strip()
