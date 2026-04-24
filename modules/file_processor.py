"""
modules/file_processor.py
--------------------------
File splitting and merging for the secure LMS.

Responsibilities
----------------
- Split a plaintext file into N fixed-size binary chunks before encryption.
- Reassemble ordered chunks back into the original file after decryption.
- Resolve the expected chunk file paths for a stored upload.

Workflow position
-----------------
  UPLOAD  : split_file() → encrypt each chunk → store .enc files
  DOWNLOAD: fetch .enc files → decrypt each → merge_chunks() → verify hash

Design notes
------------
- Chunks are written as plain binary files named chunk_0, chunk_1, …
  The caller (main.py) is responsible for encrypting them and then deleting
  the plaintext chunk files so they don't linger on disk.
- The last chunk will be smaller than CHUNK_SIZE_BYTES if the file size is
  not an exact multiple — this is normal and handled transparently.
- All path construction is centralised in get_chunk_paths() so the upload
  and download pipelines use identical naming logic.
"""

import os
from pathlib import Path
from config import CHUNK_SIZE_BYTES


# ── Split ─────────────────────────────────────────────────────────────────────

def split_file(
    file_path: str,
    output_dir: str,
    chunk_size: int = CHUNK_SIZE_BYTES,
) -> list[str]:
    """
    Split a file into fixed-size binary chunks and write them to *output_dir*.

    Chunk filenames: chunk_0, chunk_1, chunk_2, …
    The final chunk may be smaller than *chunk_size* if the file does not
    divide evenly.

    Parameters
    ----------
    file_path  : Path to the plaintext source file.
    output_dir : Directory where chunk files will be written (created if needed).
    chunk_size : Size of each chunk in bytes (default 64 KB from config).

    Returns
    -------
    List of absolute paths to the written chunk files, in order.

    Raises
    ------
    FileNotFoundError — if *file_path* does not exist.
    ValueError        — if *chunk_size* is not a positive integer.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Source file not found: {file_path}")
    if chunk_size <= 0:
        raise ValueError(f"chunk_size must be positive, got {chunk_size}")

    os.makedirs(output_dir, exist_ok=True)
    chunk_paths: list[str] = []
    index = 0

    with open(file_path, "rb") as src:
        while True:
            data = src.read(chunk_size)
            if not data:
                break
            chunk_name = f"chunk_{index}"
            chunk_path = os.path.join(output_dir, chunk_name)
            with open(chunk_path, "wb") as dst:
                dst.write(data)
            chunk_paths.append(chunk_path)
            index += 1

    return chunk_paths


# ── Merge ─────────────────────────────────────────────────────────────────────

def merge_chunks(chunk_paths: list[str], output_path: str) -> None:
    """
    Concatenate a list of chunk files into a single output file.

    Chunks must be provided IN ORDER (chunk_0 first, then chunk_1, etc.).
    The output directory is created automatically if it does not exist.

    Parameters
    ----------
    chunk_paths : Ordered list of paths to the decrypted chunk files.
    output_path : Destination path for the reassembled file.

    Raises
    ------
    FileNotFoundError — if any chunk path in the list does not exist.
    ValueError        — if chunk_paths is empty.
    """
    if not chunk_paths:
        raise ValueError("chunk_paths is empty — nothing to merge.")

    for path in chunk_paths:
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Chunk file missing during merge: {path}")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    with open(output_path, "wb") as dst:
        for path in chunk_paths:
            with open(path, "rb") as src:
                dst.write(src.read())


# ── Path resolution ───────────────────────────────────────────────────────────

def get_chunk_paths(
    storage_dir: str,
    username: str,
    filename: str,
    count: int,
    encrypted: bool = True,
) -> list[str]:
    """
    Build the ordered list of expected chunk file paths for a given upload.

    This is a pure path-resolver — it does not read or write any files.
    Both the upload and download pipelines call this function to ensure they
    use identical naming conventions.

    Parameters
    ----------
    storage_dir : Root storage directory (config.STORAGE_DIR).
    username    : Owner of the file.
    filename    : Original filename (e.g. "report.pdf").
    count       : Total number of chunks (from the file_records table).
    encrypted   : If True, appends ".enc" extension (used for stored chunks).
                  If False, returns bare "chunk_N" names (used for temp files
                  during decryption before merge).

    Returns
    -------
    List of chunk paths in ascending order: [chunk_0.enc, chunk_1.enc, …]
    """
    # Strip the extension from the original filename to use as a safe directory name.
    base_name = Path(filename).stem
    chunks_dir = os.path.join(storage_dir, username, "chunks", base_name)
    ext = ".enc" if encrypted else ""
    return [
        os.path.join(chunks_dir, f"chunk_{i}{ext}")
        for i in range(count)
    ]


def get_chunks_dir(storage_dir: str, username: str, filename: str) -> str:
    """
    Return the directory path where encrypted chunks for *filename* are stored.

    Parameters
    ----------
    storage_dir : Root storage directory.
    username    : Owner of the file.
    filename    : Original filename.

    Returns
    -------
    Absolute path string to the chunks sub-directory.
    """
    base_name = Path(filename).stem
    return os.path.join(storage_dir, username, "chunks", base_name)
