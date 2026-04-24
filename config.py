"""
config.py
---------
Single source of truth for all project-wide constants.
No business logic lives here — import this module everywhere
to avoid magic numbers and scattered path strings.
"""

import os

# ── Project root (absolute path, resolved relative to this file) ─────────────
BASE_DIR: str = os.path.dirname(os.path.abspath(__file__))

# ── Storage ──────────────────────────────────────────────────────────────────
# Simulates a cloud bucket. Each user gets a subdirectory inside.
STORAGE_DIR: str = os.path.join(BASE_DIR, "storage")

# ── Assets ───────────────────────────────────────────────────────────────────
ASSETS_DIR: str = os.path.join(BASE_DIR, "assets")
# Default PNG carrier image for LSB steganography.
# Must be a lossless PNG — JPEG compression destroys LSB data.
CARRIER_IMAGE: str = os.path.join(ASSETS_DIR, "carrier.png")

# ── Database ──────────────────────────────────────────────────────────────────
DB_DIR: str = os.path.join(BASE_DIR, "db")
# SQLite database file — lives entirely on the local filesystem.
# No server, no installation beyond Python's built-in sqlite3 module.
DB_PATH: str = os.path.join(DB_DIR, "lms.db")

# ── File Processing ───────────────────────────────────────────────────────────
# Size of each plaintext chunk before encryption (64 KB).
CHUNK_SIZE_BYTES: int = 64 * 1024  # 65536 bytes

# ── Encryption ────────────────────────────────────────────────────────────────
# Supported values: "AES" | "BLOWFISH"
DEFAULT_CIPHER: str = "AES"
# Key length in bytes: 32 bytes → 256-bit key for both AES-256 and Blowfish.
KEY_BYTE_LENGTH: int = 32

# ── Hashing ───────────────────────────────────────────────────────────────────
HASH_ALGORITHM: str = "sha256"

# ── Subdirectory names inside each user's storage folder ──────────────────────
CHUNKS_SUBDIR: str = "chunks"    # stores .enc encrypted chunk files
HASHES_SUBDIR: str = "hashes"   # stores .hash integrity files
STEGO_SUBDIR: str = "stego"     # stores the steganographic PNG containing the key
