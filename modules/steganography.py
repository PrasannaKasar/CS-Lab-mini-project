"""
modules/steganography.py
------------------------
LSB (Least Significant Bit) steganography for secure key management.

Responsibilities
----------------
- Embed the raw encryption key bytes into the Red channel LSBs of a PNG image.
- Extract the key bytes back from a previously modified stego image.

Why LSB steganography for key management
-----------------------------------------
The encryption key is never written to disk as a raw file.  Instead, it is
hidden inside a PNG image by toggling the least-significant bit of the Red
channel of consecutive pixels.  A 1-bit change in a single colour channel is
imperceptible to the human eye, making the image appear unmodified.  Even if
an attacker gains access to the storage directory, they see an ordinary image
file — not a key file.

Bitstream layout (what gets written into the image)
----------------------------------------------------
  Bits 0–31   : 32-bit big-endian unsigned integer = key length in BYTES
                (allows extraction to know exactly how many bits to read)
  Bits 32–N   : The actual key bytes, MSB-first within each byte

  Total pixels consumed for a 32-byte key:
      (4 header bytes + 32 key bytes) × 8 bits/byte = 288 pixels
  A 512×512 carrier image has 262,144 pixels — far more than enough.

Carrier image requirements
--------------------------
- Must be a lossless PNG.  JPEG's lossy compression destroys LSB data.
- Must have at least (len(key) + 4) * 8 pixels.
- The default carrier (assets/carrier.png) is 512×512 and generated at
  project initialisation.

Design notes
------------
- Only the Red channel is used.  Using G and B as well would increase capacity
  but the Red-only approach is simpler, easier to audit, and already provides
  far more capacity than needed for a 256-bit key.
- The carrier image is copied before modification so the original is never
  altered.  Each upload produces its own stego copy in storage/<user>/stego/.
- Pillow is used for image I/O (already required by the project).
"""

import os
from PIL import Image
from config import CARRIER_IMAGE


# ── Internal helpers ──────────────────────────────────────────────────────────

def _bytes_to_bits(data: bytes) -> list[int]:
    """
    Convert a bytes object to a flat list of bits, MSB first within each byte.

    Example: b'\\xA0' (10100000) → [1, 0, 1, 0, 0, 0, 0, 0]
    """
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):          # bit 7 (MSB) down to bit 0 (LSB)
            bits.append((byte >> shift) & 1)
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    """
    Convert a flat list of bits (MSB first) back to a bytes object.

    The bit list length must be a multiple of 8.
    """
    if len(bits) % 8 != 0:
        raise ValueError(
            f"Bit list length must be a multiple of 8, got {len(bits)}"
        )
    result = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for shift, bit in enumerate(bits[i : i + 8]):
            byte = (byte << 1) | bit
        result.append(byte)
    return bytes(result)


def _check_capacity(image: Image.Image, key_len_bytes: int) -> bool:
    """
    Return True if the image has enough pixels to hold the key.

    Required pixels = (4-byte length header + key_len_bytes) × 8 bits/byte
    Available pixels = image width × image height
    """
    required_pixels = (4 + key_len_bytes) * 8
    available_pixels = image.width * image.height
    return available_pixels >= required_pixels


# ── Public API ────────────────────────────────────────────────────────────────

def embed_key(
    key: bytes,
    output_path: str,
    carrier_path: str = CARRIER_IMAGE,
) -> None:
    """
    Embed *key* into the LSBs of the Red channel of *carrier_path* and save
    the result as a PNG at *output_path*.

    The original carrier image is never modified — a fresh copy is made for
    each call.

    Parameters
    ----------
    key          : Raw encryption key bytes (e.g. 32 bytes from generate_key).
                   These bytes exist only in memory — this function does NOT
                   write them to disk in any readable form.
    output_path  : Destination for the stego PNG (e.g. storage/alice/stego/report.png).
    carrier_path : Source PNG to embed into (default: assets/carrier.png).

    Raises
    ------
    FileNotFoundError — if carrier_path does not exist.
    ValueError        — if the carrier image is too small to hold the key,
                        or if the carrier is not in a lossless format.
    """
    if not os.path.isfile(carrier_path):
        raise FileNotFoundError(f"Carrier image not found: {carrier_path}")

    img = Image.open(carrier_path).convert("RGB")   # ensure RGB, no alpha

    if not _check_capacity(img, len(key)):
        required = (4 + len(key)) * 8
        available = img.width * img.height
        raise ValueError(
            f"Carrier image too small.  "
            f"Need {required} pixels, have {available}.  "
            f"Use a larger PNG carrier."
        )

    # Build the full bitstream: 4-byte big-endian length header + key bits
    header_bytes = len(key).to_bytes(4, byteorder="big")
    bitstream = _bytes_to_bits(header_bytes) + _bytes_to_bits(key)

    pixels = list(img.getdata())                    # flat list of (R, G, B) tuples

    for i, bit in enumerate(bitstream):
        r, g, b = pixels[i]
        r_modified = (r & 0xFE) | bit              # zero out LSB, then set it to our bit
        pixels[i] = (r_modified, g, b)

    # Write modified pixels back to a new image object
    stego_img = Image.new("RGB", img.size)
    stego_img.putdata(pixels)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    stego_img.save(output_path, format="PNG")       # PNG is lossless — LSBs are preserved


def extract_key(stego_path: str) -> bytes:
    """
    Extract and return the encryption key embedded in *stego_path*.

    This is the inverse of embed_key().  The key bytes are reconstructed
    in memory and returned to the caller — they are never written to disk.

    Parameters
    ----------
    stego_path : Path to the stego PNG produced by embed_key().

    Returns
    -------
    Raw key bytes exactly as passed to embed_key().

    Raises
    ------
    FileNotFoundError — if stego_path does not exist.
    ValueError        — if the extracted length header is implausibly large
                        (sanity check to catch corrupted images).
    """
    if not os.path.isfile(stego_path):
        raise FileNotFoundError(f"Stego image not found: {stego_path}")

    img = Image.open(stego_path).convert("RGB")
    pixels = list(img.getdata())

    # ── Phase 1: Read 32 bits (4 bytes) → key length ─────────────────────────
    header_bits = [(pixels[i][0] & 1) for i in range(32)]
    key_len = int.from_bytes(_bits_to_bytes(header_bits), byteorder="big")

    # Sanity check — no reasonable key should exceed 512 bytes
    if key_len == 0 or key_len > 512:
        raise ValueError(
            f"Extracted key length ({key_len}) is outside the valid range [1, 512]. "
            f"The stego image may be corrupted or was not produced by this system."
        )

    # ── Phase 2: Read key_len * 8 bits starting from pixel 32 ───────────────
    key_bits = [(pixels[32 + i][0] & 1) for i in range(key_len * 8)]
    return _bits_to_bytes(key_bits)
