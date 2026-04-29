"""
LSB Image Steganography
Hides arbitrary bytes inside a PNG by replacing the least significant
bit of each pixel colour channel. A 4-byte big-endian length header is
prepended to the payload so extraction is self-contained.
"""

from PIL import Image


def embed(image_path: str, secret: bytes, output_path: str) -> None:
    img = Image.open(image_path).convert('RGB')
    pixels = list(img.getdata())

    header = len(secret).to_bytes(4, 'big')
    payload = header + secret
    bits = _to_bits(payload)

    capacity = len(pixels) * 3
    if len(bits) > capacity:
        raise ValueError(
            f"Cover image can hold {capacity // 8} bytes; "
            f"tried to embed {len(payload)}."
        )

    flat = []
    for r, g, b in pixels:
        flat.extend([r, g, b])

    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | bit

    new_pixels = [
        (flat[i], flat[i + 1], flat[i + 2])
        for i in range(0, len(flat), 3)
    ]
    out = Image.new('RGB', img.size)
    out.putdata(new_pixels)
    out.save(output_path, 'PNG')


def extract(image_path: str, n_bytes: int = None) -> bytes:
    img = Image.open(image_path).convert('RGB')
    pixels = list(img.getdata())

    flat = []
    for r, g, b in pixels:
        flat.extend([r, g, b])

    # Read the 4-byte length header (32 LSBs)
    length = _bits_to_int([flat[i] & 1 for i in range(32)])

    # Read the secret bytes
    secret_bits = [flat[i] & 1 for i in range(32, 32 + length * 8)]
    result = _to_bytes(secret_bits)

    if n_bytes is not None and len(result) != n_bytes:
        raise ValueError(
            f"Extracted {len(result)} bytes but expected {n_bytes}."
        )
    return result


# ── helpers ────────────────────────────────────────────────────────────────

def _to_bits(data: bytes) -> list:
    bits = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def _to_bytes(bits: list) -> bytes:
    out = []
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        out.append(byte)
    return bytes(out)


def _bits_to_int(bits: list) -> int:
    val = 0
    for bit in bits:
        val = (val << 1) | bit
    return val
