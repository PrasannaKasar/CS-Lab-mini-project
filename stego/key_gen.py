"""
LSB-based Symmetric Key Generation  (Table 1 from the paper)
Derives a key by comparing each bit of a user-supplied message against
the two LSBs of successive pixel channel values using three rules:

  Rule 1: msg_bit == bit_pos0  →  key_bit = 0
  Rule 2: msg_bit != bit_pos0  AND  msg_bit == bit_pos1  →  key_bit = 1
  Rule 3: otherwise  →  key_bit = 0

The resulting key bits are collected until the desired key length is reached.
"""

from PIL import Image


def derive_key(image_path: str, message: bytes, key_len: int = 16) -> bytes:
    img = Image.open(image_path).convert('RGB')
    pixels = list(img.getdata())

    flat = []
    for r, g, b in pixels:
        flat.extend([r, g, b])

    # Flatten message into bits
    msg_bits = []
    for byte in message:
        for shift in range(7, -1, -1):
            msg_bits.append((byte >> shift) & 1)

    needed = key_len * 8
    if len(msg_bits) < needed:
        # Repeat message bits to fill needed length
        msg_bits = (msg_bits * ((needed // len(msg_bits)) + 1))[:needed]

    if len(flat) < needed:
        raise ValueError("Image too small to derive the requested key length.")

    key_bits = []
    for idx in range(needed):
        msg_bit = msg_bits[idx]
        channel = flat[idx]
        bit_pos0 = channel & 1          # LSB
        bit_pos1 = (channel >> 1) & 1   # second-least-significant bit

        if msg_bit == bit_pos0:         # Rule 1
            key_bits.append(0)
        elif msg_bit == bit_pos1:       # Rule 2
            key_bits.append(1)
        else:                           # Rule 3
            key_bits.append(0)

    # Pack bits into bytes
    key_bytes = []
    for i in range(0, len(key_bits), 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | key_bits[i + j]
        key_bytes.append(byte)
    return bytes(key_bytes)
