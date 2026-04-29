"""
BRA — Byte Rotation Algorithm
Low-latency symmetric cipher that secures data by rotating bytes within
each 16-byte block. Rotation amount is derived from the key and block index,
making each block's transformation unique.
Reference: Gulhane & Dalvi (2016), "Low Latency for file encryption and
decryption using BRA algorithm for secure transmission of data."
"""

import os

BLOCK_SIZE = 16
KEY_SIZE = 16


def _rotation_for_block(key: bytes, block_idx: int) -> int:
    return (key[block_idx % KEY_SIZE] + block_idx) % BLOCK_SIZE


def _rotate_left(block: bytes, n: int) -> bytes:
    n = n % len(block)
    return block[n:] + block[:n]


def _rotate_right(block: bytes, n: int) -> bytes:
    n = n % len(block)
    return block[len(block) - n:] + block[:len(block) - n]


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _pad(data: bytes) -> bytes:
    n = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([n] * n)


def _unpad(data: bytes) -> bytes:
    n = data[-1]
    return data[:-n]


def encrypt(data: bytes, key: bytes) -> bytes:
    key = (key + b'\x00' * KEY_SIZE)[:KEY_SIZE]
    data = _pad(data)
    iv = os.urandom(BLOCK_SIZE)
    out = [iv]
    prev = iv
    for idx, i in enumerate(range(0, len(data), BLOCK_SIZE)):
        block = _xor16(data[i:i + BLOCK_SIZE], prev)   # CBC mix
        rotation = _rotation_for_block(key, idx)
        enc = _rotate_left(block, rotation)
        out.append(enc)
        prev = enc
    return b''.join(out)


def decrypt(data: bytes, key: bytes) -> bytes:
    key = (key + b'\x00' * KEY_SIZE)[:KEY_SIZE]
    iv = data[:BLOCK_SIZE]
    ciphertext = data[BLOCK_SIZE:]
    out = []
    prev = iv
    for idx, i in enumerate(range(0, len(ciphertext), BLOCK_SIZE)):
        block = ciphertext[i:i + BLOCK_SIZE]
        rotation = _rotation_for_block(key, idx)
        unrotated = _rotate_right(block, rotation)
        dec = _xor16(unrotated, prev)                   # CBC unmix
        out.append(dec)
        prev = block
    return _unpad(b''.join(out))
