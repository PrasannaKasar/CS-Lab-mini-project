"""
RC6-32/20/16  (w=32, r=20, b=16)
128-bit key, 128-bit block, 20 rounds.
Reference: Rivest et al., "The RC6 Block Cipher", 1998.
"""

import os
import struct

ROUNDS = 20
BLOCK_SIZE = 16
KEY_SIZE = 16

P32 = 0xB7E15163
Q32 = 0x9E3779B9


def _rotl32(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    n &= 31
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _key_expand(key: bytes) -> list:
    key = (key + b'\x00' * KEY_SIZE)[:KEY_SIZE]
    c = KEY_SIZE // 4                       # 4 words
    L = list(struct.unpack('<4I', key))
    t = 2 * (ROUNDS + 2)                    # 44 subkeys
    S = [P32]
    for i in range(1, t):
        S.append((S[-1] + Q32) & 0xFFFFFFFF)
    A = B = i = j = 0
    for _ in range(3 * max(c, t)):
        A = S[i] = _rotl32((S[i] + A + B) & 0xFFFFFFFF, 3)
        B = L[j] = _rotl32((L[j] + A + B) & 0xFFFFFFFF, (A + B) & 31)
        i = (i + 1) % t
        j = (j + 1) % c
    return S


def _encrypt_block(block: bytes, S: list) -> bytes:
    A, B, C, D = struct.unpack('<4I', block)
    B = (B + S[0]) & 0xFFFFFFFF
    D = (D + S[1]) & 0xFFFFFFFF
    for i in range(1, ROUNDS + 1):
        t = _rotl32((B * (2 * B + 1)) & 0xFFFFFFFF, 5)
        u = _rotl32((D * (2 * D + 1)) & 0xFFFFFFFF, 5)
        A = (_rotl32(A ^ t, u & 31) + S[2 * i]) & 0xFFFFFFFF
        C = (_rotl32(C ^ u, t & 31) + S[2 * i + 1]) & 0xFFFFFFFF
        A, B, C, D = B, C, D, A
    A = (A + S[2 * ROUNDS + 2]) & 0xFFFFFFFF
    C = (C + S[2 * ROUNDS + 3]) & 0xFFFFFFFF
    return struct.pack('<4I', A, B, C, D)


def _decrypt_block(block: bytes, S: list) -> bytes:
    A, B, C, D = struct.unpack('<4I', block)
    C = (C - S[2 * ROUNDS + 3]) & 0xFFFFFFFF
    A = (A - S[2 * ROUNDS + 2]) & 0xFFFFFFFF
    for i in range(ROUNDS, 0, -1):
        A, B, C, D = D, A, B, C
        u = _rotl32((D * (2 * D + 1)) & 0xFFFFFFFF, 5)
        t = _rotl32((B * (2 * B + 1)) & 0xFFFFFFFF, 5)
        C = _rotr32((C - S[2 * i + 1]) & 0xFFFFFFFF, t & 31) ^ u
        A = _rotr32((A - S[2 * i]) & 0xFFFFFFFF, u & 31) ^ t
    D = (D - S[1]) & 0xFFFFFFFF
    B = (B - S[0]) & 0xFFFFFFFF
    return struct.pack('<4I', A, B, C, D)


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _pad(data: bytes) -> bytes:
    n = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([n] * n)


def _unpad(data: bytes) -> bytes:
    n = data[-1]
    return data[:-n]


def encrypt(data: bytes, key: bytes) -> bytes:
    S = _key_expand(key)
    data = _pad(data)
    iv = os.urandom(BLOCK_SIZE)
    out = [iv]
    prev = iv
    for i in range(0, len(data), BLOCK_SIZE):
        enc = _encrypt_block(_xor16(data[i:i + BLOCK_SIZE], prev), S)
        out.append(enc)
        prev = enc
    return b''.join(out)


def decrypt(data: bytes, key: bytes) -> bytes:
    S = _key_expand(key)
    iv = data[:BLOCK_SIZE]
    ciphertext = data[BLOCK_SIZE:]
    out = []
    prev = iv
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        dec = _xor16(_decrypt_block(block, S), prev)
        out.append(dec)
        prev = block
    return _unpad(b''.join(out))
