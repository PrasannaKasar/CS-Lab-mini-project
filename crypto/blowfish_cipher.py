import os
from Crypto.Cipher import Blowfish
from Crypto.Util.Padding import pad, unpad

BLOCK_SIZE = 8
KEY_SIZE = 16


def encrypt(data: bytes, key: bytes) -> bytes:
    key = (key + b'\x00' * KEY_SIZE)[:KEY_SIZE]
    iv = os.urandom(BLOCK_SIZE)
    cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(data, BLOCK_SIZE))


def decrypt(data: bytes, key: bytes) -> bytes:
    key = (key + b'\x00' * KEY_SIZE)[:KEY_SIZE]
    iv, ciphertext = data[:BLOCK_SIZE], data[BLOCK_SIZE:]
    cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)
