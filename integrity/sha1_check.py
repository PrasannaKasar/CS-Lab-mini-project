import hashlib


def hash_bytes(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def hash_file(path: str) -> str:
    with open(path, 'rb') as f:
        return hash_bytes(f.read())


def verify(data: bytes, expected_hex: str) -> bool:
    return hash_bytes(data) == expected_hex
