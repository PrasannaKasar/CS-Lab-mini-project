"""
End-to-end demo of the LMS data-security pipeline.

Steps
-----
1.  Register  — embed a random 128-bit key into image.png using LSB
                steganography → output/stego_profile.png
2.  PSNR      — measure visual distortion between original and stego image
3.  Encrypt   — split a sample text file into 4 parts, encrypt each part
                with AES / Blowfish / RC6 / BRA
4.  Decrypt   — recover key from stego image, decrypt & reassemble
5.  Verify    — SHA1 integrity check
6.  Key-gen   — demonstrate Table-1 key derivation from image + username
"""

import math
import os
import sys
from PIL import Image

import pipeline
from stego.key_gen import derive_key

COVER_IMAGE    = "image.png"
STEGO_IMAGE    = "output/stego_profile.png"
TEST_FILE      = "output/test_message.txt"
DECRYPTED_FILE = "output/decrypted_message.txt"

SAMPLE_TEXT = """\
=== LMS Confidential Document ===
Student:  Prasanna Kasar
Course:   CS Lab Mini Project
Grade:    A+
Remarks:  Excellent performance in cryptography and steganography modules.
Instructor signature: [ENCRYPTED]
"""


def psnr(path1: str, path2: str) -> float:
    img1 = Image.open(path1).convert('RGB')
    img2 = Image.open(path2).convert('RGB')
    w, h = img1.size
    p1 = [img1.getpixel((x, y)) for y in range(h) for x in range(w)]
    p2 = [img2.getpixel((x, y)) for y in range(h) for x in range(w)]
    mse = sum(
        (a - b) ** 2
        for px1, px2 in zip(p1, p2)
        for a, b in zip(px1, px2)
    ) / (len(p1) * 3)
    if mse == 0:
        return float('inf')
    return 10 * math.log10(255 ** 2 / mse)


def separator(title: str = '') -> None:
    line = '─' * 60
    print(f"\n{line}")
    if title:
        print(f"  {title}")
        print(line)


def main() -> None:
    os.makedirs("output", exist_ok=True)

    # ── sample file ────────────────────────────────────────────────────────
    with open(TEST_FILE, 'w') as f:
        f.write(SAMPLE_TEXT)

    print("=" * 60)
    print("  LMS Data Security Demo")
    print("  (Chatterjee et al., 2023)")
    print("=" * 60)

    # ── 1. Register ────────────────────────────────────────────────────────
    separator("STEP 1 — Registration (LSB Steganography)")
    key = pipeline.register(COVER_IMAGE, STEGO_IMAGE)
    print(f"  Generated key  : {key.hex()}")
    print(f"  Cover image    : {COVER_IMAGE}")
    print(f"  Stego image    : {STEGO_IMAGE}")

    # ── 2. PSNR ────────────────────────────────────────────────────────────
    separator("STEP 2 — Image Quality (PSNR)")
    db = psnr(COVER_IMAGE, STEGO_IMAGE)
    print(f"  PSNR           : {db:.2f} dB")
    note = "imperceptible" if db > 40 else "noticeable"
    print(f"  Assessment     : change is {note} (>40 dB is imperceptible)")

    # ── 3. Encrypt ─────────────────────────────────────────────────────────
    separator("STEP 3 — Hybrid Encryption (file split into 4 parts)")
    result = pipeline.encrypt_file(TEST_FILE, STEGO_IMAGE)
    print(f"  Original SHA1  : {result['sha1']}")
    print(f"  File           : {TEST_FILE}  ({os.path.getsize(TEST_FILE)} bytes)")
    print()
    for i, (cipher, part) in enumerate(zip(result['ciphers'], result['parts']), 1):
        print(f"  Part {i}  [{cipher:8s}]  {len(part)} bytes (encrypted)")

    # ── 4 & 5. Decrypt + verify ────────────────────────────────────────────
    separator("STEP 4 — Decryption & SHA1 Integrity Check")
    try:
        decrypted = pipeline.decrypt_file(
            result['parts'],
            result['ciphers'],
            STEGO_IMAGE,
            result['sha1'],
        )
        with open(DECRYPTED_FILE, 'wb') as f:
            f.write(decrypted)
        print("  SHA1 verification  : PASSED ✓")
        print(f"  Decrypted file     : {DECRYPTED_FILE}")
        print("\n  --- Decrypted content ---")
        print(decrypted.decode())
        print("  --- end ---")
    except ValueError as e:
        print(f"  ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    # ── 6. Table-1 key derivation ──────────────────────────────────────────
    separator("STEP 5 — Table-1 Key Derivation (key_gen.py)")
    username = b"prasanna_kasar"
    derived  = derive_key(COVER_IMAGE, username, key_len=16)
    print(f"  Username       : {username.decode()}")
    print(f"  Derived key    : {derived.hex()}")
    print("  (deterministic — same image + username always yields same key)")

    separator()
    print("  Demo complete.\n")


if __name__ == '__main__':
    main()
