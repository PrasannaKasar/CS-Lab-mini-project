# Enhancing Data Security of Cloud-Based LMS

Implementation of the core cryptography and steganography model from:
> Chatterjee et al., "Enhancing Data Security of Cloud Based LMS", *Wireless Personal Communications*, 2023.

---

## What it does

1. **Registers** a user by generating a random 128-bit encryption key and hiding it inside a cover image using LSB steganography — the key is never stored in plaintext.
2. **Encrypts** a file by splitting it into 4 parts and encrypting each with a different cipher: AES → Blowfish → RC6 → BRA.
3. **Decrypts** by recovering the key from the stego image, decrypting all parts, and verifying SHA1 integrity.

---

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Run the demo

```bash
source venv/bin/activate
python demo.py
```

The demo uses `image.png` as the cover image and walks through all five steps, printing the key, PSNR, encrypted part sizes, decrypted content, and SHA1 result.

---

## Project structure

```
├── crypto/
│   ├── aes_cipher.py       # AES-128 CBC
│   ├── blowfish_cipher.py  # Blowfish-128 CBC
│   ├── rc6_cipher.py       # RC6-32/20/16 (from scratch)
│   └── bra_cipher.py       # Byte Rotation Algorithm (from scratch)
├── stego/
│   ├── lsb.py              # LSB embed / extract
│   └── key_gen.py          # Table-1 three-rule key derivation
├── integrity/
│   └── sha1_check.py       # SHA1 hash and verify
├── pipeline.py             # register / encrypt_file / decrypt_file
├── demo.py                 # end-to-end demo
├── image.png               # cover image for steganography
└── output/                 # generated at runtime
```

---

## Expected output

```
============================================================
  LMS Data Security Demo
  (Chatterjee et al., 2023)
============================================================

────────────────────────────────────────────────────────────
  STEP 1 — Registration (LSB Steganography)
────────────────────────────────────────────────────────────
  Generated key  : 142984ba5e2ab0f825e566725c319ff5
  Cover image    : image.png
  Stego image    : output/stego_profile.png

────────────────────────────────────────────────────────────
  STEP 2 — Image Quality (PSNR)
────────────────────────────────────────────────────────────
  PSNR           : 81.07 dB
  Assessment     : change is imperceptible (>40 dB is imperceptible)

────────────────────────────────────────────────────────────
  STEP 3 — Hybrid Encryption (file split into 4 parts)
────────────────────────────────────────────────────────────
  Original SHA1  : fa7579c88b256cd0e51f9f48b2054f9a18287f81
  File           : output/test_message.txt  (211 bytes)

  Part 1  [AES     ]  80 bytes (encrypted)
  Part 2  [Blowfish]  64 bytes (encrypted)
  Part 3  [RC6     ]  80 bytes (encrypted)
  Part 4  [BRA     ]  80 bytes (encrypted)

────────────────────────────────────────────────────────────
  STEP 4 — Decryption & SHA1 Integrity Check
────────────────────────────────────────────────────────────
  SHA1 verification  : PASSED ✓
  Decrypted file     : output/decrypted_message.txt

  --- Decrypted content ---
=== LMS Confidential Document ===
Student:  Prasanna Kasar
Course:   CS Lab Mini Project
Grade:    A+
Remarks:  Excellent performance in cryptography and steganography modules.
Instructor signature: [ENCRYPTED]

  --- end ---

────────────────────────────────────────────────────────────
  STEP 5 — Table-1 Key Derivation (key_gen.py)
────────────────────────────────────────────────────────────
  Username       : prasanna_kasar
  Derived key    : 00006673616e019f5f800004000db000
  (deterministic — same image + username always yields same key)

────────────────────────────────────────────────────────────
  Demo complete.
```

> The generated key and SHA1 hash will differ on every run because the key is random. Everything else (PSNR, cipher assignments, derived key) stays the same.

### Output explained

**Step 1 — Registration**
A cryptographically random 128-bit (16-byte) key is generated and embedded into `image.png` by overwriting the least significant bit of each pixel colour channel. The result is saved as `output/stego_profile.png`. The key is never written to disk in plaintext — the image is the only place it lives.

**Step 2 — PSNR**
Peak Signal-to-Noise Ratio measures how much the stego image differs visually from the original. At ~81 dB (well above the 40 dB threshold for imperceptibility), the two images look identical to the human eye. Altering only the LSB of each channel causes, at most, a ±1 change per channel value.

**Step 3 — Hybrid Encryption**
The 211-byte test file is split into 4 roughly equal parts. Each part is encrypted with a different cipher using the key recovered from the stego image:

| Part | Cipher | Why the encrypted size is larger |
|------|--------|----------------------------------|
| 1 | AES-128 CBC | 16-byte block padding + 16-byte IV prepended |
| 2 | Blowfish-128 CBC | 8-byte block padding + 8-byte IV prepended |
| 3 | RC6-32/20/16 CBC | 16-byte block padding + 16-byte IV prepended |
| 4 | BRA CBC | 16-byte block padding + 16-byte IV prepended |

Using four different algorithms means an attacker who breaks one part still cannot read the others.

**Step 4 — Decryption & Integrity**
The key is re-extracted from the stego image, each part is decrypted with its matching cipher, and the parts are reassembled into the original plaintext. A SHA1 hash of the reassembled data is compared against the hash computed before encryption — a mismatch would indicate tampering or corruption.

**Step 5 — Table-1 Key Derivation**
An alternative key derivation method from the paper (Table 1). Instead of embedding a random key, a key is derived by comparing bits of a user-supplied message (e.g. a username) against the two least significant bits of each pixel channel using three rules. The output is deterministic: the same image and the same username always produce the same key.

---

## Using the pipeline directly

```python
from pipeline import register, encrypt_file, decrypt_file

# Registration — embeds key into cover image
key = register("image.png", "output/stego_profile.png")

# Encryption — splits file into 4 parts, one cipher each
result = encrypt_file("myfile.txt", "output/stego_profile.png")
# result = { 'parts': [...], 'sha1': '...', 'ciphers': [...] }

# Decryption — recovers key from stego image, verifies SHA1
data = decrypt_file(result['parts'], result['ciphers'],
                    "output/stego_profile.png", result['sha1'])
```
