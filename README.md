# 🔐 Secure LMS — Cybersecurity Suite

A terminal-only Python application implementing a multi-layer security architecture for a cloud-based Learning Management System.

## Security Features

| Feature | Implementation |
|---|---|
| **Confidentiality** | AES-256-CBC / Blowfish-CBC per-chunk encryption |
| **Integrity** | SHA-256 hash of original file, verified on download |
| **Authentication** | bcrypt password hashing + username/password login |
| **Key Security** | LSB steganography — key embedded in PNG, never on disk as plaintext |
| **Data Protection** | File splitting into 64 KB chunks before encryption |

## Quick Start

```bash
# 1. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the application
python main.py
```

## Project Structure

```
secure_lms/
├── main.py                 # CLI entry point — run this
├── config.py               # Global constants
├── requirements.txt
├── db/
│   ├── database.py         # SQLite data layer (db/lms.db created at runtime)
│   └── lms.db              # Auto-created on first run, local only
├── modules/
│   ├── auth.py             # Registration, login, session
│   ├── steganography.py    # LSB embed/extract
│   ├── file_processor.py   # Split/merge
│   ├── encryption.py       # AES + Blowfish
│   └── hashing.py          # SHA-256
├── assets/
│   └── carrier.png         # Default 512×512 PNG carrier for steganography
└── storage/                # Simulated cloud bucket (auto-created)
    └── <username>/
        ├── chunks/         # .enc encrypted file chunks
        ├── hashes/         # .hash integrity files
        └── stego/          # Steganographic PNG containing embedded key
```

## How It Works

### Upload
1. File is hashed (SHA-256) before any processing
2. A 256-bit key is generated using `os.urandom()` — **never written to disk as plaintext**
3. Key is embedded into `assets/carrier.png` via LSB steganography → saved to `storage/<user>/stego/`
4. File is split into 64 KB chunks
5. Each chunk is encrypted (AES-256-CBC or Blowfish-CBC) with a fresh random IV
6. Plaintext chunks are **immediately deleted** after encryption
7. Hash and metadata saved to SQLite

### Download
1. Stego PNG is retrieved → key extracted from LSBs (in memory only)
2. Each `.enc` chunk is decrypted using the extracted key
3. Chunks are reassembled
4. SHA-256 is recomputed and compared against the stored hash
5. ✅ Match → file delivered | ❌ Mismatch → download aborted

## Security Notes

- **SQLite** (`db/lms.db`) is stored locally — no server required
- Passwords are hashed with **bcrypt** (adaptive cost, built-in salt)
- The encryption key **never exists on disk** in plaintext form at any point
- Both "wrong password" and "user not found" return the same error message to prevent user enumeration
- Each encryption call uses a **fresh random IV** — identical plaintexts produce different ciphertexts
