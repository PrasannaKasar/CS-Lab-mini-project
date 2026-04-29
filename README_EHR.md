# Secure EHR Sharing System

A focused implementation of a hospital-to-patient Electronic Health Record (EHR) sharing system using hybrid encryption (AES-128 + ECC) and digital signatures (ECDSA/SHA-256).

Two roles: **hospital staff** (encrypt and sign reports) and **patients** (verify and decrypt). A local `cloud/` directory simulates cloud storage.

---

## How it works

1. **Key generation** — Each staff member and patient gets an ECC P-256 key pair (private + public), stored as PEM files under `keys/`.
2. **Staff encrypts & signs** — The staff member:
   - Generates a one-time (ephemeral) ECC key pair
   - Derives an AES-128 session key via ECDH shared secret + HKDF-SHA256 using the patient's public key
   - Encrypts the report with AES-128-CBC
   - Signs the entire package with their own ECC private key using ECDSA-SHA256
   - Saves a `.ehr` JSON file to `cloud/records/<patient>/`
3. **Patient decrypts** — The patient:
   - Verifies the ECDSA signature using the staff member's public key — rejects if tampered
   - Derives the same AES-128 key via ECDH using the ephemeral public key and their own private key
   - Decrypts the report with AES-128-CBC

No passwords, no login, no steganography. The private key is the only credential.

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
python demo_ehr.py
```

---

## Interactive CLI

`ehr_cli.py` lets you run each step individually with your own files and names.

### First-time setup — generate key pairs

```bash
# Hospital staff
python ehr_cli.py keygen --name dr_alice --role staff
python ehr_cli.py keygen --name nurse_bob --role staff

# Patients
python ehr_cli.py keygen --name patient_charlie --role patient
python ehr_cli.py keygen --name patient_diana --role patient
```

### Staff: encrypt and sign a report

```bash
python ehr_cli.py send \
  --sender dr_alice \
  --to patient_charlie \
  --file /path/to/blood_report.pdf
```

Output:
```
Report sent to patient_charlie:
  .enc  cloud/records/patient_charlie/20260430T103000Z_blood_report.pdf.enc
  .key  cloud/records/patient_charlie/20260430T103000Z_blood_report.pdf.key
  .sig  cloud/records/patient_charlie/20260430T103000Z_blood_report.pdf.sig
```

### Patient: decrypt a report

```bash
python ehr_cli.py receive \
  --patient patient_charlie \
  --sender dr_alice
```

If only one report is available from that sender it decrypts immediately:
```
Decrypted:  output/ehr_decrypted/blood_report.pdf
```

If multiple reports are available, a numbered list is shown:
```
Records from 'dr_alice' for 'patient_charlie':
  1. blood_report.pdf                    sent: 20260430T103000Z
  2. xray_report.pdf                     sent: 20260430T114500Z
Select [1-2]: 1
Decrypted:  output/ehr_decrypted/blood_report.pdf
```

You can also specify a custom output directory:
```bash
python ehr_cli.py receive --patient patient_charlie --sender dr_alice --output ~/Downloads
```

### Error messages

| Situation | Output |
|-----------|--------|
| `--file` path does not exist | `Error: file not found: <path>` |
| Key pair not generated yet | `Error: no keys found for 'X'. Run: python ehr_cli.py keygen ...` |
| No records from that sender | `No records from 'X' for 'Y'.` |
| File was tampered with | `Error: signature invalid — file may have been tampered with.` |

---

## Expected output

```
============================================================
  STEP 1: Key Generation
============================================================
  [KEY GEN] keys/staff/dr_alice/  (private.pem + public.pem)
  [KEY GEN] keys/staff/nurse_bob/  (private.pem + public.pem)
  [KEY GEN] keys/patients/patient_charlie/  (private.pem + public.pem)
  [KEY GEN] keys/patients/patient_diana/  (private.pem + public.pem)

============================================================
  STEP 2: Create Sample EHR Files
============================================================
  [FILE] output/ehr_samples/blood_report.txt
  [FILE] output/ehr_samples/xray_report.pdf

============================================================
  STEP 3: Staff Encrypts & Signs Reports
============================================================
  [ENCRYPT] dr_alice → patient_charlie
    .enc  cloud/records/patient_charlie/20260430T....blood_report.txt.enc
    .key  cloud/records/patient_charlie/20260430T....blood_report.txt.key
    .sig  cloud/records/patient_charlie/20260430T....blood_report.txt.sig
  [ENCRYPT] nurse_bob → patient_diana
    .enc  cloud/records/patient_diana/20260430T....xray_report.pdf.enc
    .key  cloud/records/patient_diana/20260430T....xray_report.pdf.key
    .sig  cloud/records/patient_diana/20260430T....xray_report.pdf.sig

============================================================
  STEP 4: Cloud Storage Contents
============================================================
  [CLOUD]  cloud/records/patient_charlie/20260430T....blood_report.txt.enc  (378 bytes)
  [CLOUD]  cloud/records/patient_charlie/20260430T....blood_report.txt.key  (244 bytes)
  [CLOUD]  cloud/records/patient_charlie/20260430T....blood_report.txt.sig  (253 bytes)
  [CLOUD]  cloud/records/patient_diana/20260430T....xray_report.pdf.enc    (274 bytes)
  [CLOUD]  cloud/records/patient_diana/20260430T....xray_report.pdf.key    (244 bytes)
  [CLOUD]  cloud/records/patient_diana/20260430T....xray_report.pdf.sig    (251 bytes)

============================================================
  STEP 5: Patients Download & Decrypt
============================================================
  [DECRYPT] patient_charlie: PASS — output/ehr_decrypted/blood_report.txt
  [DECRYPT] patient_diana:   PASS — output/ehr_decrypted/xray_report.pdf

============================================================
  STEP 6: Tamper Detection (Signature Verification)
============================================================
  [TAMPER] Correctly rejected: Signature verification failed: file may have been tampered with.

============================================================
  All steps completed successfully.
============================================================
```

> The `.ehr` filenames include a UTC timestamp so they will differ on every run. All other output is deterministic once keys are generated (keys are only generated once and reused on subsequent runs).

---

## Output explained

**Step 1 — Key Generation**
Each actor gets a P-256 ECC key pair. The private key stays with the owner; the public key is shared. Keys are written to `keys/staff/<name>/` and `keys/patients/<name>/`. Existing keys are never overwritten.

**Step 2 — Sample EHR Files**
Two sample reports are created: a plain-text blood test result (`.txt`) and a minimal PDF X-ray report (`.pdf`). Both are treated as raw bytes — the system handles any file type.

**Step 3 — Encryption & Signing**
For each report, the staff member:
- Derives a per-file AES-128 key using ECDH with a fresh ephemeral key pair and the patient's public key. No static shared secret is ever reused.
- Encrypts the report with AES-128-CBC (random IV prepended to ciphertext).
- Signs the complete package (ephemeral public key + IV + ciphertext + metadata) with ECDSA-SHA256. If any byte changes after signing, verification will fail.
- Saves three files to the simulated cloud directory: `.enc` (encrypted data), `.key` (ECC-wrapped AES session key), `.sig` (digital signature + metadata).

**Step 4 — Cloud Storage**
Three files per record sit in `cloud/records/<patient_name>/`. The `.enc` file holds only ciphertext; the `.key` file holds the AES session key wrapped with the patient's ECC public key; the `.sig` file holds the ECDSA signature covering both. None of the three files can be altered without the signature check failing.

**Step 5 — Decryption & Verification**
Each patient loads their own private key, derives the same AES-128 key using ECDH against the ephemeral public key from the package, and decrypts. A byte-for-byte comparison confirms the recovered file is identical to the original. The staff member's private key is never involved — only their public key is needed to verify the signature.

**Step 6 — Tamper Detection**
The last four characters of the ciphertext are replaced with `XXXX` and the demo attempts to decrypt the modified file. Because the signature was computed over the original ciphertext, the ECDSA check fails immediately and a `ValueError` is raised before any decryption is attempted.

---

## Project structure

```
├── crypto/
│   ├── aes_cipher.py       # AES-128 CBC (reused from base implementation)
│   └── ecc.py              # ECDH, HKDF, ECDSA sign/verify (P-256)
├── ehr/
│   ├── keygen.py           # Generate and load ECC key pairs
│   ├── staff.py            # encrypt_and_sign()
│   └── patient.py          # download_and_decrypt()
├── keys/
│   ├── staff/              # Staff ECC key pairs (generated at runtime)
│   └── patients/           # Patient ECC key pairs (generated at runtime)
├── cloud/
│   └── records/            # Simulated cloud — .enc / .key / .sig per record
├── output/
│   ├── ehr_samples/        # Sample plaintext reports
│   └── ehr_decrypted/      # Decrypted reports recovered by patients
├── demo_ehr.py             # Automated end-to-end demo
└── ehr_cli.py              # Interactive CLI (keygen / send / receive)
```

---

## Using the API directly

```python
from ehr.keygen import generate_and_save
from ehr.staff import encrypt_and_sign
from ehr.patient import download_and_decrypt

# Generate keys (skipped if already exist)
generate_and_save("dr_alice", "staff")
generate_and_save("patient_charlie", "patients")

# Staff: encrypt and sign a report for a patient
enc, key, sig = encrypt_and_sign("report.pdf", "dr_alice", "patient_charlie")

# Patient: verify signature and decrypt
out_path = download_and_decrypt(enc, key, sig, "patient_charlie", "dr_alice")
```
