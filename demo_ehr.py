import json
import os
import sys

from ehr.keygen import generate_and_save
from ehr.staff import encrypt_and_sign
from ehr.patient import download_and_decrypt

SAMPLE_DIR = "output/ehr_samples"
DECRYPTED_DIR = "output/ehr_decrypted"


def step(n, title):
    print(f"\n{'='*60}")
    print(f"  STEP {n}: {title}")
    print(f"{'='*60}")


def main():
    # ------------------------------------------------------------------ #
    # 1. Key generation
    # ------------------------------------------------------------------ #
    step(1, "Key Generation")
    staff = [("dr_alice", "staff"), ("nurse_bob", "staff")]
    patients = [("patient_charlie", "patients"), ("patient_diana", "patients")]

    for name, role in staff + patients:
        generate_and_save(name, role)
        print(f"  [KEY GEN] keys/{role}/{name}/  (private.pem + public.pem)")

    # ------------------------------------------------------------------ #
    # 2. Create sample EHR files
    # ------------------------------------------------------------------ #
    step(2, "Create Sample EHR Files")
    os.makedirs(SAMPLE_DIR, exist_ok=True)

    txt_report = os.path.join(SAMPLE_DIR, "blood_report.txt")
    with open(txt_report, "w") as f:
        f.write(
            "PATIENT: Charlie\n"
            "DATE: 2026-04-30\n"
            "TEST: Complete Blood Count (CBC)\n"
            "\n"
            "Haemoglobin   : 14.2 g/dL  (Normal)\n"
            "WBC Count     : 7,400 /uL  (Normal)\n"
            "Platelet Count: 210,000 /uL (Normal)\n"
            "\n"
            "Remarks: No abnormalities detected.\n"
            "Signed: Dr. Alice\n"
        )
    print(f"  [FILE] {txt_report}")

    pdf_report = os.path.join(SAMPLE_DIR, "xray_report.pdf")
    with open(pdf_report, "wb") as f:
        content = (
            "%PDF-1.4\n"
            "% EHR X-Ray Report\n"
            "% PATIENT: Diana\n"
            "% DATE: 2026-04-30\n"
            "% FINDING: No fractures or abnormalities detected in chest X-ray.\n"
            "% Signed: Nurse Bob\n"
        )
        f.write(content.encode())
    print(f"  [FILE] {pdf_report}")

    # ------------------------------------------------------------------ #
    # 3. Staff encrypts and signs
    # ------------------------------------------------------------------ #
    step(3, "Staff Encrypts & Signs Reports")

    enc1, key1, sig1 = encrypt_and_sign(txt_report, "dr_alice", "patient_charlie")
    print(f"  [ENCRYPT] dr_alice → patient_charlie")
    print(f"    .enc  {enc1}")
    print(f"    .key  {key1}")
    print(f"    .sig  {sig1}")

    enc2, key2, sig2 = encrypt_and_sign(pdf_report, "nurse_bob", "patient_diana")
    print(f"  [ENCRYPT] nurse_bob → patient_diana")
    print(f"    .enc  {enc2}")
    print(f"    .key  {key2}")
    print(f"    .sig  {sig2}")

    # ------------------------------------------------------------------ #
    # 4. Show cloud storage
    # ------------------------------------------------------------------ #
    step(4, "Cloud Storage Contents")
    for root, dirs, files in os.walk("cloud/records"):
        dirs.sort()
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            size = os.path.getsize(fpath)
            print(f"  [CLOUD]  {fpath}  ({size} bytes)")

    # ------------------------------------------------------------------ #
    # 5. Patients decrypt
    # ------------------------------------------------------------------ #
    step(5, "Patients Download & Decrypt")

    out1 = download_and_decrypt(enc1, key1, sig1, "patient_charlie", "dr_alice", DECRYPTED_DIR)
    with open(txt_report, "rb") as f:
        original1 = f.read()
    with open(out1, "rb") as f:
        recovered1 = f.read()
    status1 = "PASS" if original1 == recovered1 else "FAIL"
    print(f"  [DECRYPT] patient_charlie: {status1} — {out1}")

    out2 = download_and_decrypt(enc2, key2, sig2, "patient_diana", "nurse_bob", DECRYPTED_DIR)
    with open(pdf_report, "rb") as f:
        original2 = f.read()
    with open(out2, "rb") as f:
        recovered2 = f.read()
    status2 = "PASS" if original2 == recovered2 else "FAIL"
    print(f"  [DECRYPT] patient_diana:   {status2} — {out2}")

    if "FAIL" in (status1, status2):
        print("\n  ERROR: Decryption mismatch!")
        sys.exit(1)

    # ------------------------------------------------------------------ #
    # 6. Tamper detection
    # ------------------------------------------------------------------ #
    step(6, "Tamper Detection (Signature Verification)")

    tampered_enc = enc1 + ".tampered.enc"
    with open(enc1, "rb") as f:
        enc_data = bytearray(f.read())
    enc_data[-10] ^= 0xFF  # flip a byte in the ciphertext
    with open(tampered_enc, "wb") as f:
        f.write(enc_data)

    try:
        download_and_decrypt(tampered_enc, key1, sig1, "patient_charlie", "dr_alice", DECRYPTED_DIR)
        print("  [TAMPER] ERROR: tampered file was accepted!")
        sys.exit(1)
    except ValueError as e:
        print(f"  [TAMPER] Correctly rejected: {e}")

    print("\n" + "="*60)
    print("  All steps completed successfully.")
    print("="*60 + "\n")


if __name__ == "__main__":
    main()
