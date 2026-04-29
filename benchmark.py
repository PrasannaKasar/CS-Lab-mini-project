#!/usr/bin/env python3
"""
Performance benchmark comparing three systems:
  LMS     — base paper (AES + Blowfish + RC6 + BRA, key via LSB steganography)
  EHR     — our system (AES-128-CBC + ECC P-256, digital signature)
  AES+RSA — standard hybrid (AES-256-CBC + RSA-2048 OAEP)

Tables produced:
  Table 1 — LMS vs EHR
  Table 2 — EHR vs AES+RSA (standard)

Timing notes:
  LMS     : encrypt_file() + decrypt_file() — includes file read + in-memory crypto
  EHR     : encrypt_and_sign() + download_and_decrypt() — includes file I/O + crypto
  AES+RSA : bench_aes_rsa() — includes file I/O + crypto for fair comparison
"""

import os
import sys
import time

from cryptography.hazmat.primitives.asymmetric import rsa, padding as rsa_pad
from cryptography.hazmat.primitives import hashes
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

import pipeline
from ehr.keygen import generate_and_save
from ehr.staff import encrypt_and_sign
from ehr.patient import download_and_decrypt

# ── Paths ─────────────────────────────────────────────────────────────────────
BENCH_DIR  = "output/benchmark"
FILES_DIR  = os.path.join(BENCH_DIR, "testfiles")
EHR_CLOUD  = os.path.join(BENCH_DIR, "cloud")
EHR_DEC    = os.path.join(BENCH_DIR, "decrypted")
STEGO_PATH = os.path.join(BENCH_DIR, "stego.png")

BENCH_SENDER    = "bench_doctor"
BENCH_RECIPIENT = "bench_patient"

# ── Test file sizes ────────────────────────────────────────────────────────────
SIZES = [
    ("500KB",  500 * 1024),
    ("1MB",    1   * 1024 * 1024),
    ("10MB",   10  * 1024 * 1024),
    ("50MB",   50  * 1024 * 1024),
    ("100MB",  100 * 1024 * 1024),
    ("500MB",  500 * 1024 * 1024),
]

# RC6 and BRA are pure Python — impractical beyond this size
LMS_MAX = 10 * 1024 * 1024


# ── File generation ────────────────────────────────────────────────────────────
def generate_files():
    os.makedirs(FILES_DIR, exist_ok=True)
    CHUNK = 4 * 1024 * 1024
    for label, size in SIZES:
        path = os.path.join(FILES_DIR, f"{label}.bin")
        if os.path.exists(path) and os.path.getsize(path) == size:
            print(f"  {label:<8} already exists")
            continue
        print(f"  {label:<8} generating {size:,} bytes...", end=" ", flush=True)
        with open(path, "wb") as f:
            remaining = size
            while remaining > 0:
                n = min(CHUNK, remaining)
                f.write(os.urandom(n))
                remaining -= n
        print("done")


# ── LMS (base paper) ───────────────────────────────────────────────────────────
def setup_lms():
    os.makedirs(BENCH_DIR, exist_ok=True)
    pipeline.register("image.png", STEGO_PATH)


def bench_lms(filepath):
    t0 = time.perf_counter()
    result = pipeline.encrypt_file(filepath, STEGO_PATH)
    enc_t = time.perf_counter() - t0

    t1 = time.perf_counter()
    pipeline.decrypt_file(result["parts"], result["ciphers"], STEGO_PATH, result["sha1"])
    dec_t = time.perf_counter() - t1

    return enc_t, dec_t


# ── EHR (our system) ───────────────────────────────────────────────────────────
def setup_ehr():
    generate_and_save(BENCH_SENDER, "staff")
    generate_and_save(BENCH_RECIPIENT, "patients")
    os.makedirs(EHR_CLOUD, exist_ok=True)
    os.makedirs(EHR_DEC, exist_ok=True)


def bench_ehr(filepath):
    t0 = time.perf_counter()
    enc, key, sig = encrypt_and_sign(filepath, BENCH_SENDER, BENCH_RECIPIENT, EHR_CLOUD)
    enc_t = time.perf_counter() - t0

    t1 = time.perf_counter()
    download_and_decrypt(enc, key, sig, BENCH_RECIPIENT, BENCH_SENDER, EHR_DEC)
    dec_t = time.perf_counter() - t1

    for f in (enc, key, sig):
        try:
            os.unlink(f)
        except OSError:
            pass

    return enc_t, dec_t


# ── AES-256 + RSA-2048 (standard) ─────────────────────────────────────────────
_rsa_priv = None
_rsa_pub  = None


def setup_rsa():
    global _rsa_priv, _rsa_pub
    print("  Generating RSA-2048 key pair...", end=" ", flush=True)
    _rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _rsa_pub  = _rsa_priv.public_key()
    print("done")


def bench_aes_rsa(filepath: str):
    t0 = time.perf_counter()
    with open(filepath, "rb") as f:
        data = f.read()

    aes_key = os.urandom(32)   # AES-256
    iv      = os.urandom(16)
    cipher  = AES.new(aes_key, AES.MODE_CBC, iv)
    ct      = cipher.encrypt(pad(data, 16))
    enc_key = _rsa_pub.encrypt(
        aes_key,
        rsa_pad.OAEP(
            mgf=rsa_pad.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    
    enc_path = filepath + ".aes"
    key_path = filepath + ".aes.key"
    with open(enc_path, "wb") as f:
        f.write(iv + ct)
    with open(key_path, "wb") as f:
        f.write(enc_key)

    enc_t = time.perf_counter() - t0

    t1 = time.perf_counter()
    with open(enc_path, "rb") as f:
        enc_data = f.read()
    with open(key_path, "rb") as f:
        read_enc_key = f.read()

    dec_key = _rsa_priv.decrypt(
        read_enc_key,
        rsa_pad.OAEP(
            mgf=rsa_pad.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    cipher2 = AES.new(dec_key, AES.MODE_CBC, enc_data[:16])
    pt = unpad(cipher2.decrypt(enc_data[16:]), 16)
    
    dec_path = filepath + ".dec"
    with open(dec_path, "wb") as f:
        f.write(pt)

    dec_t = time.perf_counter() - t1

    for p in (enc_path, key_path, dec_path):
        try:
            os.unlink(p)
        except OSError:
            pass

    return enc_t, dec_t


# ── Formatting ─────────────────────────────────────────────────────────────────
def fmt_t(seconds):
    if seconds < 0.001:
        return f"{seconds * 1000:.2f}ms"
    if seconds < 60:
        return f"{seconds:.3f}s"
    return f"{seconds / 60:.2f}min"


def print_table(title, col_names, data):
    """
    data: dict  label -> { system_name -> (enc_t, dec_t) | None | "ERR" }
    """
    CW = 11   # cell width
    NW = 8    # size label width

    sep = "─" * (NW + len(col_names) * (CW * 2 + 4) + 2)
    print(f"\n{title}")
    print(sep)

    header = f"{'Size':<{NW}}"
    for n in col_names:
        header += f"  {(n + ' Enc'):>{CW}}  {(n + ' Dec'):>{CW}}"
    print(header)
    print(sep)

    for label, _ in SIZES:
        row = f"{label:<{NW}}"
        for n in col_names:
            val = data[label].get(n)
            if val is None:
                row += f"  {'SKIP':>{CW}}  {'SKIP':>{CW}}"
            elif val == "ERR":
                row += f"  {'ERROR':>{CW}}  {'ERROR':>{CW}}"
            else:
                enc_t, dec_t = val
                row += f"  {fmt_t(enc_t):>{CW}}  {fmt_t(dec_t):>{CW}}"
        print(row)

    print(sep)


# ── Main ───────────────────────────────────────────────────────────────────────
def main():
    print("=" * 62)
    print("  EHR Performance Benchmark")
    print("=" * 62)

    # ── Setup ────────────────────────────────────────────────────────────────
    print("\n[1/3] Test files")
    generate_files()

    print("\n[2/3] System setup")
    setup_lms()
    print("  LMS stego image ready")
    setup_ehr()
    print("  EHR keys ready")
    setup_rsa()

    # ── Run all benchmarks in one pass ────────────────────────────────────────
    print("\n[3/3] Running benchmarks  (this may take a while for large files)")
    print(f"  {'Size':<8}  {'LMS':>10}  {'EHR':>10}  {'AES+RSA':>10}")
    print(f"  {'':8}  {'enc+dec':>10}  {'enc+dec':>10}  {'enc+dec':>10}")
    print("  " + "─" * 44)

    results = {label: {} for label, _ in SIZES}

    for label, size in SIZES:
        filepath = os.path.join(FILES_DIR, f"{label}.bin")

        # LMS
        if size <= LMS_MAX:
            try:
                r = bench_lms(filepath)
                results[label]["LMS"] = r
                lms_str = fmt_t(r[0] + r[1])
            except Exception as e:
                results[label]["LMS"] = "ERR"
                lms_str = "ERROR"
        else:
            results[label]["LMS"] = None
            lms_str = "SKIP"

        # EHR
        try:
            r = bench_ehr(filepath)
            results[label]["EHR"] = r
            ehr_str = fmt_t(r[0] + r[1])
        except Exception as e:
            results[label]["EHR"] = "ERR"
            ehr_str = f"ERR"

        # AES+RSA — includes file I/O
        try:
            r = bench_aes_rsa(filepath)
            results[label]["AES+RSA"] = r
            rsa_str = fmt_t(r[0] + r[1])
        except Exception as e:
            results[label]["AES+RSA"] = "ERR"
            rsa_str = "ERR"

        print(f"  {label:<8}  {lms_str:>10}  {ehr_str:>10}  {rsa_str:>10}")

    # ── Tables ────────────────────────────────────────────────────────────────
    print_table(
        "Table 1 — LMS (base paper: 4-cipher hybrid)  vs  EHR (AES-128 + ECC)",
        ["LMS", "EHR"],
        results,
    )

    print_table(
        "Table 2 — EHR (AES-128 + ECC)  vs  Standard (AES-256 + RSA-2048)",
        ["EHR", "AES+RSA"],
        results,
    )

    print("\n" + "=" * 62)
    print("  Notes")
    print("=" * 62)
    print("  LMS SKIP : RC6 and BRA are pure-Python — impractical > 10 MB.")
    print("  EHR      : times include file I/O.")
    print("  AES+RSA  : times include file I/O for fair comparison.")
    print(f"\n  Test files kept in {FILES_DIR}")
    print("  Re-run to get a second measurement (files are not regenerated).")


if __name__ == "__main__":
    main()
