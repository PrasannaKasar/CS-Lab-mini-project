import os
import time
from cryptography.hazmat.primitives.asymmetric import rsa, x25519
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric import padding
import sys

def measure_time(func, *args, **kwargs):
    start = time.perf_counter()
    res = func(*args, **kwargs)
    end = time.perf_counter()
    return res, end - start

def generate_dummy_data(filename, size_bytes):
    if not os.path.exists(filename):
        print(f"Generating {filename} ({size_bytes/1024} KB)...")
        with open(filename, 'wb') as f:
            f.write(os.urandom(size_bytes))
    else:
        print(f"{filename} already exists, skipping.")

def benchmark_asymmetric():
    print("--- ASYMMETRIC HANDSHAKE BENCHMARK ---")
    
    # RSA 2048 Benchmark
    print("[RSA 2048]")
    private_key_rsa, gen_time_rsa = measure_time(rsa.generate_private_key, public_exponent=65537, key_size=2048)
    print(f"Key Generation Time: {gen_time_rsa * 1000:.2f} ms")
    
    public_key_rsa = private_key_rsa.public_key()
    message = b"IoT Handshake Secret"
    
    ciphertext_rsa, enc_time_rsa = measure_time(
        public_key_rsa.encrypt,
        message,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    print(f"Encryption Time: {enc_time_rsa * 1000:.2f} ms")
    
    plaintext, dec_time_rsa = measure_time(
        private_key_rsa.decrypt,
        ciphertext_rsa,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    print(f"Decryption Time: {dec_time_rsa * 1000:.2f} ms\n")

    # ECC Curve25519 Benchmark
    # X25519 is Curve25519 used for Key Exchange
    print("[ECC Curve25519 (X25519)]")
    private_key_ecc1, gen_time_ecc1 = measure_time(x25519.X25519PrivateKey.generate)
    private_key_ecc2, gen_time_ecc2 = measure_time(x25519.X25519PrivateKey.generate)
    print(f"Key Generation Time (avg): {((gen_time_ecc1 + gen_time_ecc2)/2) * 1000:.2f} ms")
    
    public_key_ecc2 = private_key_ecc2.public_key()
    
    shared_key, kex_time_ecc = measure_time(
        private_key_ecc1.exchange,
        public_key_ecc2
    )
    print(f"Key Exchange Time: {kex_time_ecc * 1000:.2f} ms\n")

def benchmark_symmetric(files):
    print("--- SYMMETRIC BULK ENCRYPTION BENCHMARK ---")
    
    aes_key = AESGCM.generate_key(bit_length=128)
    chacha_key = ChaCha20Poly1305.generate_key()
    
    aesgcm = AESGCM(aes_key)
    chacha = ChaCha20Poly1305(chacha_key)
    
    nonce_aes = os.urandom(12)
    nonce_chacha = os.urandom(12)
    
    print(f"{'File Size':<10} | {'AES-128-GCM (Total ms)':<25} | {'ChaCha20-Poly1305 (Total ms)':<30}")
    print("-" * 70)

    for f_name in files:
        with open(f_name, 'rb') as f:
            data = f.read()
        
        # AES test
        aes_ct, aes_enc_t = measure_time(aesgcm.encrypt, nonce_aes, data, None)
        aes_pt, aes_dec_t = measure_time(aesgcm.decrypt, nonce_aes, aes_ct, None)
        total_aes_ms = (aes_enc_t + aes_dec_t) * 1000
        
        # ChaCha test
        cc_ct, cc_enc_t = measure_time(chacha.encrypt, nonce_chacha, data, None)
        cc_pt, cc_dec_t = measure_time(chacha.decrypt, nonce_chacha, cc_ct, None)
        total_cc_ms = (cc_enc_t + cc_dec_t) * 1000
        
        size_label = f_name.split('_')[-1].replace('.dat', '').upper()
        print(f"{size_label:<10} | {total_aes_ms:<25.2f} | {total_cc_ms:<30.2f}")


if __name__ == "__main__":
    import platform
    print(f"Running on Architecture: {platform.machine()}")
    
    # Data definitions
    files = {
        'test_500kb.dat': 500 * 1024,
        'test_1mb.dat': 1 * 1024 * 1024,
        'test_5mb.dat': 5 * 1024 * 1024,
        'test_10mb.dat': 10 * 1024 * 1024,
        'test_50mb.dat': 50 * 1024 * 1024,
    }
    
    # File generation
    print("--- DATA GENERATION ---")
    for f_name, size in files.items():
        generate_dummy_data(f_name, size)
    print("\n")
    
    benchmark_asymmetric()
    benchmark_symmetric(list(files.keys()))
    
    # Cleanup
    print("\n--- CLEANUP ---")
    for f_name in files.keys():
        if os.path.exists(f_name):
            os.remove(f_name)
    print("Done.")
