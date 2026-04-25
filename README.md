# IoT Cryptography Benchmark: AES+RSA vs. ChaCha20+ECC

This project evaluates the performance differences between traditional security payloads (AES-128-GCM and RSA-2048) versus modern lightweight payloads (ChaCha20-Poly1305 and ECC Curve25519), specifically simulating a resource-constrained ARM64 internet-of-things (IoT) environment.

## Background
Traditional encryption formats like RSA and AES rely heavily on complex mathematics (such as matrix multiplication and large integer factoring) that can drain the CPU and battery life of low-end microcontrollers used in IoT. This benchmark measures execution times on simulated ARM64 architecture to evaluate the efficiency of lightweight algorithms (ChaCha20 and ECC) which rely on simpler "ARX" (Addition, Rotation, XOR) mathematics.

## Prerequisites

To run this completely isolated and locally without a physical Raspberry Pi, you need:
1. **Docker** installed on your host machine.
2. **QEMU User Static** installed, which allows Docker to seamlessly run ARM architecture containers on an x86/amd64 machine.

### Ubuntu Setup:
```bash
sudo apt update
sudo apt install -y docker.io qemu-user-static binfmt-support
```

## Setup Instructions

Instead of downloading Python and building the cryptography libraries for every test run, we use a Dockerfile to permanently build the ARM64 environment image.

Build the caching image (run this from inside this project directory):
```bash
sudo DOCKER_DEFAULT_PLATFORM=linux/arm64 docker build -t iot-crypto-bench .
```
*(This may take a few minutes as it compiles Python cryptography tools for ARM).*

## Running the Benchmarks

Once built, you can run the benchmarking utility instantaneously. The script will automatically generate 5 payload files (ranging from 500KB to 50MB) and test them.

### Test 1: Standard Environment (Hardware/Vector Acceleration Permitted)
This tests the algorithms as they naturally default with standard OpenSSL routing.
```bash
sudo docker run --rm --platform linux/arm64 -v $(pwd):/app iot-crypto-bench python3 benchmark.py
```

### Test 2: Pure Software Baseline (The "IoT" Constraint Test)
This tests the algorithms with OpenSSL hardware acceleration (like AES-NI and NEON) completely disabled using `OPENSSL_armcap=0`. This mimics a strictly low-end microcontroller relying purely on C code, which is exactly the scenario where ChaCha20 excels.
```bash
sudo docker run --rm --platform linux/arm64 -e OPENSSL_armcap=0 -v $(pwd):/app iot-crypto-bench python3 benchmark.py
```

## Understanding the Results

When testing the **Pure Software Baseline**, you should expect to see two distinct conclusions:

1. **The Handshake (Asymmetric)**: ECC will significantly outpace RSA in key generation and key exchange latencies.
2. **The Transmission (Symmetric Bulk)**: ChaCha20 will dramatically outperform AES (often by a 3x to 4x multiplier) due to its software-centric operational design, demonstrating why it's the ideal selection for constrained Smart City IoT infrastructure.
