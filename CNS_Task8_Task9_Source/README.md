# Cryptography and Network Security: Tasks 8 and 9

Caesar, Vigenere, Hill, AES-256-GCM and RSA-2048 hybrid encryption, cryptanalysis of the
classical ciphers, and encrypt-then-embed LSB steganography in a synthetic 12-bit medical scan.

**Study code only. Caesar, Vigenere and Hill are insecure. No real patient data is used.**

## Run (Python 3.10+)

    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    python -m unittest -v            # correctness tests (11)
    python benchmark.py              # performance, attacks, stego experiments -> results/
    python demo.py                   # hide and recover a short report

## Layout

    src/ciphers.py        encryption schemes
    src/cryptanalysis.py  Caesar, Vigenere and Hill attacks
    src/stego.py          encrypt-then-embed LSB
    src/imaging.py        phantom, PSNR/SSIM/CNR, Sample Pairs Analysis
    tests/test_all.py     correctness and edge-case tests
    benchmark.py          reproducible experiments (seed 2026)

Plaintexts, the phantom and all success/failure results are seeded. Timings depend on the machine,
and encryption uses fresh random salts and nonces, so ciphertext bytes differ between runs.
