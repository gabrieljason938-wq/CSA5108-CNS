# Secure Patient-Record Exchange (Cryptography and Network Security, Assignment 1)

Classical techniques only, for study. **Do not use to protect real patient data.** All data and images are synthetic.

## Run
    pip install -r requirements.txt
    python run_all.py          # experiments -> outputs/
    python make_diagrams.py    # figures -> diagrams/  (needs Graphviz `dot` installed)

## Layout
- `src/task2_goals.py`: Task 2 sender and dosage-tampering demo (`python src/task2_goals.py`)
- `src/task4_5.py`: Tasks 4 and 5 (`python src/task4_5.py`)
- `src/ciphers.py`, `src/cryptanalysis.py`: Caesar, monoalphabetic, Vigenère, columnar and attacks
- `src/hill.py`: Hill cipher mod 36 and known-plaintext attack
- `src/integrity.py`: lab-table tamper tests and checksum
- `src/image_crypto.py`: intensity shift and pixel permutation
- `src/stego.py`: LSB and word-spacing steganography, PSNR, chi-square, JPEG test
- `src/access.py`: Bell-LaPadula with compartments and break-glass
- `data/reference.txt`: clinical English used for the language model
