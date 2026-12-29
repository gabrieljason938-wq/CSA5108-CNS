# Secure Patient-Record Exchange: Tasks 1-6

Cryptography and Network Security (CO1) assignment.
Python 3.8+, standard library only.

| File | Task | What it shows |
|---|---|---|
| `src/risk.py` | 1 | Likelihood x impact ranking of six attacks |
| `src/ciphers.py` | 2 | Tampering, forgery and replay against a classical cipher |
| `src/blp.py` | 3 | Bell-LaPadula monitor with compartments and break-glass |
| `src/classical.py`, `src/hill.py` | 4, 5 | Five ciphers, Hill inverse (mod 26 and mod 36) |
| `src/analysis.py` | 6 | Brute force, frequency, Kasiski/IoC, n-gram and Hill attacks |
| `src/demo_tasks4_6.py` | 4-6 | Reproduces the report's results |
| `data/` | 6 | Fictitious test note; quadgram counts from common open-source licence texts |

## Run

```bash
python -m src.risk
python -m src.ciphers
python -m src.blp
python -m src.demo_tasks4_6
python -m unittest -v
```

Sample output is in `output/`.

**Educational use only.** Classical ciphers are insecure and must not protect real patient data.
