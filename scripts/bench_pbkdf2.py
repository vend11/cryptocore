"""TEST-8: замер времени PBKDF2-HMAC-SHA256 (10k/100k/1M итераций)."""

import sys
import time

from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256


def bench(iterations, length=32):
    """Выводит время одного вывода ключа с заданным числом итераций."""
    start = time.perf_counter()
    pbkdf2_hmac_sha256(b"benchmark-password", b"benchmark-salt", iterations, length)
    dt = time.perf_counter() - start
    print(f"iterations={iterations:>9,}  length={length:>3}  "
          f"время: {dt:7.2f} с  ({dt / iterations * 1e6:.0f} мкс/итерация)",
          flush=True)


if __name__ == "__main__":
    print("PBKDF2-HMAC-SHA256, собственная реализация (Sprint 5 HMAC + copy)")
    print(f"Python {sys.version.split()[0]}")
    for iterations in (10_000, 100_000, 1_000_000):
        bench(iterations)