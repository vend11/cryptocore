"""Тесты производительности и больших файлов (TEST-5, TEST-7 — Should).

По умолчанию пропускаются. Запуск:
    python tests/run_tests.py --perf
    или: CRYPTOCORE_SLOW_TESTS=1 pytest tests/performance
"""
import hashlib
import os
import time

import pytest

from cryptocore.hash.sha256 import SHA256
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256
from cryptocore.mac.hmac import HMAC
from cryptocore.modes import ctr

SLOW = os.environ.get("CRYPTOCORE_SLOW_TESTS") == "1"
requires_slow = pytest.mark.skipif(
    not SLOW, reason="запуск: python tests/run_tests.py --perf "
                     "(или CRYPTOCORE_SLOW_TESTS=1)")


def _mb_per_sec(data_size, dt):
    return data_size / (1 << 20) / dt


@requires_slow
def test_aes_ctr_throughput():
    """TEST-5: пропускная способность AES-128-CTR на 8 МБ."""
    data = os.urandom(8 << 20)
    start = time.perf_counter()
    ctr.encrypt(os.urandom(16), os.urandom(16), data)
    dt = time.perf_counter() - start
    speed = _mb_per_sec(len(data), dt)
    print(f"AES-128-CTR encrypt: {speed:.2f} MB/s ({dt:.2f} с на 8 МБ)")
    assert speed > 0.3  # санити: реализация не деградировала


@requires_slow
def test_sha256_performance():
    """TEST-5/6: скорость собственной SHA-256 против hashlib на 2 МБ."""
    data = os.urandom(1 << 21)
    start = time.perf_counter()
    SHA256().hash(data)
    mine = time.perf_counter() - start
    start = time.perf_counter()
    hashlib.sha256(data).hexdigest()
    ref = time.perf_counter() - start
    print(f"own SHA-256: {_mb_per_sec(len(data), mine):.2f} MB/s, "
          f"hashlib: {_mb_per_sec(len(data), ref):.2f} MB/s")
    assert mine > 0


@requires_slow
def test_hmac_performance():
    """TEST-5: скорость HMAC-SHA-256 на 8 МБ."""
    data = os.urandom(8 << 20)
    key = os.urandom(32)
    start = time.perf_counter()
    mac = HMAC(key)
    mac.update(data)
    mac.hexdigest()
    dt = time.perf_counter() - start
    print(f"HMAC-SHA-256: {_mb_per_sec(len(data), dt):.2f} MB/s")
    assert dt > 0


@requires_slow
def test_pbkdf2_iteration_scaling():
    """TEST-5: время вывода ключа растёт с числом итераций (100/1000/10000)."""
    timings = {}
    for iterations in (100, 1000, 10000):
        start = time.perf_counter()
        pbkdf2_hmac_sha256(b"benchmark-password", b"benchmark-salt",
                           iterations, 32)
        timings[iterations] = time.perf_counter() - start
        print(f"iterations={iterations:>6,}: {timings[iterations]:.2f} с")
    assert timings[100] < timings[1000] < timings[10000]
    # санити линейности: 10x итераций — не более 20x времени
    assert timings[1000] < timings[100] * 20
    assert timings[10000] < timings[1000] * 20


@requires_slow
def test_large_file_over_1gb(tmp_path):
    """TEST-7: файл больше 1 ГБ хешируется корректно (чанковая обработка)."""
    f = tmp_path / "big.bin"
    chunk = os.urandom(1 << 20)
    with open(f, "wb") as fh:
        for _ in range(1100):
            fh.write(chunk)
    assert f.stat().st_size > (1 << 30)

    h = SHA256()
    with open(f, "rb") as fh:
        for block in iter(lambda: fh.read(8192), b""):
            h.update(block)
    ref = hashlib.sha256()
    with open(f, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            ref.update(block)
    assert h.hexdigest() == ref.hexdigest()


@requires_slow
def test_hmac_very_large_file(tmp_path):
    """TEST-7: 64 МБ файл через compute_file_mac (чанковая обработка)."""
    import hmac as hmac_ref

    f = tmp_path / "huge.bin"
    key = os.urandom(100)
    ref = hmac_ref.new(key, digestmod="sha256")
    with open(f, "wb") as fh:
        chunk = os.urandom(1 << 20)
        for _ in range(64):
            fh.write(chunk)
            ref.update(chunk)
    from cryptocore.mac import compute_file_mac
    assert compute_file_mac(str(f), key) == ref.hexdigest()
