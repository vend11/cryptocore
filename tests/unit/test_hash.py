"""Юнит-тесты SHA-256 и SHA3-256: hashlib-эталон, потоки, переиспользование."""
import hashlib
import io
import os
import random
import sys

import pytest

from cryptocore import CryptoCoreError
from cryptocore.hash import compute_file
from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256


# --- Сверка с hashlib на граничных длинах ---


def test_hashlib_cross_check_various_lengths():
    rng = random.Random(42)
    for n in [0, 1, 2, 54, 55, 56, 57, 63, 64, 65, 127, 128,
              135, 136, 137, 255, 256, 1000, 4096, 8192, 8193]:
        data = rng.randbytes(n)
        assert SHA256().hash(data) == hashlib.sha256(data).hexdigest(), n
        assert SHA3_256().hash(data) == hashlib.sha3_256(data).hexdigest(), n


def test_output_is_lowercase_hex():
    for digest in (SHA256().hash(b"x"), SHA3_256().hash(b"x")):
        assert digest == digest.lower()
        assert len(digest) == 64


# --- Потоковая обработка и переиспользование ---


def test_streaming_updates_match_oneshot():
    rng = random.Random(7)
    data = rng.randbytes(20000)
    for cls, reference in ((SHA256, hashlib.sha256),
                           (SHA3_256, hashlib.sha3_256)):
        for chunk in (1, 3, 64, 65, 135, 136, 137, 4096):
            h = cls()
            for i in range(0, len(data), chunk):
                h.update(data[i:i + chunk])
            assert h.hexdigest() == reference(data).hexdigest(), (cls, chunk)


def test_digest_reusable_and_continuable():
    h = SHA256()
    h.update(b"abc")
    assert h.digest() == h.digest()
    h.update(b"def")
    assert h.hexdigest() == hashlib.sha256(b"abcdef").hexdigest()

    h = SHA3_256()
    h.update(b"abc")
    assert h.digest() == h.digest()
    h.update(b"def")
    assert h.hexdigest() == hashlib.sha3_256(b"abcdef").hexdigest()


def test_sha256_copy_independent():
    """copy() фиксирует состояние: продолжение оригинала не меняет копию."""
    h = SHA256()
    h.update(b"abc")
    clone = h.copy()
    h.update(b"def")
    assert clone.hexdigest() == hashlib.sha256(b"abc").hexdigest()
    assert h.hexdigest() == hashlib.sha256(b"abcdef").hexdigest()


def test_sha256_copy_class():
    """Копия — это SHA256 с независимым буфером и счётчиком длины."""
    h = SHA256()
    h.update(b"x" * 70)  # данные в буфере и обработанные блоки
    clone = h.copy()
    assert isinstance(clone, SHA256)
    clone.update(b"y")
    assert h.hexdigest() == hashlib.sha256(b"x" * 70).hexdigest()
    assert clone.hexdigest() == hashlib.sha256(b"x" * 70 + b"y").hexdigest()


def test_padding_structure():
    for size in (0, 1, 55, 56, 63, 64, 100):
        padded = SHA256().padding(b"a" * size)
        assert len(padded) % 64 == 0
        assert padded[size] == 0x80
        assert padded[size + 1:-8] == b"\x00" * (len(padded) - size - 9)
        assert int.from_bytes(padded[-8:], "big") == size * 8


# --- Лавинный эффект ---


def test_avalanche_effect(capsys):
    """Смена одного бита меняет ~половину бит хеша."""
    original = b"Hello, world!"
    modified = b"Hello, world?"
    bin1 = bin(int(SHA256().hash(original), 16))[2:].zfill(256)
    bin2 = bin(int(SHA256().hash(modified), 16))[2:].zfill(256)
    diff = sum(b1 != b2 for b1, b2 in zip(bin1, bin2))
    print(f"Bits changed: {diff}/256")
    assert 100 < diff < 156


def test_avalanche_single_bit_random():
    rng = random.Random(1)
    for _ in range(5):
        data = rng.randbytes(64)
        flip = bytearray(data)
        pos = rng.randrange(256)
        flip[pos // 8] ^= 1 << (pos % 8)
        bin1 = bin(int(SHA256().hash(bytes(data)), 16))[2:].zfill(256)
        bin2 = bin(int(SHA256().hash(bytes(flip)), 16))[2:].zfill(256)
        diff = sum(a != b for a, b in zip(bin1, bin2))
        assert 100 < diff < 156


# --- compute_file: чанковое хеширование файлов и stdin ---


class _FakeStdin:
    def __init__(self, data):
        self.buffer = io.BytesIO(data)


def test_compute_file_sha256(tmp_path):
    f = tmp_path / "data.bin"
    data = os.urandom(10000)
    f.write_bytes(data)
    assert compute_file(str(f), "sha256") == hashlib.sha256(data).hexdigest()


def test_compute_file_sha3_256(tmp_path):
    f = tmp_path / "data.bin"
    data = os.urandom(10000)
    f.write_bytes(data)
    assert compute_file(str(f), "sha3-256") == hashlib.sha3_256(data).hexdigest()


def test_compute_file_stdin(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _FakeStdin(b"abc"))
    assert compute_file("-", "sha256") == hashlib.sha256(b"abc").hexdigest()


def test_compute_file_small_chunks(tmp_path):
    f = tmp_path / "data.bin"
    data = os.urandom(3000)
    f.write_bytes(data)
    assert compute_file(str(f), "sha256", chunk_size=64) == \
        hashlib.sha256(data).hexdigest()


def test_compute_file_missing(tmp_path):
    with pytest.raises(CryptoCoreError):
        compute_file(str(tmp_path / "nope.bin"), "sha256")


def test_compute_file_unknown_algorithm():
    with pytest.raises(KeyError):
        compute_file("-", "md5")
