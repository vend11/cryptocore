"""Юнит-тесты HMAC-SHA-256 (cryptocore.mac.hmac) без CLI."""
import io
import os
import random
import sys

import pytest

from cryptocore import CryptoCoreError
from cryptocore.mac import compute_file_mac
from cryptocore.mac.hmac import HMAC


def _reference_mac(key, data):
    """Эталонный HMAC из stdlib."""
    import hmac as hmac_ref
    return hmac_ref.new(key, data, "sha256").hexdigest()


# --- Размеры ключей: короче блока, ровно блок, длиннее блока ---


@pytest.mark.parametrize("key_size", [1, 16, 63, 64, 65, 100, 131])
def test_hmac_matches_reference(key_size):
    key = bytes((i * 37 + 11) % 256 for i in range(key_size))
    for data in (b"", b"abc", b"q" * 70000):
        assert HMAC(key, "sha256").compute(data) == _reference_mac(key, data), \
            f"key_size={key_size}"


def test_hmac_rejects_other_hash_function():
    with pytest.raises(CryptoCoreError):
        HMAC(b"key", "sha3-256")


# --- Потоковая обработка ---


def test_hmac_streaming_matches_oneshot():
    rng = random.Random(5)
    data = rng.randbytes(20000)
    key = rng.randbytes(100)
    for chunk in (1, 3, 64, 65, 135, 8192):
        h = HMAC(key, "sha256")
        for i in range(0, len(data), chunk):
            h.update(data[i:i + chunk])
        assert h.hexdigest() == _reference_mac(key, data), chunk


def test_hmac_digest_non_destructive():
    h = HMAC(b"key")
    h.update(b"abc")
    assert h.digest() == h.digest()
    h.update(b"def")
    assert h.hexdigest() == _reference_mac(b"key", b"abcdef")


def test_hmac_copy_independent():
    """copy() фиксирует состояние: копия и оригинал продолжаются независимо."""
    h = HMAC(b"key")
    h.update(b"abc")
    clone = h.copy()
    h.update(b"def")
    assert clone.hexdigest() == _reference_mac(b"key", b"abc")
    assert h.hexdigest() == _reference_mac(b"key", b"abcdef")


def test_hmac_empty_message_matches_reference():
    assert HMAC(b"\x0b" * 20).compute(b"") == _reference_mac(b"\x0b" * 20, b"")


# --- compute_file_mac: файлы и stdin ---


class _FakeStdin:
    def __init__(self, data):
        self.buffer = io.BytesIO(data)


def test_compute_file_mac_file(tmp_path):
    f = tmp_path / "data.bin"
    data = os.urandom(10000)
    key = os.urandom(32)
    f.write_bytes(data)
    assert compute_file_mac(str(f), key) == _reference_mac(key, data)


def test_compute_file_mac_stdin(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _FakeStdin(b"abc"))
    key = b"key"
    assert compute_file_mac("-", key) == _reference_mac(key, b"abc")


def test_compute_file_mac_unknown_algorithm(tmp_path):
    f = tmp_path / "data.bin"
    f.write_bytes(b"abc")
    with pytest.raises(CryptoCoreError):
        compute_file_mac(str(f), b"key", algorithm="sha1")
