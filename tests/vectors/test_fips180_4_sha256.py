"""Официальные векторы SHA-256 из NIST FIPS 180-4 (примеры из приложения B)."""
import hashlib

import pytest

from cryptocore.hash.sha256 import SHA256

MSG_56 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
MSG_112 = (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
           b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")

SHA256_VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (MSG_56, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    (MSG_112, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
    (b"a" * 1000000,
     "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
]


@pytest.mark.parametrize("data, expected", SHA256_VECTORS,
                         ids=["empty", "abc", "2-block", "4-block", "million-a"])
def test_fips180_4_vectors(data, expected):
    assert SHA256().hash(data) == expected


@pytest.mark.parametrize("data, expected", SHA256_VECTORS,
                         ids=["empty", "abc", "2-block", "4-block", "million-a"])
def test_vectors_match_hashlib(data, expected):
    """Тот же вектор даёт эталон hashlib — контроль корректности литералов."""
    assert hashlib.sha256(data).hexdigest() == expected
