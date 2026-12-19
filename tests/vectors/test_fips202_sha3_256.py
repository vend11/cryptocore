"""Официальные векторы SHA3-256 из NIST FIPS 202 (алгоритм SHA-3, r=1088)."""
import hashlib

import pytest

from cryptocore.hash.sha3_256 import SHA3_256

MSG_56 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
MSG_112 = (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
           b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")

SHA3_VECTORS = [
    (b"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
    (b"abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
    (MSG_56, "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"),
    (MSG_112, "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18"),
    (b"a" * 1000000,
     "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1"),
]


@pytest.mark.parametrize("data, expected", SHA3_VECTORS,
                         ids=["empty", "abc", "2-block", "4-block", "million-a"])
def test_fips202_vectors(data, expected):
    assert SHA3_256().hash(data) == expected


@pytest.mark.parametrize("data, expected", SHA3_VECTORS,
                         ids=["empty", "abc", "2-block", "4-block", "million-a"])
def test_vectors_match_hashlib(data, expected):
    """Тот же вектор даёт эталон hashlib — контроль корректности литералов."""
    assert hashlib.sha3_256(data).hexdigest() == expected
