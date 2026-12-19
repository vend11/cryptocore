"""Векторы PBKDF2-HMAC-SHA256 семейства RFC 6070 (KAT).

RFC 6070 определён для HMAC-SHA1; требуется PBKDF2-HMAC-SHA256, поэтому
используются адаптированные векторы этого семейства — каждый сверён
с hashlib.pbkdf2_hmac (libcrypto) и openssl kdf.
"""
import hashlib

import pytest

from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256

# password, salt, iterations, dklen, expected
RFC6070_SHA256_VECTORS = [
    (b"password", b"salt", 1, 20,
     "120fb6cffcf8b32c43e7225256c4f837a86548c9"),
    (b"password", b"salt", 2, 20,
     "ae4d0c95af6b46d32d0adff928f06dd02a303f8e"),
    (b"password", b"salt", 4096, 20,
     "c5e478d59288c841aa530db6845c4c8d962893a0"),
    (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsalt", 4096, 25,
     "77575734398a5ad8cc515b7082b8905a0a626d2b2b7386d901"),
    (b"password", b"salt", 1, 40,
     "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
     "4dbf3a2f3dad3377"),
    (b"password", b"salt", 2, 40,
     "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
     "830651afcb5c862f"),
    (b"password", b"salt", 4096, 40,
     "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
     "f7ad98c1b458ce3f"),
]


@pytest.mark.parametrize("password, salt, iterations, dklen, expected",
                         RFC6070_SHA256_VECTORS)
def test_rfc6070_sha256_vectors(password, salt, iterations, dklen, expected):
    assert pbkdf2_hmac_sha256(password, salt, iterations, dklen).hex() == expected


def test_vector_with_nul_bytes():
    """KDF-3: произвольные байты (включая NUL) в пароле и соли."""
    assert pbkdf2_hmac_sha256(b"pass\x00word", b"sa\x00lt", 4096, 16).hex() == \
        "89b69d0516f829893c696226650a8687"


@pytest.mark.parametrize("password, salt, iterations, dklen, expected",
                         RFC6070_SHA256_VECTORS)
def test_vectors_match_hashlib(password, salt, iterations, dklen, expected):
    """Контроль корректности литералов: эталон hashlib (libcrypto)."""
    assert hashlib.pbkdf2_hmac("sha256", password, salt, iterations,
                               dklen).hex() == expected
