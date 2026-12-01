"""Тесты PBKDF2 Sprint 7: RFC 6070 (HMAC-SHA256), длины, hashlib, детерминизм."""

import hashlib
import hmac as hmac_ref

import pytest

from cryptocore.kdf.pbkdf2 import hmac_sha256, pbkdf2_hmac_sha256, salt_to_bytes

# RFC 6070 определён для HMAC-SHA1; в задании (KDF-1) требуется PBKDF2-HMAC-SHA256,
# поэтому используются адаптированные векторы этого семейства — каждый сверён
# с hashlib.pbkdf2_hmac (OpenSSL) и openssl kdf.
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


# --- TEST-1: known-answer векторы RFC 6070 для HMAC-SHA256 ---

@pytest.mark.parametrize("password, salt, iterations, dklen, expected",
                         RFC6070_SHA256_VECTORS)
def test_rfc6070_sha256_vectors(password, salt, iterations, dklen, expected):
    assert pbkdf2_hmac_sha256(password, salt, iterations, dklen).hex() == expected


def test_vector_with_nul_bytes():
    """KDF-3: произвольные байты (включая NUL) в пароле и соли."""
    assert pbkdf2_hmac_sha256(b"pass\x00word", b"sa\x00lt", 4096, 16).hex() == \
        "89b69d0516f829893c696226650a8687"


def test_rfc6070_vectors_match_hashlib():
    """TEST-1/4: те же векторы даёт эталон hashlib (OpenSSL libcrypto)."""
    for password, salt, iterations, dklen, expected in RFC6070_SHA256_VECTORS:
        assert hashlib.pbkdf2_hmac("sha256", password, salt, iterations,
                                   dklen).hex() == expected


# --- TEST-2: детерминизм ---

def test_deterministic():
    a = pbkdf2_hmac_sha256(b"pwd", b"salt-bytes", 100, 37)
    b = pbkdf2_hmac_sha256(b"pwd", b"salt-bytes", 100, 37)
    assert a == b


# --- TEST-3: произвольные длины 1..100 ---

def test_lengths_1_to_100():
    for length in range(1, 101):
        key = pbkdf2_hmac_sha256(b"password", b"salt", 2, length)
        assert len(key) == length


def test_block_boundaries():
    """Границы блоков T_i: 31/32/33/64/65 байт против hashlib."""
    for dklen in (1, 31, 32, 33, 64, 65, 100):
        assert pbkdf2_hmac_sha256(b"password", b"salt", 3, dklen) == \
            hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 3, dklen)


# --- TEST-4: совместимость с OpenSSL (hashlib — биндинг libcrypto) ---

@pytest.mark.parametrize("iterations, dklen",
                         [(1, 16), (2, 25), (10, 32), (100, 33),
                          (1000, 64), (1000, 65), (2000, 1)])
def test_interop_hashlib_random_params(iterations, dklen):
    password = b"interop-password-\x01\xfe"
    salt = b"interop-salt-\x00\xff\x80"
    assert pbkdf2_hmac_sha256(password, salt, iterations, dklen) == \
        hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen)


# --- KDF-3: пароли и соли любой длины, str/bytes ---

def test_str_password_and_unicode():
    assert pbkdf2_hmac_sha256("пароль-пароль", "соль", 10, 32) == \
        pbkdf2_hmac_sha256("пароль-пароль".encode("utf-8"),
                           "соль".encode("utf-8"), 10, 32)


def test_long_password_and_long_salt():
    password = b"P" * 200  # длиннее блока HMAC: ключ сначала хешируется
    salt = b"S" * 130
    assert pbkdf2_hmac_sha256(password, salt, 5, 32) == \
        hashlib.pbkdf2_hmac("sha256", password, salt, 5, 32)


def test_salt_to_bytes_rules():
    assert salt_to_bytes("73616c74") == b"salt"
    assert salt_to_bytes("fixedappsalt") == b"fixedappsalt"
    assert salt_to_bytes(b"\x01\x02") == b"\x01\x02"
    assert salt_to_bytes("") == b""


def test_str_salt_hex_and_text():
    hex_key = pbkdf2_hmac_sha256("password", "73616c74", 2, 20)
    text_key = pbkdf2_hmac_sha256("password", "fixedappsalt", 2, 20)
    assert hex_key == pbkdf2_hmac_sha256("password", b"salt", 2, 20)
    assert text_key == pbkdf2_hmac_sha256("password", b"fixedappsalt", 2, 20)
    assert hex_key != text_key


def test_invalid_params():
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"p", b"s", 0, 32)
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"p", b"s", -5, 32)
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"p", b"s", 10, 0)
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"p", b"s", "10", 32)


# --- PRF-обёртка над Sprint 5 HMAC ---

def test_hmac_sha256_wrapper_matches_reference():
    """hmac_sha256 (Sprint 5) совпадает с hmac.new/sha256."""
    for key_len in (0, 1, 32, 64, 65, 100):
        for msg_len in (0, 1, 55, 64, 200):
            key = bytes(range(key_len))
            msg = bytes((i * 7) % 256 for i in range(msg_len))
            assert hmac_sha256(key, msg) == \
                hmac_ref.new(key, msg, hashlib.sha256).digest()