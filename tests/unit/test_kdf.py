"""Юнит-тесты KDF: PBKDF2-HMAC-SHA256 и иерархия ключей (без CLI)."""
import hashlib
import hmac as hmac_ref

import pytest

from cryptocore.kdf.hkdf import derive_key
from cryptocore.kdf.pbkdf2 import hmac_sha256, pbkdf2_hmac_sha256, salt_to_bytes


# --- PBKDF2: детерминизм и длины ---


def test_deterministic():
    a = pbkdf2_hmac_sha256(b"pwd", b"salt-bytes", 100, 37)
    b = pbkdf2_hmac_sha256(b"pwd", b"salt-bytes", 100, 37)
    assert a == b


def test_lengths_1_to_100():
    for length in range(1, 101):
        key = pbkdf2_hmac_sha256(b"password", b"salt", 2, length)
        assert len(key) == length


def test_block_boundaries():
    """Границы блоков T_i: 31/32/33/64/65 байт против hashlib."""
    for dklen in (1, 31, 32, 33, 64, 65, 100):
        assert pbkdf2_hmac_sha256(b"password", b"salt", 3, dklen) == \
            hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 3, dklen)


@pytest.mark.parametrize("iterations, dklen",
                         [(1, 16), (2, 25), (10, 32), (100, 33),
                          (1000, 64), (1000, 65), (2000, 1)])
def test_interop_hashlib_random_params(iterations, dklen):
    password = b"interop-password-\x01\xfe"
    salt = b"interop-salt-\x00\xff\x80"
    assert pbkdf2_hmac_sha256(password, salt, iterations, dklen) == \
        hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen)


# --- Пароли и соли любой длины, str/bytes ---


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
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"p", b"s", True, 32)


# --- PRF-обёртка над HMAC из Sprint 5 ---


def test_hmac_sha256_wrapper_matches_reference():
    """hmac_sha256 совпадает с hmac.new/sha256 на разных ключах и данных."""
    for key_len in (0, 1, 32, 64, 65, 100):
        for msg_len in (0, 1, 55, 64, 200):
            key = bytes(range(key_len))
            msg = bytes((i * 7) % 256 for i in range(msg_len))
            assert hmac_sha256(key, msg) == \
                hmac_ref.new(key, msg, hashlib.sha256).digest()


# --- Иерархия ключей ---


def test_derive_key_deterministic():
    master = b"0" * 32
    assert derive_key(master, "encryption", 32) == derive_key(master, "encryption", 32)
    assert derive_key(master, "enc", 100) == derive_key(master, "enc", 100)


def test_derive_key_methodichka_example():
    """Пример из задания: master = b'0' * 32, context 'encryption'/'authentication'."""
    master = b"0" * 32
    key1 = derive_key(master, "encryption", 32)
    key2 = derive_key(master, "authentication", 32)
    # значения сверены с эталоном hmac.new(master, context || counter, sha256)
    assert key1.hex() == ("bd40f17beb04b988460ad2588d2b4072"
                          "b75406352d1c43cf03e98cf9f48ddab5")
    assert key2.hex() == ("170cf635bf7ca5297e60ee803662dd1f"
                          "51aaf50a3fd7b868cbd000c9c44445e7")
    assert key1 != key2


def test_context_separation():
    master = bytes(range(32))
    keys = [derive_key(master, context, 32)
            for context in ("encryption", "authentication", "mac", "iv",
                            "key-wrap", "file-1", "file-2")]
    assert len(set(keys)) == len(keys)
    # контексты одного мастера не дают префиксно связанных ключей
    assert derive_key(master, "file", 32) != derive_key(master, "file-1", 32)


def test_derive_key_matches_reference_chain():
    """HMAC(master, context || counter), counter с 1 — цепочка против hmac.new."""
    master = b"\x11" * 32
    for context in ("encryption", "аутентификация", "cfg/v2"):
        ctx = context.encode("utf-8")
        for length in (1, 16, 32, 33, 64, 65, 100):
            expected = b""
            counter = 1
            while len(expected) < length:
                expected += hmac_ref.new(master, ctx + counter.to_bytes(4, "big"),
                                         hashlib.sha256).digest()
                counter += 1
            assert derive_key(master, context, length) == expected[:length]


def test_derive_key_prefix_property():
    """Ключ короткой длины — префикс ключа большей длины (произвольная длина)."""
    master = b"M" * 16
    assert derive_key(master, "kdf", 16) == derive_key(master, "kdf", 48)[:16]


def test_derive_key_str_inputs():
    """Мастер-ключ и контекст принимаются и как str, и как bytes."""
    assert derive_key("master", "ctx", 32) == \
        derive_key(b"master", b"ctx", 32)


def test_derive_key_invalid_params():
    master = b"0" * 32
    assert derive_key(master, "enc", 1)  # минимальная длина
    with pytest.raises(ValueError):
        derive_key(master, "enc", 0)
    with pytest.raises(ValueError):
        derive_key(master, "enc", -1)
