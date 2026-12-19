"""Юнит-тесты GCM (cryptocore.modes.gcm): свойства, тамперинг, эталон."""
import os

import pytest
from Crypto.Cipher import AES as ref_AES

from cryptocore.aead import AuthenticationError
from cryptocore.modes.gcm import GCM, _inc32


# --- AEAD-3: GF(2^128), таблицы и счётчик ---


def test_mult_table_matches_generic():
    """Предвычисленные таблицы совпадают с побитовым умножением на H."""
    gcm = GCM(os.urandom(16))
    h = int.from_bytes(gcm.aes.encrypt(b"\x00" * 16), "big")
    for _ in range(64):
        x = int.from_bytes(os.urandom(16), "big")
        assert gcm._mult_h(x) == gcm._mult_gf(x, h)


def test_inc32_wrap():
    """Счётчик GCM увеличивает только младшие 32 бита с переполнением."""
    assert _inc32(b"\x01" * 12 + b"\xff" * 4) == b"\x01" * 12 + b"\x00" * 4
    assert _inc32(b"\x00" * 12 + b"\x00\x00\x00\xff") == \
        b"\x00" * 12 + b"\x00\x00\x01\x00"
    assert _inc32(b"\x00" * 15 + b"\x01") == b"\x00" * 15 + b"\x02"


# --- Round-trip, пустой AAD и пустой текст ---


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 63, 64, 65, 100, 1000, 8192, 8193])
@pytest.mark.parametrize("aad", [b"", b"x", b"correct_aad"])
def test_round_trip(length, aad):
    key, nonce = os.urandom(16), os.urandom(12)
    pt = os.urandom(length)
    out = GCM(key, nonce).encrypt(pt, aad)
    assert len(out) == 12 + length + 16
    assert GCM(key, nonce).decrypt(out, aad) == pt


def test_round_trip_random_nonce_from_file():
    """Decrypt без явного nonce берёт его из первых 12 байт файла."""
    key = os.urandom(16)
    pt = os.urandom(333)
    out = GCM(key).encrypt(pt, b"header")
    assert GCM(key).decrypt(out, b"header") == pt


def test_explicit_nonce_format():
    """Выход всегда nonce || ciphertext || tag(16)."""
    key, nonce = os.urandom(16), os.urandom(12)
    pt = os.urandom(29)
    out = GCM(key, nonce).encrypt(pt)
    assert out[:12] == nonce
    assert len(out) == 12 + 29 + 16


# --- Сверка с эталонной реализацией PyCryptodome ---


@pytest.mark.parametrize("nonce_len", [8, 12, 16, 60])
def test_reference_cross_check(nonce_len):
    """Nonce произвольной длины совпадает с эталоном в обе стороны."""
    key, nonce = os.urandom(16), os.urandom(nonce_len)
    pt, aad = os.urandom(123), os.urandom(45)
    ours = GCM(key, nonce).encrypt(pt, aad)
    ref = ref_AES.new(key, ref_AES.MODE_GCM, nonce=nonce)
    ref.update(aad)
    ref_ct, ref_tag = ref.encrypt_and_digest(pt)
    assert ours == nonce + ref_ct + ref_tag
    assert GCM(key, nonce).decrypt(ours, aad) == pt

    ref_blob = nonce + ref_ct + ref_tag
    assert GCM(key, nonce).decrypt(ref_blob, aad) == pt


# --- Тамперинг AAD, шифртекста, тега, nonce и ключа ---


def test_aad_tamper_raises():
    """Неверный AAD вызывает AuthenticationError без вывода данных."""
    key = os.urandom(16)
    out = GCM(key).encrypt(b"Secret message", b"correct_aad")
    with pytest.raises(AuthenticationError):
        GCM(key).decrypt(out, b"wrong_aad")
    with pytest.raises(AuthenticationError):
        GCM(key).decrypt(out, b"correct_aadX")
    with pytest.raises(AuthenticationError):
        GCM(key).decrypt(out)


def test_ciphertext_and_tag_bitflip_tamper():
    """Каждый бит шифртекста и тега ломает аутентификацию."""
    key = os.urandom(16)
    out = bytearray(GCM(key).encrypt(os.urandom(8), b"aad"))
    for pos in range(12, len(out)):
        for bit in range(8):
            tampered = bytearray(out)
            tampered[pos] ^= 1 << bit
            with pytest.raises(AuthenticationError):
                GCM(key).decrypt(bytes(tampered), b"aad")


def test_nonce_bitflip_tamper():
    """Изменение nonce тоже обнаруживается (J0 входит в вычисление тега)."""
    key = os.urandom(16)
    out = bytearray(GCM(key).encrypt(os.urandom(16), b"aad"))
    out[0] ^= 0x01
    with pytest.raises(AuthenticationError):
        GCM(key).decrypt(bytes(out), b"aad")


def test_wrong_key_raises():
    key = os.urandom(16)
    out = GCM(key).encrypt(b"data", b"aad")
    with pytest.raises(AuthenticationError):
        GCM(os.urandom(16)).decrypt(out, b"aad")


def test_truncated_input_rejected():
    """Вход короче nonce+tag не содержит ни шифртекста, ни тега."""
    gcm = GCM(os.urandom(16))
    with pytest.raises(Exception):
        gcm.decrypt(b"\x00" * 20)
    with pytest.raises(Exception):
        gcm.decrypt(b"")


@pytest.mark.parametrize("bad_key", [b"A" * 15, b"A" * 17, b""])
def test_invalid_key_length(bad_key):
    with pytest.raises(ValueError):
        GCM(bad_key)


def test_empty_nonce_rejected():
    with pytest.raises(ValueError):
        GCM(os.urandom(16), b"")


# --- Уникальность nonce и большой AAD ---


def test_nonce_uniqueness():
    """1000 шифрований дают 1000 разных nonce по 12 байт."""
    key = os.urandom(16)
    nonces = {GCM(key).nonce for _ in range(1000)}
    assert len(nonces) == 1000
    assert all(len(n) == 12 for n in nonces)


def test_large_aad():
    """AAD 1 МБ обрабатывается поблочно и совпадает с эталоном."""
    key, nonce = os.urandom(16), os.urandom(12)
    aad = os.urandom(1_000_000)
    pt = os.urandom(100_003)
    out = GCM(key, nonce).encrypt(pt, aad)
    ref = ref_AES.new(key, ref_AES.MODE_GCM, nonce=nonce)
    ref.update(aad)
    ref_ct, ref_tag = ref.encrypt_and_digest(pt)
    assert out == nonce + ref_ct + ref_tag
    assert GCM(key, nonce).decrypt(out, aad) == pt
