"""Юнит-тесты Encrypt-then-MAC (cryptocore.aead.etm): AEAD-1 и TEST-9."""

import os

import pytest

from cryptocore.aead import AuthenticationError
from cryptocore.aead.etm import (
    IV_SIZE,
    KEY_SIZE,
    TAG_SIZE,
    _derive_keys,
    etm_decrypt,
    etm_encrypt,
)
from cryptocore.hash.sha256 import SHA256
from cryptocore.mac.hmac import HMAC
from cryptocore.modes import ctr

ENC_INFO = b"cryptocore/etm/v1/encrypt"
MAC_INFO = b"cryptocore/etm/v1/mac"


def _reference_etm(master_key, plaintext, aad, iv):
    """Независимая сборка формата EtM из примитивов спринтов 1, 4 и 5."""
    enc = SHA256()
    enc.update(ENC_INFO + master_key)
    mac = SHA256()
    mac.update(MAC_INFO + master_key)
    ciphertext = ctr.encrypt(enc.digest()[:IV_SIZE], iv, plaintext)
    mac_obj = HMAC(mac.digest())
    mac_obj.update(ciphertext)
    mac_obj.update(aad)
    return iv + ciphertext + mac_obj.digest()


# --- AEAD-1: составная функция и разделение ключей ---


def test_format_matches_composition():
    """Выход = IV(16) || C || T(32): C = CTR(K_e), T = HMAC(K_m, C || AAD)."""
    master_key = os.urandom(KEY_SIZE)
    iv = os.urandom(IV_SIZE)
    pt = os.urandom(41)
    aad = os.urandom(13)
    out = etm_encrypt(master_key, pt, aad, iv=iv)
    assert out == _reference_etm(master_key, pt, aad, iv)
    assert len(out) == IV_SIZE + len(pt) + TAG_SIZE


def test_key_separation():
    """K_e и K_m различны; смена мастер-ключа меняет оба."""
    ke1, km1 = _derive_keys(b"\x01" * KEY_SIZE)
    ke2, km2 = _derive_keys(b"\x02" * KEY_SIZE)
    assert ke1 != km1
    assert ke2 != km2
    assert ke1 != ke2 and km1 != km2
    assert len(ke1) == 16 and len(km1) == 32


def test_mac_covers_ciphertext_and_aad():
    """Тег зависит и от шифртекста, и от AAD (изменение любого ломает проверку)."""
    mk = os.urandom(KEY_SIZE)
    out = etm_encrypt(mk, b"payload", b"aad", iv=os.urandom(IV_SIZE))
    with pytest.raises(AuthenticationError):
        etm_decrypt(mk, out, b"other")
    tampered = bytearray(out)
    tampered[20] ^= 0x01
    with pytest.raises(AuthenticationError):
        etm_decrypt(mk, bytes(tampered), b"aad")


@pytest.mark.parametrize("bad_key", [b"A" * 15, b"A" * 17, b""])
def test_invalid_master_key_length(bad_key):
    with pytest.raises(ValueError):
        etm_encrypt(bad_key, b"data")
    with pytest.raises(ValueError):
        etm_decrypt(bad_key, b"\x00" * 64)


@pytest.mark.parametrize("bad_iv", [b"A" * 15, b"A" * 17])
def test_invalid_explicit_iv(bad_iv):
    with pytest.raises(ValueError):
        etm_encrypt(os.urandom(KEY_SIZE), b"data", iv=bad_iv)


# --- TEST-9: round-trip и катастрофический отказ при тамперинге ---


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 100, 8192, 8193])
@pytest.mark.parametrize("aad", [b"", b"header", b"associated data"])
def test_round_trip(length, aad):
    mk = os.urandom(KEY_SIZE)
    pt = os.urandom(length)
    out = etm_encrypt(mk, pt, aad)
    assert etm_decrypt(mk, out, aad) == pt


def test_wrong_aad_raises_without_plaintext():
    with pytest.raises(AuthenticationError):
        etm_decrypt(os.urandom(KEY_SIZE),
                    etm_encrypt(os.urandom(KEY_SIZE), b"data", b"aad"), b"bad")


def test_ciphertext_bitflip_raises():
    """Каждый бит шифртекста и тега ломает проверку HMAC."""
    mk = os.urandom(KEY_SIZE)
    out = bytearray(etm_encrypt(mk, os.urandom(8), b"aad"))
    for pos in range(IV_SIZE, len(out)):
        for bit in range(8):
            tampered = bytearray(out)
            tampered[pos] ^= 1 << bit
            with pytest.raises(AuthenticationError):
                etm_decrypt(mk, bytes(tampered), b"aad")


def test_wrong_master_key_raises():
    out = etm_encrypt(os.urandom(KEY_SIZE), b"data", b"aad")
    with pytest.raises(AuthenticationError):
        etm_decrypt(os.urandom(KEY_SIZE), out, b"aad")


def test_iv_uniqueness():
    """IV генерируется CSPRNG: 100 шифрований — 100 разных IV."""
    mk = os.urandom(KEY_SIZE)
    ivs = {etm_encrypt(mk, b"x")[:IV_SIZE] for _ in range(100)}
    assert len(ivs) == 100


def test_large_round_trip():
    mk = os.urandom(KEY_SIZE)
    pt = os.urandom(1_000_000)
    aad = os.urandom(300_000)
    out = etm_encrypt(mk, pt, aad)
    assert etm_decrypt(mk, out, aad) == pt


def test_too_short_input_raises():
    with pytest.raises(Exception):
        etm_decrypt(os.urandom(KEY_SIZE), b"\x00" * 40)
