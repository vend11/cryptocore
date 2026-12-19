"""Юнит-тесты режимов шифрования ECB, CBC, CFB, OFB, CTR (без CLI)."""
import os

import pytest
from Crypto.Cipher import AES
from Crypto.Util import Counter

from cryptocore.modes import cbc, cfb, ctr, ecb, ofb
from cryptocore.padding import pad

KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
IV_MODES = ("cbc", "cfb", "ofb", "ctr")
MODE_MODULES = {"cbc": cbc, "cfb": cfb, "ofb": ofb, "ctr": ctr}


# --- ECB ---


@pytest.mark.parametrize("size", [0, 1, 16, 17, 100, 1024])
def test_ecb_roundtrip(size):
    data = os.urandom(size)
    assert ecb.decrypt(KEY, ecb.encrypt(KEY, data)) == data


def test_ecb_output_length():
    assert len(ecb.encrypt(KEY, b"x" * 5)) == 16
    assert len(ecb.encrypt(KEY, b"x" * 16)) == 32


def test_ecb_known_answer():
    # вектор из FIPS 197 (приложение C.1)
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert ecb.encrypt(KEY, pt)[:16] == \
        bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")


def test_ecb_matches_library_reference():
    for size in (5, 16, 33):
        data = os.urandom(size)
        ref = AES.new(KEY, AES.MODE_ECB).encrypt(pad(data))
        assert ecb.encrypt(KEY, data) == ref


def test_ecb_decrypt_bad_length():
    with pytest.raises(ValueError):
        ecb.decrypt(KEY, b"short")


def test_ecb_decrypt_bad_padding():
    block = b"A" * 15 + b"\x00"
    ct = AES.new(KEY, AES.MODE_ECB).encrypt(block)
    with pytest.raises(ValueError):
        ecb.decrypt(KEY, ct)


# --- Режимы с IV ---


@pytest.mark.parametrize("mode", IV_MODES)
@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 100])
def test_mode_roundtrip(mode, size):
    # включая неполные финальные блоки потоковых режимов
    data = os.urandom(size)
    iv = os.urandom(16)
    mod = MODE_MODULES[mode]
    assert mod.decrypt(KEY, iv, mod.encrypt(KEY, iv, data)) == data


@pytest.mark.parametrize("mode", ("cfb", "ofb", "ctr"))
def test_stream_modes_do_not_pad(mode):
    data = os.urandom(37)
    iv = os.urandom(16)
    assert len(MODE_MODULES[mode].encrypt(KEY, iv, data)) == len(data)


def test_cbc_pads_to_block():
    data = os.urandom(37)
    iv = os.urandom(16)
    assert len(cbc.encrypt(KEY, iv, data)) == 48


@pytest.mark.parametrize("mode", IV_MODES)
def test_mode_matches_library_reference(mode):
    data = os.urandom(37)
    iv = os.urandom(16)
    mod = MODE_MODULES[mode]
    ours = mod.encrypt(KEY, iv, data)
    if mode == "cbc":
        ref = AES.new(KEY, AES.MODE_CBC, iv=iv).encrypt(pad(data))
    elif mode == "cfb":
        ref = AES.new(KEY, AES.MODE_CFB, iv=iv, segment_size=128).encrypt(data)
    elif mode == "ofb":
        ref = AES.new(KEY, AES.MODE_OFB, iv=iv).encrypt(data)
    else:
        ctr_param = Counter.new(128, initial_value=int.from_bytes(iv, "big"))
        ref = AES.new(KEY, AES.MODE_CTR, counter=ctr_param).encrypt(data)
    assert ours == ref


# --- Негативные: некорректный IV и длина шифртекста ---


@pytest.mark.parametrize("mode", IV_MODES)
@pytest.mark.parametrize("bad_iv", [b"", b"A" * 15, b"A" * 17])
def test_mode_rejects_bad_iv_length(mode, bad_iv):
    mod = MODE_MODULES[mode]
    with pytest.raises(ValueError):
        mod.encrypt(KEY, bad_iv, b"data")
    with pytest.raises(ValueError):
        mod.decrypt(KEY, bad_iv, b"A" * 32)


def test_cbc_decrypt_rejects_bad_ciphertext_length():
    # потоковые режимы принимают любую длину, CBC требует кратность 16
    with pytest.raises(ValueError):
        cbc.decrypt(KEY, os.urandom(16), b"A" * 31)
    with pytest.raises(ValueError):
        cbc.decrypt(KEY, os.urandom(16), b"")
