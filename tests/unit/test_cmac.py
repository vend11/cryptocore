"""Юнит-тесты AES-CMAC (cryptocore.mac.cmac) без CLI."""
import random

import pytest
from Crypto.Cipher import AES as ref_AES
from Crypto.Hash import CMAC as ref_CMAC

from cryptocore.mac import compute_file_mac
from cryptocore.mac.cmac import AES_CMAC

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 100, 1000])
def test_cmac_matches_pycryptodome_reference(size):
    rng = random.Random(size)
    data = rng.randbytes(size)
    ref = ref_CMAC.new(KEY, ciphermod=ref_AES)
    ref.update(data)
    assert AES_CMAC(KEY).compute(data) == ref.hexdigest()


def test_cmac_streaming_matches_oneshot():
    rng = random.Random(9)
    data = rng.randbytes(20000)
    for chunk in (1, 3, 16, 17, 33, 8192):
        mac = AES_CMAC(KEY)
        for i in range(0, len(data), chunk):
            mac.update(data[i:i + chunk])
        assert mac.hexdigest() == AES_CMAC(KEY).compute(data), chunk


def test_cmac_digest_non_destructive():
    mac = AES_CMAC(KEY)
    mac.update(b"abc")
    first = mac.hexdigest()
    assert mac.digest() == bytes.fromhex(first)
    mac.update(b"def")
    ref = ref_CMAC.new(KEY, ciphermod=ref_AES)
    ref.update(b"abcdef")
    assert mac.hexdigest() == ref.hexdigest()


def test_cmac_bad_key_size():
    with pytest.raises(ValueError):
        AES_CMAC(b"short")
    with pytest.raises(ValueError):
        AES_CMAC(b"A" * 17)


def test_compute_file_mac_cmac(tmp_path):
    data = b"bank transfer"
    f = tmp_path / "data.bin"
    f.write_bytes(data)
    ref = ref_CMAC.new(KEY, ciphermod=ref_AES)
    ref.update(data)
    assert compute_file_mac(str(f), KEY, algorithm="cmac") == ref.hexdigest()
