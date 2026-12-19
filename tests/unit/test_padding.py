"""Юнит-тесты PKCS#7-дополнения (cryptocore.padding)."""
import os

import pytest

from cryptocore.padding import pad, unpad


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 100])
def test_roundtrip(size):
    data = os.urandom(size)
    assert unpad(pad(data)) == data


def test_full_block_added():
    assert pad(b"A" * 16) == b"A" * 16 + b"\x10" * 16


def test_pad_value():
    assert pad(b"AAAA") == b"AAAA" + b"\x0c" * 12


def test_pad_always_adds_one_to_block():
    assert len(pad(b"")) == 16
    assert len(pad(b"A" * 15)) == 16


@pytest.mark.parametrize("bad", [
    b"",
    b"A" * 15,
    b"A" * 15 + b"\x00",
    b"A" * 15 + b"\x02",
    b"A" * 14 + b"\x01\x02",
])
def test_invalid(bad):
    with pytest.raises(ValueError):
        unpad(bad)
