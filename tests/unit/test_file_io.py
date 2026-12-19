"""Юнит-тесты файлового ввода-вывода (cryptocore.file_io)."""
import os

import pytest

from cryptocore import CryptoCoreError
from cryptocore.file_io import read_file, write_file


def test_roundtrip_binary(tmp_path):
    data = bytes(range(256)) * 3 + os.urandom(1000)
    f = tmp_path / "data.bin"
    write_file(str(f), data)
    assert read_file(str(f)) == data


def test_write_creates_new_file(tmp_path):
    f = tmp_path / "new.bin"
    assert not f.exists()
    write_file(str(f), b"payload")
    assert f.read_bytes() == b"payload"


def test_write_overwrites_existing(tmp_path):
    f = tmp_path / "data.bin"
    f.write_bytes(b"old")
    write_file(str(f), b"new")
    assert f.read_bytes() == b"new"


def test_read_missing_file(tmp_path):
    with pytest.raises(CryptoCoreError) as exc:
        read_file(str(tmp_path / "nope.bin"))
    assert "cannot read input file" in str(exc.value)


def test_write_to_missing_directory(tmp_path):
    with pytest.raises(CryptoCoreError) as exc:
        write_file(str(tmp_path / "no-such-dir" / "out.bin"), b"data")
    assert "cannot write output file" in str(exc.value)


@pytest.mark.skipif(os.name != "posix", reason="требуется POSIX-права доступа")
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                    reason="под root права доступа не действуют")
def test_read_no_permission(tmp_path):
    f = tmp_path / "secret.bin"
    f.write_bytes(b"classified")
    f.chmod(0o000)
    try:
        with pytest.raises(CryptoCoreError):
            read_file(str(f))
    finally:
        f.chmod(0o644)


@pytest.mark.skipif(os.name != "posix", reason="требуется POSIX-права доступа")
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                    reason="под root права доступа не действуют")
def test_write_no_permission(tmp_path):
    restricted = tmp_path / "restricted"
    restricted.mkdir()
    restricted.chmod(0o500)
    try:
        with pytest.raises(CryptoCoreError):
            write_file(str(restricted / "out.bin"), b"data")
    finally:
        restricted.chmod(0o700)
