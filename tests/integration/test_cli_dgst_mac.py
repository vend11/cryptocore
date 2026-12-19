"""Интеграционные тесты CLI: подкоманда dgst — хеши, HMAC, CMAC, --verify."""
import hashlib
import hmac as hmac_ref
import os

import pytest

from cryptocore.mac.cmac import AES_CMAC

CLI_KEY_HEX = "00112233445566778899aabbccddeeff"
CLI_KEY = bytes.fromhex(CLI_KEY_HEX)
CLI_KEY2_HEX = "0f0e0d0c0b0a09080706050403020100"
CMAC_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
CMAC_KEY_HEX = CMAC_KEY.hex()


def _reference_mac(key, data):
    """Эталонный HMAC из stdlib."""
    return hmac_ref.new(key, data, "sha256").hexdigest()


# --- dgst: обычное хеширование ---


def test_cli_dgst_sha256(tmp_path, run_cli):
    f = tmp_path / "doc.txt"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha256", "--input", str(f))
    assert r.returncode == 0
    expected = f"{hashlib.sha256(b'abc').hexdigest()}  {f}\n"
    assert r.stdout.decode() == expected


def test_cli_dgst_sha3_256(tmp_path, run_cli):
    f = tmp_path / "backup.tar"
    f.write_bytes(b"x" * 1000)
    r = run_cli("dgst", "--algorithm", "sha3-256", "--input", str(f))
    assert r.returncode == 0
    expected = f"{hashlib.sha3_256(b'x' * 1000).hexdigest()}  {f}\n"
    assert r.stdout.decode() == expected


def test_cli_dgst_algorithm_case_insensitive(tmp_path, run_cli):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "SHA256", "--input", str(f))
    assert r.returncode == 0
    assert r.stdout.decode().startswith(hashlib.sha256(b"abc").hexdigest())


def test_cli_dgst_empty_file(tmp_path, run_cli):
    f = tmp_path / "empty"
    f.write_bytes(b"")
    r = run_cli("dgst", "--algorithm", "sha256", "--input", str(f))
    assert r.returncode == 0
    assert r.stdout.decode() == (
        f"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        f"  {f}\n")


def test_cli_dgst_stdin(run_cli):
    r = run_cli("dgst", "--algorithm", "sha256", "--input", "-",
                stdin=b"abc")
    assert r.returncode == 0
    assert r.stdout.decode() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -\n")


def test_cli_dgst_output_flag(tmp_path, run_cli):
    f = tmp_path / "data.bin"
    f.write_bytes(b"abc")
    out = tmp_path / "data.sha256"
    r = run_cli("dgst", "--algorithm", "sha256", "--input", str(f),
                "--output", str(out))
    assert r.returncode == 0
    assert r.stdout == b""
    expected = f"{hashlib.sha256(b'abc').hexdigest()}  {f}\n"
    assert out.read_text() == expected


def test_cli_dgst_missing_input_file(run_cli):
    r = run_cli("dgst", "--algorithm", "sha256", "--input", "no_such_file.bin")
    assert r.returncode != 0
    assert "error" in r.stderr.decode().lower()


def test_cli_dgst_unknown_algorithm(tmp_path, run_cli):
    f = tmp_path / "f"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "md5", "--input", str(f))
    assert r.returncode != 0


@pytest.mark.parametrize("pre_args, post_args", [
    (["--key", "00" * 16], []),
    ([], ["--key", "00" * 16]),
    (["--iv", "00" * 16], []),
    ([], ["--iv", "00" * 16]),
    (["--encrypt"], []),
    ([], ["--encrypt"]),
    (["--decrypt"], []),
    (["--mode", "ctr"], []),
    ([], ["--mode", "ctr"]),
], ids=["key-pre", "key-post", "iv-pre", "iv-post", "enc-pre", "enc-post",
        "dec-pre", "mode-pre", "mode-post"])
def test_cli_dgst_rejects_crypto_args(tmp_path, run_cli, pre_args, post_args):
    """CLI-3: dgst не принимает --key/--iv/--encrypt/--decrypt/--mode."""
    f = tmp_path / "f"
    f.write_bytes(b"abc")
    argv = [*pre_args, "dgst", "--algorithm", "sha256",
            "--input", str(f), *post_args]
    r = run_cli(*argv)
    assert r.returncode != 0


def test_cli_dgst_output_overwrite_input(tmp_path, run_cli):
    f = tmp_path / "same.txt"
    f.write_bytes(b"precious")
    r = run_cli("dgst", "--algorithm", "sha256",
                "--input", str(f), "--output", str(f))
    assert r.returncode != 0
    assert "overwrite" in r.stderr.decode().lower()
    assert f.read_bytes() == b"precious"


# --- dgst: HMAC ---


def test_cli_hmac_sha256_format(tmp_path, run_cli):
    # CLI-3: формат вывода HMAC_VALUE  INPUT_FILE_PATH
    f = tmp_path / "message.txt"
    f.write_bytes(b"some message")
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f))
    assert r.returncode == 0
    expected = _reference_mac(CLI_KEY, b"some message")
    assert r.stdout.decode() == f"{expected}  {f}\n"


def test_cli_hmac_stdin(run_cli):
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", "-", stdin=b"abc")
    assert r.returncode == 0
    expected = _reference_mac(CLI_KEY, b"abc")
    assert r.stdout.decode() == f"{expected}  -\n"


def test_cli_hmac_output_flag(tmp_path, run_cli):
    # IO-3: в файл пишется та же строка стандартного формата
    f = tmp_path / "data.bin"
    f.write_bytes(b"payload")
    out = tmp_path / "data.mac"
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f), "--output", str(out))
    assert r.returncode == 0
    assert r.stdout == b""
    expected = _reference_mac(CLI_KEY, b"payload")
    assert out.read_text() == f"{expected}  {f}\n"


def test_cli_hmac_missing_input_file(run_cli):
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", "no_such_file.bin")
    assert r.returncode != 0
    assert "error" in r.stderr.decode().lower()


def test_cli_hmac_output_overwrite_input(tmp_path, run_cli):
    f = tmp_path / "same.txt"
    f.write_bytes(b"precious")
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f), "--output", str(f))
    assert r.returncode != 0
    assert "overwrite" in r.stderr.decode().lower()
    assert f.read_bytes() == b"precious"


def _write_expected(path, mac, tail=""):
    path.write_text(f"{mac}{tail}\n", encoding="utf-8")


# --- dgst: --verify ---


def test_cli_hmac_verify_ok(tmp_path, run_cli):
    # TEST-2: инструмент подтверждает пару, которую сам же создал
    f = tmp_path / "message.txt"
    f.write_bytes(b"important data")
    expected = _reference_mac(CLI_KEY, b"important data")
    _write_expected(tmp_path / "expected_hmac.txt", expected, f"  {f}")

    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f),
                "--verify", str(tmp_path / "expected_hmac.txt"))
    assert r.returncode == 0
    assert "[OK] HMAC verification successful" in r.stdout.decode()


def test_cli_hmac_verify_without_algorithm(tmp_path, run_cli):
    # пример из ТЗ: --algorithm можно опустить, HMAC всегда sha256
    f = tmp_path / "message.txt"
    f.write_bytes(b"important data")
    expected = _reference_mac(CLI_KEY, b"important data")
    _write_expected(tmp_path / "expected_hmac.txt", expected, f"  {f}")

    r = run_cli("dgst", "--hmac", "--key", CLI_KEY_HEX, "--input", str(f),
                "--verify", str(tmp_path / "expected_hmac.txt"))
    assert r.returncode == 0


@pytest.mark.parametrize("tail", ["", "  message.txt", "  garbage extra"],
                         ids=["bare", "with-filename", "extra-fields"])
def test_cli_hmac_verify_flexible_parsing(tmp_path, run_cli, tail):
    # IO-2: терпимый разбор файла с ожидаемым значением
    f = tmp_path / "message.txt"
    f.write_bytes(b"data")
    expected = _reference_mac(CLI_KEY, b"data")
    _write_expected(tmp_path / "expected.txt", expected, tail)

    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f),
                "--verify", str(tmp_path / "expected.txt"))
    assert r.returncode == 0, r.stderr


def test_cli_hmac_verify_uppercase_expected(tmp_path, run_cli):
    f = tmp_path / "message.txt"
    f.write_bytes(b"data")
    expected = _reference_mac(CLI_KEY, b"data")
    _write_expected(tmp_path / "expected.txt", expected.upper())

    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f),
                "--verify", str(tmp_path / "expected.txt"))
    assert r.returncode == 0


def test_cli_hmac_verify_tampered_file(tmp_path, run_cli):
    # TEST-3: тамперинг входного файла обнаруживается
    f = tmp_path / "file.txt"
    f.write_bytes(b"original content")
    expected = _reference_mac(CLI_KEY, b"original content")
    _write_expected(tmp_path / "original_hmac.txt", expected, f"  {f}")

    data = bytearray(f.read_bytes())
    data[0] ^= 0x01
    f.write_bytes(bytes(data))

    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f),
                "--verify", str(tmp_path / "original_hmac.txt"))
    assert r.returncode == 1
    assert "[ERROR] HMAC verification failed" in r.stdout.decode()


def test_cli_hmac_verify_wrong_key(tmp_path, run_cli):
    # TEST-4: тамперинг ключа обнаруживается
    f = tmp_path / "file.txt"
    f.write_bytes(b"original content")
    expected = _reference_mac(CLI_KEY, b"original content")
    _write_expected(tmp_path / "original_hmac.txt", expected, f"  {f}")

    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY2_HEX, "--input", str(f),
                "--verify", str(tmp_path / "original_hmac.txt"))
    assert r.returncode == 1
    assert "[ERROR] HMAC verification failed" in r.stdout.decode()


def test_cli_verify_missing_expected_file(tmp_path, run_cli):
    f = tmp_path / "file.txt"
    f.write_bytes(b"data")
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f), "--verify", "no_such.mac")
    assert r.returncode != 0
    assert "error" in r.stderr.decode().lower()


# --- dgst: валидация флагов HMAC/CMAC ---


def test_cli_hmac_requires_key(tmp_path, run_cli):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--input", str(f))
    assert r.returncode != 0
    assert "key" in r.stderr.decode().lower()


def test_cli_hmac_bad_key_hex(tmp_path, run_cli):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                "zz-not-hex", "--input", str(f))
    assert r.returncode != 0
    assert "hex" in r.stderr.decode().lower()


def test_cli_hmac_rejects_sha3_256(tmp_path, run_cli):
    # MAC-1: HMAC строится только на SHA-256
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha3-256", "--hmac", "--key",
                CLI_KEY_HEX, "--input", str(f))
    assert r.returncode != 0


def test_cli_key_rejected_without_hmac(tmp_path, run_cli):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha256", "--key", CLI_KEY_HEX,
                "--input", str(f))
    assert r.returncode != 0


def test_cli_verify_rejected_without_mac(tmp_path, run_cli):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha256", "--input", str(f),
                "--verify", "any.file")
    assert r.returncode != 0


def test_cli_hmac_and_cmac_conflict(tmp_path, run_cli):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha256", "--hmac", "--cmac",
                "--key", CLI_KEY_HEX, "--input", str(f))
    assert r.returncode != 0


def test_cli_algorithm_optional_with_mac_required_without(tmp_path, run_cli):
    # для MAC алгоритм не нужен, для обычного хеша обязателен
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--hmac", "--key", CLI_KEY_HEX, "--input", str(f))
    assert r.returncode == 0
    assert r.stdout.decode().startswith(
        _reference_mac(CLI_KEY, b"abc") + "  ")

    r = run_cli("dgst", "--cmac", "--key", CMAC_KEY_HEX, "--input", str(f))
    assert r.returncode == 0
    assert len(r.stdout.decode().split()[0]) == 32

    r = run_cli("dgst", "--input", str(f))
    assert r.returncode != 0
    assert "algorithm" in r.stderr.decode().lower()


# --- dgst: CMAC ---


def test_cli_cmac_format(tmp_path, run_cli):
    f = tmp_path / "message.txt"
    f.write_bytes(b"some message")
    r = run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                CMAC_KEY_HEX, "--input", str(f))
    assert r.returncode == 0
    expected = AES_CMAC(CMAC_KEY).compute(b"some message")
    assert r.stdout.decode() == f"{expected}  {f}\n"


def test_cli_cmac_verify_ok_and_fail(tmp_path, run_cli):
    f = tmp_path / "message.txt"
    f.write_bytes(b"bank transfer")
    expected = AES_CMAC(CMAC_KEY).compute(b"bank transfer")
    _write_expected(tmp_path / "expected.txt", expected, f"  {f}")

    r = run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                CMAC_KEY_HEX, "--input", str(f),
                "--verify", str(tmp_path / "expected.txt"))
    assert r.returncode == 0
    assert "[OK] CMAC verification successful" in r.stdout.decode()

    _write_expected(tmp_path / "wrong.txt", "0" * 32, f"  {f}")
    r = run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                CMAC_KEY_HEX, "--input", str(f),
                "--verify", str(tmp_path / "wrong.txt"))
    assert r.returncode == 1
    assert "[ERROR] CMAC verification failed" in r.stdout.decode()


def test_cli_cmac_bad_key_length(tmp_path, run_cli):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                "aabb", "--input", str(f))
    assert r.returncode != 0
    assert "key" in r.stderr.decode().lower()

    r = run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                "00" * 17, "--input", str(f))
    assert r.returncode != 0


def test_cli_cmac_requires_key(tmp_path, run_cli):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = run_cli("dgst", "--algorithm", "sha256", "--cmac", "--input", str(f))
    assert r.returncode != 0
    assert "key" in r.stderr.decode().lower()
