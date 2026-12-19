"""Юнит-тесты разбора и валидации аргументов (cryptocore.cli_parser)."""
import pytest

from cryptocore import CryptoCoreError
from cryptocore.cli_parser import parse_args

KEY_HEX = "000102030405060708090a0b0c0d0e0f"


# --- Крипто-операции: значения по умолчанию ---


def test_crypto_defaults():
    args = parse_args(["--encrypt", "--input", "f.txt"])
    assert args.mode == "ecb"  # mode подставляется валидатором
    assert args.output == "f.txt.enc"
    assert args.aad == b""
    assert args.command is None


def test_decrypt_output_default():
    args = parse_args(["--decrypt", "--key", KEY_HEX, "--input", "f.bin"])
    assert args.output == "f.bin.dec"


def test_crypto_iv_kept_as_hex_string():
    # для не-GCM режимов IV остаётся hex-строкой, конвертация — в main
    args = parse_args(["--mode", "cbc", "--decrypt", "--key", KEY_HEX,
                       "--iv", "00" * 16, "--input", "f.bin"])
    assert args.iv == "00" * 16


def test_crypto_nonce_and_aad_parsed_to_bytes():
    args = parse_args(["--mode", "gcm", "--encrypt", "--key", KEY_HEX,
                       "--nonce", "aabbccddeeff001122334455",
                       "--aad", "beef", "--input", "f.txt"])
    assert args.nonce == bytes.fromhex("aabbccddeeff001122334455")
    assert args.aad == b"\xbe\xef"


# --- Крипто-операции: негативные ---


def test_neither_encrypt_nor_decrypt():
    with pytest.raises(SystemExit):
        parse_args(["--algorithm", "aes", "--input", "f.txt"])


def test_encrypt_and_decrypt_conflict():
    with pytest.raises(CryptoCoreError):
        parse_args(["--encrypt", "--decrypt", "--input", "f.txt"])


def test_decrypt_requires_key():
    with pytest.raises(CryptoCoreError):
        parse_args(["--decrypt", "--input", "f.bin"])


def test_input_required():
    with pytest.raises(CryptoCoreError):
        parse_args(["--encrypt", "--key", KEY_HEX])


@pytest.mark.parametrize("bad_key", ["zz-not-hex", "aabb", "0" * 30])
def test_bad_key(bad_key):
    with pytest.raises(CryptoCoreError):
        parse_args(["--encrypt", "--key", bad_key, "--input", "f.txt"])


def test_iv_rejected_on_encrypt():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "cbc", "--encrypt", "--key", KEY_HEX,
                    "--iv", "00" * 16, "--input", "f.txt"])


def test_iv_rejected_with_ecb():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "ecb", "--decrypt", "--key", KEY_HEX,
                    "--iv", "00" * 16, "--input", "f.bin"])


@pytest.mark.parametrize("bad_iv", ["zz-not-hex", "aabb", "0" * 34])
def test_bad_iv(bad_iv):
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "cbc", "--decrypt", "--key", KEY_HEX,
                    "--iv", bad_iv, "--input", "f.bin"])


def test_nonce_only_allowed_in_gcm():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "ctr", "--encrypt", "--key", KEY_HEX,
                    "--nonce", "aabb", "--input", "f.txt"])


def test_aad_only_allowed_in_gcm():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "cbc", "--encrypt", "--key", KEY_HEX,
                    "--aad", "aabb", "--input", "f.txt"])


def test_nonce_and_iv_conflict():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "gcm", "--encrypt", "--key", KEY_HEX,
                    "--nonce", "aabb", "--iv", "ccdd", "--input", "f.txt"])


def test_aad_must_be_hex():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "gcm", "--encrypt", "--key", KEY_HEX,
                    "--aad", "xyz", "--input", "f.txt"])


def test_output_overwrite_input():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "ecb", "--encrypt", "--key", KEY_HEX,
                    "--input", "same.txt", "--output", "same.txt"])


def test_unknown_algorithm_rejected():
    with pytest.raises(SystemExit):
        parse_args(["--algorithm", "des", "--encrypt", "--input", "f.txt"])


# --- dgst: правила валидации ---


def test_dgst_algorithm_lowercase():
    args = parse_args(["dgst", "--algorithm", "SHA256", "--input", "f"])
    assert args.algorithm == "sha256"


def test_dgst_requires_algorithm():
    with pytest.raises(CryptoCoreError):
        parse_args(["dgst", "--input", "f"])


def test_dgst_requires_input():
    with pytest.raises(SystemExit):
        parse_args(["dgst", "--algorithm", "sha256"])


def test_dgst_rejects_key_without_mac():
    with pytest.raises(CryptoCoreError):
        parse_args(["dgst", "--algorithm", "sha256", "--key", KEY_HEX,
                    "--input", "f"])


@pytest.mark.parametrize("bad_hex", ["zz", "aabb", "0" * 34])
def test_cmac_key_must_be_16_bytes(bad_hex):
    with pytest.raises(CryptoCoreError):
        parse_args(["dgst", "--cmac", "--key", bad_hex, "--input", "f"])


def test_hmac_key_any_length_ok():
    args = parse_args(["dgst", "--hmac", "--key", "aabb", "--input", "f"])
    assert args.dgst_key == "aabb"


def test_hmac_requires_key():
    with pytest.raises(CryptoCoreError):
        parse_args(["dgst", "--hmac", "--input", "f"])


def test_hmac_and_cmac_conflict():
    with pytest.raises(CryptoCoreError):
        parse_args(["dgst", "--hmac", "--cmac", "--key", KEY_HEX,
                    "--input", "f"])


def test_hmac_requires_sha256():
    with pytest.raises(CryptoCoreError):
        parse_args(["dgst", "--algorithm", "sha3-256", "--hmac",
                    "--key", KEY_HEX, "--input", "f"])


def test_verify_requires_mac():
    with pytest.raises(CryptoCoreError):
        parse_args(["dgst", "--algorithm", "sha256", "--verify", "f.mac",
                    "--input", "f"])


def test_dgst_rejects_crypto_flags():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "ctr", "dgst", "--algorithm", "sha256",
                    "--input", "f"])


def test_dgst_output_overwrite_input():
    with pytest.raises(CryptoCoreError):
        parse_args(["dgst", "--algorithm", "sha256",
                    "--input", "same.txt", "--output", "same.txt"])


# --- derive: правила валидации ---


def test_derive_defaults():
    args = parse_args(["derive", "--password", "p"])
    assert args.iterations == 100000
    assert args.length == 32
    assert args.algorithm == "pbkdf2"


def test_derive_password_and_file_conflict():
    with pytest.raises(CryptoCoreError):
        parse_args(["derive", "--password", "p", "--password-file", "x"])


def test_derive_password_required(monkeypatch):
    monkeypatch.delenv("CRYPTOCORE_PASSWORD", raising=False)
    with pytest.raises(CryptoCoreError):
        parse_args(["derive"])


def test_derive_password_from_env(monkeypatch):
    monkeypatch.setenv("CRYPTOCORE_PASSWORD", "env-secret")
    args = parse_args(["derive"])
    assert args.password is None  # пароль читается позже из окружения


@pytest.mark.parametrize("argv", [
    ["--iterations", "0"],
    ["--iterations", "-5"],
    ["--length", "0"],
])
def test_derive_invalid_counts(argv):
    with pytest.raises(CryptoCoreError):
        parse_args(["derive", "--password", "p", *argv])


def test_derive_rejects_crypto_flags():
    with pytest.raises(CryptoCoreError):
        parse_args(["--mode", "cbc", "derive", "--password", "p"])
