"""Интеграционные тесты CLI: подкоманда derive (PBKDF2-HMAC-SHA256)."""
import hashlib
import io
import os
import sys

import pytest

from cryptocore.cli_parser import parse_args
from cryptocore.main import main


# --- Векторы RFC 6070 через CLI ---


def test_cli_rfc6070_vector_1(run_cli):
    """TEST-1 через CLI: --salt задаётся hex-строкой."""
    r = run_cli("derive", "--password", "password", "--salt", "73616c74",
                "--iterations", "1", "--length", "20")
    assert r.returncode == 0
    assert r.stdout.decode() == "120fb6cffcf8b32c43e7225256c4f837a86548c9 73616c74\n"


def test_cli_rfc6070_vector_2(run_cli):
    r = run_cli("derive", "--password", "password", "--salt", "73616c74",
                "--iterations", "2", "--length", "20")
    assert r.returncode == 0
    assert r.stdout.decode() == "ae4d0c95af6b46d32d0adff928f06dd02a303f8e 73616c74\n"


def test_cli_text_salt(run_cli):
    """Соль не в hex трактуется как текст (пример задания: fixedappsalt)."""
    r = run_cli("derive", "--password", "app_key", "--salt", "fixedappsalt",
                "--iterations", "10", "--length", "32")
    expected = hashlib.pbkdf2_hmac("sha256", b"app_key", b"fixedappsalt",
                                   10, 32).hex()
    assert r.returncode == 0
    key_hex, salt_hex = r.stdout.decode().split()
    assert key_hex == expected
    assert salt_hex == b"fixedappsalt".hex()


# --- Случайная соль и формат вывода ---


def test_cli_auto_salt_format(run_cli):
    """TEST-7 (часть): без --salt — случайная соль 16 байт, вывод KEY_HEX SALT_HEX."""
    r = run_cli("derive", "--password", "p", "--iterations", "1", "--length", "16")
    assert r.returncode == 0
    key_hex, salt_hex = r.stdout.decode().split()
    assert len(key_hex) == 32 and len(salt_hex) == 32
    assert bytes.fromhex(key_hex) == hashlib.pbkdf2_hmac(
        "sha256", b"p", bytes.fromhex(salt_hex), 1, 16)


def test_cli_salt_randomness_1000():
    """TEST-7: 1000 автосолей без дубликатов."""
    salts = set()
    for _ in range(1000):
        buf = io.StringIO()
        real_stdout = sys.stdout
        sys.stdout = buf
        try:
            assert main(["derive", "--password", "p",
                         "--iterations", "1", "--length", "16"]) == 0
        finally:
            sys.stdout = real_stdout
        salts.add(buf.getvalue().split()[1])
    assert len(salts) == 1000


def test_cli_output_file_raw_bytes(tmp_path, run_cli):
    """CLI-4/IO-3: --output пишет сырые байты ключа; соль в файл не попадает."""
    out = tmp_path / "key.bin"
    r = run_cli("derive", "--password", "p", "--salt", "73616c74",
                "--iterations", "1", "--length", "20", "--output", str(out))
    assert r.returncode == 0
    key_hex, salt_hex = r.stdout.decode().split()
    data = out.read_bytes()
    assert data == bytes.fromhex(key_hex)
    assert len(data) == 20
    assert bytes.fromhex(salt_hex) not in data


# --- Источники пароля ---


def test_cli_password_file(tmp_path, run_cli):
    """CLI-5: пароль из файла."""
    pf = tmp_path / "pass.txt"
    pf.write_text("file-secret\n", encoding="utf-8")
    r = run_cli("derive", "--password-file", str(pf),
                "--salt", "73616c74", "--iterations", "1", "--length", "16")
    expected = hashlib.pbkdf2_hmac("sha256", b"file-secret", b"salt", 1, 16).hex()
    assert r.returncode == 0
    assert r.stdout.decode().split()[0] == expected


def test_cli_password_env(tmp_path, run_cli):
    """CLI-5: пароль из переменной окружения CRYPTOCORE_PASSWORD."""
    r = run_cli("derive", "--salt", "73616c74", "--iterations", "1",
                "--length", "16", env={"CRYPTOCORE_PASSWORD": "env-secret"})
    expected = hashlib.pbkdf2_hmac("sha256", b"env-secret", b"salt", 1, 16).hex()
    assert r.returncode == 0
    assert r.stdout.decode().split()[0] == expected


def test_cli_missing_password_file(tmp_path, run_cli):
    r = run_cli("derive", "--password-file", str(tmp_path / "nope.txt"),
                "--iterations", "1")
    assert r.returncode != 0
    assert "error" in r.stderr.decode().lower()


def test_cli_password_not_printed(run_cli):
    """TEST-7 (гигиена памяти): пароль не попадает в stdout/stderr."""
    secret = "super-secret-password-\x01"
    r = run_cli("derive", "--password", secret, "--iterations", "1",
                "--length", "16")
    assert r.returncode == 0
    assert secret.encode() not in r.stdout + r.stderr


# --- Значения по умолчанию и ошибки ---


def test_cli_defaults():
    """CLI-2: значения по умолчанию iterations=100000, length=32, algorithm=pbkdf2."""
    args = parse_args(["derive", "--password", "p"])
    assert args.iterations == 100000
    assert args.length == 32
    assert args.algorithm == "pbkdf2"


def test_cli_errors(run_cli):
    assert run_cli("derive", "--iterations", "1").returncode == 1  # нет пароля
    assert run_cli("derive", "--password", "p", "--iterations", "0",
                   ).returncode == 1
    assert run_cli("derive", "--password", "p", "--iterations", "1",
                   "--length", "0").returncode == 1
    assert run_cli("derive", "--password", "p", "--password-file", "x",
                   "--iterations", "1").returncode == 1
    assert run_cli("derive", "--password", "p", "--algorithm", "scrypt",
                   ).returncode != 0
