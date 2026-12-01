"""Тесты KDF Sprint 7: иерархия ключей, CLI derive, соль, OpenSSL."""

import hashlib
import hmac as hmac_ref
import os
import shutil
import subprocess
import sys

import pytest

from cryptocore.cli_parser import parse_args
from cryptocore.kdf.hkdf import derive_key


def _run_cli(*argv, env=None):
    """Запускает CLI отдельным процессом."""
    full_env = None
    if env is not None:
        full_env = dict(os.environ)
        full_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "cryptocore.main", *argv],
        capture_output=True, env=full_env)


# --- TEST-5: детерминизм иерархии ключей ---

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


# --- TEST-6: разделение по контексту ---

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
    """Ключ короткой длины — префикс ключа большей длины (арbitrary length)."""
    master = b"M" * 16
    assert derive_key(master, "kdf", 16) == derive_key(master, "kdf", 48)[:16]


def test_derive_key_invalid_params():
    master = b"0" * 32
    assert derive_key(master, "enc", 1)  # минимальная длина
    with pytest.raises(ValueError):
        derive_key(master, "enc", 0)
    with pytest.raises(ValueError):
        derive_key(master, "enc", -1)


# --- CLI: подкоманда derive ---

def test_cli_rfc6070_vector_1():
    """TEST-1 через CLI: --salt задаётся hex-строкой."""
    r = _run_cli("derive", "--password", "password", "--salt", "73616c74",
                 "--iterations", "1", "--length", "20")
    assert r.returncode == 0
    assert r.stdout.decode() == "120fb6cffcf8b32c43e7225256c4f837a86548c9 73616c74\n"


def test_cli_rfc6070_vector_2():
    r = _run_cli("derive", "--password", "password", "--salt", "73616c74",
                 "--iterations", "2", "--length", "20")
    assert r.returncode == 0
    assert r.stdout.decode() == "ae4d0c95af6b46d32d0adff928f06dd02a303f8e 73616c74\n"


def test_cli_text_salt():
    """Соль не в hex трактуется как текст (пример задания: fixedappsalt)."""
    r = _run_cli("derive", "--password", "app_key", "--salt", "fixedappsalt",
                 "--iterations", "10", "--length", "32")
    expected = hashlib.pbkdf2_hmac("sha256", b"app_key", b"fixedappsalt",
                                   10, 32).hex()
    assert r.returncode == 0
    key_hex, salt_hex = r.stdout.decode().split()
    assert key_hex == expected
    assert salt_hex == b"fixedappsalt".hex()


def test_cli_auto_salt_format():
    """TEST-7 (часть): без --salt — случайная соль 16 байт, вывод KEY_HEX SALT_HEX."""
    r = _run_cli("derive", "--password", "p", "--iterations", "1", "--length", "16")
    assert r.returncode == 0
    key_hex, salt_hex = r.stdout.decode().split()
    assert len(key_hex) == 32 and len(salt_hex) == 32
    assert bytes.fromhex(key_hex) == hashlib.pbkdf2_hmac(
        "sha256", b"p", bytes.fromhex(salt_hex), 1, 16)


def test_cli_salt_randomness_1000():
    """TEST-7: 1000 автосолей без дубликатов."""
    from cryptocore.main import main
    salts = set()
    import io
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


def test_cli_output_file_raw_bytes(tmp_path):
    """CLI-4/IO-3: --output пишет сырые байты ключа; соль в файл не попадает."""
    out = tmp_path / "key.bin"
    r = _run_cli("derive", "--password", "p", "--salt", "73616c74",
                 "--iterations", "1", "--length", "20", "--output", str(out))
    assert r.returncode == 0
    key_hex, salt_hex = r.stdout.decode().split()
    data = out.read_bytes()
    assert data == bytes.fromhex(key_hex)
    assert len(data) == 20
    assert bytes.fromhex(salt_hex) not in data


def test_cli_password_file(tmp_path):
    """CLI-5: пароль из файла."""
    pf = tmp_path / "pass.txt"
    pf.write_text("file-secret\n", encoding="utf-8")
    r = _run_cli("derive", "--password-file", str(pf),
                 "--salt", "73616c74", "--iterations", "1", "--length", "16")
    expected = hashlib.pbkdf2_hmac("sha256", b"file-secret", b"salt", 1, 16).hex()
    assert r.returncode == 0
    assert r.stdout.decode().split()[0] == expected


def test_cli_password_env(tmp_path):
    """CLI-5: пароль из переменной окружения CRYPTOCORE_PASSWORD."""
    r = _run_cli("derive", "--salt", "73616c74", "--iterations", "1",
                 "--length", "16", env={"CRYPTOCORE_PASSWORD": "env-secret"})
    expected = hashlib.pbkdf2_hmac("sha256", b"env-secret", b"salt", 1, 16).hex()
    assert r.returncode == 0
    assert r.stdout.decode().split()[0] == expected


def test_cli_defaults():
    """CLI-2: значения по умолчанию iterations=100000, length=32, algorithm=pbkdf2."""
    args = parse_args(["derive", "--password", "p"])
    assert args.iterations == 100000
    assert args.length == 32
    assert args.algorithm == "pbkdf2"


def test_cli_errors():
    assert _run_cli("derive", "--iterations", "1").returncode == 1  # нет пароля
    assert _run_cli("derive", "--password", "p", "--iterations", "0",
                    ).returncode == 1
    assert _run_cli("derive", "--password", "p", "--iterations", "1",
                    "--length", "0").returncode == 1
    assert _run_cli("derive", "--password", "p", "--password-file", "x",
                    "--iterations", "1").returncode == 1
    assert _run_cli("derive", "--password", "p", "--algorithm", "scrypt",
                    ).returncode != 0


# --- TEST-4: совместимость с openssl kdf ---

@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl недоступен")
def test_openssl_kdf_interop():
    """PBKDF2-HMAC-SHA256 совпадает с `openssl kdf`; соль задаётся hex-строкой."""
    r = _run_cli("derive", "--password", "test", "--salt", "1234567890abcdef",
                 "--iterations", "1000", "--length", "32")
    assert r.returncode == 0
    ours = r.stdout.decode().split()[0]

    openssl = subprocess.run(
        ["openssl", "kdf", "-keylen", "32", "-kdfopt", "pass:test",
         "-kdfopt", "hexsalt:1234567890abcdef", "-kdfopt", "iter:1000",
         "-kdfopt", "digest:SHA256", "PBKDF2"],
        capture_output=True, text=True)
    assert openssl.returncode == 0
    theirs = openssl.stdout.strip().replace(":", "").lower()
    assert ours == theirs


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl недоступен")
def test_openssl_kdf_interop_text_salt():
    """Текстовая соль: CLI трактует её как utf-8, openssl — как литерал salt:."""
    r = _run_cli("derive", "--password", "app_key", "--salt", "fixedappsalt",
                 "--iterations", "1000", "--length", "32")
    ours = r.stdout.decode().split()[0]
    openssl = subprocess.run(
        ["openssl", "kdf", "-keylen", "32", "-kdfopt", "pass:app_key",
         "-kdfopt", "salt:fixedappsalt", "-kdfopt", "iter:1000",
         "-kdfopt", "digest:SHA256", "PBKDF2"],
        capture_output=True, text=True)
    theirs = openssl.stdout.strip().replace(":", "").lower()
    assert ours == theirs


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl недоступен")
def test_openssl_kdf_interop_20_bytes():
    openssl = subprocess.run(
        ["openssl", "kdf", "-keylen", "20", "-kdfopt", "pass:password",
         "-kdfopt", "hexsalt:73616c74", "-kdfopt", "iter:2",
         "-kdfopt", "digest:SHA256", "PBKDF2"],
        capture_output=True, text=True)
    theirs = openssl.stdout.strip().replace(":", "").lower()
    assert theirs == "ae4d0c95af6b46d32d0adff928f06dd02a303f8e"