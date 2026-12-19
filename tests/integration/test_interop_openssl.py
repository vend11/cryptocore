"""Интеграционные тесты интероперабельности (TEST-6): OpenSSL и системные утилиты.

Тесты автоматически пропускаются, если соответствующий инструмент недоступен.
"""
import os
import shutil
import subprocess

import pytest

KEY_HEX = "000102030405060708090a0b0c0d0e0f"
IV_MODES = ("cbc", "cfb", "ofb", "ctr")

OPENSSL = shutil.which("openssl")
requires_openssl = pytest.mark.skipif(
    OPENSSL is None, reason="openssl not available")


def run_openssl(*args):
    return subprocess.run([OPENSSL, "enc", *args],
                          capture_output=True, text=True)


# --- AES-128: OpenSSL расшифровывает наш шифртекст и наоборот ---


@requires_openssl
@pytest.mark.parametrize("mode", IV_MODES)
def test_openssl_decrypts_our_ciphertext(tmp_path, run_cli, mode):
    # TEST-2: шифруем своим инструментом, расшифровываем OpenSSL
    src = tmp_path / "plain.bin"
    enc = tmp_path / "cipher.bin"
    ct = tmp_path / "cipher_only.bin"
    out = tmp_path / "openssl_dec.bin"
    data = os.urandom(53)
    src.write_bytes(data)

    r1 = run_cli("--algorithm", "aes", "--mode", mode, "--encrypt",
                 "--key", KEY_HEX, "--input", str(src), "--output", str(enc))
    assert r1.returncode == 0

    raw = enc.read_bytes()
    ct.write_bytes(raw[16:])

    r2 = run_openssl(f"-aes-128-{mode}", "-d", "-K", KEY_HEX,
                     "-iv", raw[:16].hex(),
                     "-in", str(ct), "-out", str(out))
    assert r2.returncode == 0, r2.stderr
    assert out.read_bytes() == data


@requires_openssl
@pytest.mark.parametrize("mode", IV_MODES)
def test_our_tool_decrypts_openssl_ciphertext(tmp_path, run_cli, mode):
    # TEST-3: шифруем OpenSSL, расшифровываем своим инструментом
    src = tmp_path / "plain.bin"
    ct = tmp_path / "openssl_cipher.bin"
    dec = tmp_path / "result.bin"
    data = os.urandom(53)
    iv = os.urandom(16)
    src.write_bytes(data)

    r1 = run_openssl(f"-aes-128-{mode}", "-K", KEY_HEX, "-iv", iv.hex(),
                     "-in", str(src), "-out", str(ct))
    assert r1.returncode == 0, r1.stderr

    r2 = run_cli("--algorithm", "aes", "--mode", mode, "--decrypt",
                 "--key", KEY_HEX, "--iv", iv.hex(),
                 "--input", str(ct), "--output", str(dec))
    assert r2.returncode == 0, r2.stderr
    assert dec.read_bytes() == data


@requires_openssl
def test_openssl_gcm_interop(tmp_path):
    """TEST-8: openssl enc может не поддерживать AEAD — тогда пропуск."""
    key, nonce = os.urandom(16), os.urandom(12)
    pt = os.urandom(37)
    src = tmp_path / "plain.bin"
    out = tmp_path / "openssl.bin"
    src.write_bytes(pt)
    r = subprocess.run(
        ["openssl", "enc", "-aes-128-gcm", "-K", key.hex(), "-iv", nonce.hex(),
         "-in", str(src), "-out", str(out)],
        capture_output=True)
    if r.returncode != 0:
        pytest.skip("openssl enc does not support GCM: "
                    + r.stderr.decode(errors="replace").strip())
    from cryptocore.modes.gcm import GCM
    ours = GCM(key, nonce).encrypt(pt)
    assert out.read_bytes() == ours[12:-16]


# --- Хеши: системные утилиты ---


def _hash_of(reference_output):
    """Первое поле строки вывода sha256sum/sha3sum."""
    return reference_output.split()[0]


@pytest.mark.skipif(shutil.which("sha256sum") is None,
                    reason="sha256sum not available")
def test_interop_sha256sum(tmp_path, run_cli):
    f = tmp_path / "interop.bin"
    f.write_bytes(os.urandom(4096))
    mine = run_cli("dgst", "--algorithm", "sha256", "--input", str(f))
    sysout = subprocess.run(["sha256sum", str(f)], capture_output=True)
    assert mine.returncode == 0
    assert mine.stdout.decode().split()[0] == _hash_of(sysout.stdout.decode())


@pytest.mark.skipif(shutil.which("sha3sum") is None,
                    reason="sha3sum not available")
def test_interop_sha3sum(tmp_path, run_cli):
    f = tmp_path / "interop.bin"
    f.write_bytes(os.urandom(4096))
    mine = run_cli("dgst", "--algorithm", "sha3-256", "--input", str(f))
    sysout = subprocess.run(["sha3sum", "-a", "256", str(f)],
                            capture_output=True)
    assert mine.returncode == 0
    assert mine.stdout.decode().split()[0] == _hash_of(sysout.stdout.decode())


# --- KDF: openssl kdf ---


@requires_openssl
def test_openssl_kdf_interop(run_cli):
    """PBKDF2-HMAC-SHA256 совпадает с `openssl kdf`; соль задаётся hex-строкой."""
    r = run_cli("derive", "--password", "test", "--salt", "1234567890abcdef",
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


@requires_openssl
def test_openssl_kdf_interop_text_salt(run_cli):
    """Текстовая соль: CLI трактует её как utf-8, openssl — как литерал salt:."""
    r = run_cli("derive", "--password", "app_key", "--salt", "fixedappsalt",
                "--iterations", "1000", "--length", "32")
    ours = r.stdout.decode().split()[0]
    openssl = subprocess.run(
        ["openssl", "kdf", "-keylen", "32", "-kdfopt", "pass:app_key",
         "-kdfopt", "salt:fixedappsalt", "-kdfopt", "iter:1000",
         "-kdfopt", "digest:SHA256", "PBKDF2"],
        capture_output=True, text=True)
    theirs = openssl.stdout.strip().replace(":", "").lower()
    assert ours == theirs


@requires_openssl
def test_openssl_kdf_interop_20_bytes():
    openssl = subprocess.run(
        ["openssl", "kdf", "-keylen", "20", "-kdfopt", "pass:password",
         "-kdfopt", "hexsalt:73616c74", "-kdfopt", "iter:2",
         "-kdfopt", "digest:SHA256", "PBKDF2"],
        capture_output=True, text=True)
    theirs = openssl.stdout.strip().replace(":", "").lower()
    assert theirs == "ae4d0c95af6b46d32d0adff928f06dd02a303f8e"


@requires_openssl
def test_openssl_sha256_cli_matches(tmp_path, run_cli):
    """Итоговый хеш CLI совпадает с `openssl dgst -sha256`."""
    f = tmp_path / "interop.bin"
    f.write_bytes(os.urandom(4096))
    mine = run_cli("dgst", "--algorithm", "sha256", "--input", str(f))
    ref = subprocess.run(["openssl", "dgst", "-sha256", str(f)],
                         capture_output=True, text=True)
    assert mine.returncode == 0
    theirs = ref.stdout.strip().split()[-1]
    assert mine.stdout.decode().split()[0] == theirs.lower()
