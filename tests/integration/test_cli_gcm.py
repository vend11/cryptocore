"""Интеграционные тесты CLI: режим GCM — round-trip, AAD, тамперинг."""
import os

import pytest

CLI_KEY_HEX = "00112233445566778899aabbccddeeff"
CLI_AAD_HEX = "aabbccddeeff"


def test_cli_round_trip(tmp_path, run_cli):
    """Успешное расшифрование печатает [SUCCESS] и завершается с кодом 0."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "plain.dec"
    src.write_bytes(b"Hello GCM world")
    r1 = run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                 "--key", CLI_KEY_HEX, "--input", str(src), "--output", str(enc))
    assert r1.returncode == 0
    blob = enc.read_bytes()
    assert len(blob) == 15 + 12 + 16  # nonce(12) || ciphertext || tag(16)
    r2 = run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                 "--key", CLI_KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r2.returncode == 0
    assert b"[SUCCESS] Decryption completed successfully" in r2.stdout
    assert dec.read_bytes() == b"Hello GCM world"


def test_cli_nist_vector_with_explicit_iv(tmp_path, run_cli):
    """Воспроизведение TC2 командой из ТЗ: --iv задаёт nonce при шифровании."""
    src = tmp_path / "test_input.txt"
    out = tmp_path / "test_output.bin"
    src.write_bytes(bytes(16))
    r = run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                "--key", "00" * 16, "--iv", "00" * 12, "--aad", "",
                "--input", str(src), "--output", str(out))
    assert r.returncode == 0
    assert out.read_bytes() == bytes(12) + bytes.fromhex(
        "0388dace60b6a392f328c2b971b2fe78") + bytes.fromhex(
        "ab6e47d42cec13bdf53a67b21257bddf")


def test_cli_wrong_aad_no_output(tmp_path, run_cli):
    """TEST-3 через CLI: код 1, сообщение об ошибке, файл вывода не создан."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "should_fail.txt"
    src.write_bytes(b"Secret message")
    run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", CLI_KEY_HEX, "--aad", CLI_AAD_HEX,
            "--input", str(src), "--output", str(enc))
    r = run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", CLI_KEY_HEX, "--aad", "deadbeef",
                "--input", str(enc), "--output", str(dec))
    assert r.returncode == 1
    assert b"[ERROR] Authentication failed" in r.stdout
    assert not dec.exists()


def test_cli_tampered_ciphertext_no_output(tmp_path, run_cli):
    """TEST-4/IO-3 через CLI: испорченный файл не создаёт вывод,
    существующий файл вывода не изменяется."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "should_fail.txt"
    src.write_bytes(os.urandom(64))
    run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", CLI_KEY_HEX, "--input", str(src), "--output", str(enc))
    dec.write_bytes(b"PRECIOUS")
    blob = bytearray(enc.read_bytes())
    blob[50] ^= 0xFF
    enc.write_bytes(bytes(blob))
    r = run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", CLI_KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r.returncode == 1
    assert b"[ERROR] Authentication failed" in r.stdout
    assert dec.read_bytes() == b"PRECIOUS"


def test_cli_tampered_tag_no_output(tmp_path, run_cli):
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "should_fail.txt"
    src.write_bytes(b"Hello GCM world")
    run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", CLI_KEY_HEX, "--input", str(src), "--output", str(enc))
    blob = bytearray(enc.read_bytes())
    blob[-1] ^= 0x01  # бит в теге
    enc.write_bytes(bytes(blob))
    r = run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", CLI_KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r.returncode == 1
    assert not dec.exists()


def test_cli_nonce_alias_and_defaults(tmp_path, run_cli):
    """CLI-4: --nonce работает как псевдоним; без nonce — случайный 12 байт."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "plain.dec"
    src.write_bytes(b"nonce alias")
    r1 = run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                 "--key", CLI_KEY_HEX, "--nonce", "00" * 12,
                 "--input", str(src), "--output", str(enc))
    assert r1.returncode == 0
    assert enc.read_bytes()[:12] == bytes(12)
    r2 = run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                 "--key", CLI_KEY_HEX, "--nonce", "00" * 12,
                 "--input", str(enc), "--output", str(dec))
    assert r2.returncode == 0
    assert dec.read_bytes() == b"nonce alias"

    enc2 = tmp_path / "cipher2.bin"
    r3 = run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                 "--key", CLI_KEY_HEX, "--input", str(src), "--output", str(enc2))
    assert r3.returncode == 0
    assert enc2.read_bytes()[:12] != bytes(12)


def test_cli_auto_generated_key(tmp_path, run_cli):
    """GCM-шифрование без --key генерирует ключ и печатает его (Sprint 3)."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "plain.dec"
    src.write_bytes(b"auto key")
    r = run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                "--input", str(src), "--output", str(enc))
    assert r.returncode == 0
    line = next(l for l in r.stdout.decode().splitlines()
                if "Generated random key" in l)
    key_hex = line.split(": ")[1].strip()
    r2 = run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                 "--key", key_hex, "--input", str(enc), "--output", str(dec))
    assert r2.returncode == 0
    assert dec.read_bytes() == b"auto key"


@pytest.mark.parametrize("argv, stderr_part", [
    (["--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", CLI_KEY_HEX,
      "--aad", "aabb", "--input", "x", "--output", "y"], "--aad is only allowed"),
    (["--algorithm", "aes", "--mode", "ctr", "--encrypt", "--key", CLI_KEY_HEX,
      "--nonce", "aabb", "--input", "x", "--output", "y"], "--nonce is only allowed"),
    (["--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", CLI_KEY_HEX,
      "--nonce", "aabb", "--iv", "ccdd", "--input", "x", "--output", "y"],
     "mutually exclusive"),
    (["--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", CLI_KEY_HEX,
      "--aad", "xyz", "--input", "x", "--output", "y"], "--aad must be a valid hex"),
    (["--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", CLI_KEY_HEX,
      "--iv", "00" * 16, "--input", "x", "--output", "y"], "--iv is not allowed"),
])
def test_cli_option_scoping(tmp_path, run_cli, argv, stderr_part):
    """Флаги GCM запрещены вне gcm; --iv при шифровании CBC запрещён как раньше."""
    src = tmp_path / "x"
    src.write_bytes(b"data")
    fixed = [a if a != "x" else str(src) for a in argv]
    r = run_cli(*fixed)
    assert r.returncode == 1
    assert stderr_part.encode() in r.stderr.lower() or \
        stderr_part.encode() in r.stderr


def test_cli_gcm_too_short_input(tmp_path, run_cli):
    enc = tmp_path / "short.bin"
    dec = tmp_path / "out.txt"
    enc.write_bytes(b"\x00" * 20)
    r = run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", CLI_KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r.returncode == 1
    assert not dec.exists()
