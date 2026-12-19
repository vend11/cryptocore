"""Интеграционные тесты CLI: шифрование/расшифрование всех режимов."""

import os
import re

import pytest

KEY_HEX = "000102030405060708090a0b0c0d0e0f"
IV_MODES = ("cbc", "cfb", "ofb", "ctr")
KEY_INFO_RE = re.compile(r"Generated random key: ([0-9a-f]{32})")


# --- Round-trip через CLI для всех режимов ---


@pytest.mark.parametrize("mode", IV_MODES)
def test_cli_roundtrip_iv_modes(tmp_path, run_cli, mode):
    src = tmp_path / "plain.bin"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "result.bin"
    data = os.urandom(53)
    src.write_bytes(data)

    r1 = run_cli("--algorithm", "aes", "--mode", mode, "--encrypt",
                 "--key", KEY_HEX, "--input", str(src), "--output", str(enc))
    assert r1.returncode == 0
    assert len(enc.read_bytes()) >= 16  # минимум IV в файле

    r2 = run_cli("--algorithm", "aes", "--mode", mode, "--decrypt",
                 "--key", KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r2.returncode == 0
    assert dec.read_bytes() == data


@pytest.mark.parametrize("mode", IV_MODES)
def test_cli_decrypt_with_explicit_iv(tmp_path, run_cli, mode):
    # IV-3: расшифровка с явным --iv, файл без IV-заголовка
    src = tmp_path / "plain.bin"
    enc = tmp_path / "cipher.bin"
    ct = tmp_path / "cipher_only.bin"
    dec = tmp_path / "result.bin"
    data = os.urandom(53)
    src.write_bytes(data)

    r1 = run_cli("--algorithm", "aes", "--mode", mode, "--encrypt",
                 "--key", KEY_HEX, "--input", str(src), "--output", str(enc))
    assert r1.returncode == 0

    raw = enc.read_bytes()
    ct.write_bytes(raw[16:])

    r2 = run_cli("--algorithm", "aes", "--mode", mode, "--decrypt",
                 "--key", KEY_HEX, "--iv", raw[:16].hex(),
                 "--input", str(ct), "--output", str(dec))
    assert r2.returncode == 0
    assert dec.read_bytes() == data


@pytest.mark.parametrize("mode", IV_MODES)
def test_cli_iv_is_random(tmp_path, run_cli, mode):
    # IV-1: IV генерируется заново при каждом шифровании
    src = tmp_path / "plain.bin"
    src.write_bytes(b"same plaintext")
    ivs = []
    for i in (1, 2):
        enc = tmp_path / f"c{i}.bin"
        r = run_cli("--algorithm", "aes", "--mode", mode, "--encrypt",
                    "--key", KEY_HEX, "--input", str(src), "--output", str(enc))
        assert r.returncode == 0
        ivs.append(enc.read_bytes()[:16])
    assert ivs[0] != ivs[1]


@pytest.mark.parametrize("mode", IV_MODES)
def test_cli_empty_file_iv_modes(tmp_path, run_cli, mode):
    src = tmp_path / "empty.bin"
    enc = tmp_path / "e.enc"
    dec = tmp_path / "e.dec"
    src.write_bytes(b"")
    r1 = run_cli("--algorithm", "aes", "--mode", mode, "--encrypt",
                 "--key", KEY_HEX, "--input", str(src), "--output", str(enc))
    r2 = run_cli("--algorithm", "aes", "--mode", mode, "--decrypt",
                 "--key", KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r1.returncode == 0 and r2.returncode == 0
    assert dec.read_bytes() == b""


# --- Автогенерация ключа (Sprint 3) ---


@pytest.mark.parametrize("mode", ("ecb",) + IV_MODES)
def test_cli_generated_key_roundtrip(tmp_path, run_cli, mode):
    src = tmp_path / "plain.bin"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "result.bin"
    data = os.urandom(53)
    src.write_bytes(data)

    r1 = run_cli("--algorithm", "aes", "--mode", mode, "--encrypt",
                 "--input", str(src), "--output", str(enc))
    assert r1.returncode == 0
    m = KEY_INFO_RE.search(r1.stdout.decode())
    assert m, r1.stdout
    key_hex = m.group(1)

    # KEY-3: ключ не пишется в файл шифртекста (в начале файла IV)
    if mode != "ecb":
        assert enc.read_bytes()[:16] != bytes.fromhex(key_hex)

    r2 = run_cli("--algorithm", "aes", "--mode", mode, "--decrypt",
                 "--key", key_hex, "--input", str(enc), "--output", str(dec))
    assert r2.returncode == 0
    assert dec.read_bytes() == data


def test_cli_decrypt_requires_key(tmp_path, run_cli):
    src = tmp_path / "f.bin"
    src.write_bytes(b"\x00" * 32)
    r = run_cli("--algorithm", "aes", "--mode", "cbc", "--decrypt",
                "--input", str(src))
    assert r.returncode != 0
    assert "key" in r.stderr.decode().lower()


@pytest.mark.parametrize("weak_hex", ["00" * 16, KEY_HEX])
def test_cli_weak_key_warning(tmp_path, run_cli, weak_hex):
    # CLI-5: слабый ключ — предупреждение в stderr, работа продолжается
    src = tmp_path / "f.txt"
    enc = tmp_path / "f.enc"
    src.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", weak_hex, "--input", str(src), "--output", str(enc))
    assert r.returncode == 0
    assert "warning" in r.stderr.decode().lower()
    assert enc.read_bytes()


def test_cli_strong_key_no_warning(tmp_path, run_cli):
    src = tmp_path / "f.txt"
    src.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", os.urandom(16).hex(), "--input", str(src))
    assert r.returncode == 0
    assert "warning" not in r.stderr.decode().lower()


# --- Работа с IV через CLI: негативные ---


def test_cli_iv_rejected_on_encrypt(tmp_path, run_cli):
    src = tmp_path / "f.txt"
    src.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "cbc", "--encrypt",
                "--key", KEY_HEX, "--iv", "00" * 16, "--input", str(src))
    assert r.returncode != 0
    assert "iv" in r.stderr.decode().lower()


def test_cli_iv_rejected_with_ecb(tmp_path, run_cli):
    src = tmp_path / "f.txt"
    src.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "ecb", "--decrypt",
                "--key", KEY_HEX, "--iv", "00" * 16, "--input", str(src))
    assert r.returncode != 0


def test_cli_bad_iv_hex(tmp_path, run_cli):
    src = tmp_path / "f.txt"
    src.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "cbc", "--decrypt",
                "--key", KEY_HEX, "--iv", "zz-not-hex", "--input", str(src))
    assert r.returncode != 0
    assert "iv" in r.stderr.decode().lower()


def test_cli_bad_iv_length(tmp_path, run_cli):
    src = tmp_path / "f.txt"
    src.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "cbc", "--decrypt",
                "--key", KEY_HEX, "--iv", "aabb", "--input", str(src))
    assert r.returncode != 0
    assert "invalid iv length: --iv must be 32 hex chars (16 bytes)" \
        in r.stderr.decode().lower()


@pytest.mark.parametrize("mode", IV_MODES)
def test_cli_input_too_short_for_iv(tmp_path, run_cli, mode):
    # IO-3: без --iv файл короче 16 байт — ясная ошибка
    src = tmp_path / "short.bin"
    src.write_bytes(os.urandom(10))
    r = run_cli("--algorithm", "aes", "--mode", mode, "--decrypt",
                "--key", KEY_HEX, "--input", str(src))
    assert r.returncode != 0
    assert "iv" in r.stderr.decode().lower()


@pytest.mark.parametrize("out_name", ["same.txt", "sub/dir/../same.txt"])
def test_cli_output_overwrite_input(tmp_path, run_cli, out_name):
    # --output не может перезаписать --input, данные не теряются
    src = tmp_path / "same.txt"
    src.write_bytes(b"precious data")
    out = tmp_path / out_name
    r = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", KEY_HEX, "--input", str(src), "--output", str(out))
    assert r.returncode != 0
    assert "overwrite" in r.stderr.decode().lower()
    assert src.read_bytes() == b"precious data"


# --- CLI ECB (Sprint 1): базовые сценарии ---


def test_cli_roundtrip_text(tmp_path, run_cli):
    src = tmp_path / "plaintext.txt"
    enc = tmp_path / "ciphertext.bin"
    dec = tmp_path / "decrypted.txt"
    src.write_text("Hello, CryptoCore!\n", encoding="utf-8")

    r1 = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                 "--key", KEY_HEX, "--input", str(src), "--output", str(enc))
    r2 = run_cli("--algorithm", "aes", "--mode", "ecb", "--decrypt",
                 "--key", KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r1.returncode == 0
    assert r2.returncode == 0
    assert dec.read_bytes() == src.read_bytes()


def test_cli_roundtrip_binary_and_defaults(tmp_path, run_cli):
    src = tmp_path / "data.bin"
    data = os.urandom(1000)
    src.write_bytes(data)

    r1 = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                 "--key", KEY_HEX, "--input", str(src))
    assert r1.returncode == 0
    assert (tmp_path / "data.bin.enc").read_bytes() != data

    r2 = run_cli("--algorithm", "aes", "--mode", "ecb", "--decrypt",
                 "--key", KEY_HEX, "--input", str(tmp_path / "data.bin.enc"))
    assert r2.returncode == 0
    assert (tmp_path / "data.bin.enc.dec").read_bytes() == data


def test_cli_empty_file(tmp_path, run_cli):
    src = tmp_path / "empty.bin"
    enc = tmp_path / "e.enc"
    dec = tmp_path / "e.dec"
    src.write_bytes(b"")
    r1 = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                 "--key", KEY_HEX, "--input", str(src), "--output", str(enc))
    r2 = run_cli("--algorithm", "aes", "--mode", "ecb", "--decrypt",
                 "--key", KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r1.returncode == 0 and r2.returncode == 0
    assert dec.read_bytes() == b""


# --- Негативные CLI-сценарии общего вида ---


def test_cli_missing_operation(run_cli):
    r = run_cli("--algorithm", "aes", "--mode", "ecb",
                "--key", KEY_HEX, "--input", "x.txt")
    assert r.returncode != 0
    assert r.stderr


def test_cli_conflicting_flags(tmp_path, run_cli):
    f = tmp_path / "f.txt"
    f.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt", "--decrypt",
                "--key", KEY_HEX, "--input", str(f))
    assert r.returncode != 0
    assert r.stderr


def test_cli_bad_key_hex(tmp_path, run_cli):
    f = tmp_path / "f.txt"
    f.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", "zz-not-hex", "--input", str(f))
    assert r.returncode != 0
    assert "key" in r.stderr.decode().lower()


def test_cli_bad_key_length(tmp_path, run_cli):
    f = tmp_path / "f.txt"
    f.write_text("abc")
    r = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", "aabb", "--input", str(f))
    assert r.returncode != 0


def test_cli_missing_input_file(tmp_path, run_cli):
    r = run_cli("--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", KEY_HEX, "--input", str(tmp_path / "nope.txt"))
    assert r.returncode != 0
    assert "nope.txt" in r.stderr.decode()
