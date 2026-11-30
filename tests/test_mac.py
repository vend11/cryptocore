"""Тесты MAC Sprint 5: RFC 4231, NIST CMAC, CLI, --verify, тамперинг, размеры ключей."""

import hmac as hmac_ref
import os
import random
import subprocess
import sys

import pytest
from Crypto.Hash import CMAC as ref_CMAC
from Crypto.Cipher import AES as ref_AES

from cryptocore import CryptoCoreError
from cryptocore.mac import compute_file_mac
from cryptocore.mac.cmac import AES_CMAC
from cryptocore.mac.hmac import HMAC

SLOW = os.environ.get("CRYPTOCORE_SLOW_TESTS") == "1"

CLI_KEY_HEX = "00112233445566778899aabbccddeeff"
CLI_KEY = bytes.fromhex(CLI_KEY_HEX)
CLI_KEY2_HEX = "0f0e0d0c0b0a09080706050403020100"

# RFC 4231, тест-кейсы 1-4 и 6 (ключ 131 байт длиннее блока)
RFC_4231_VECTORS = [
    ("case1", bytes.fromhex("0b" * 20), b"Hi There",
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    ("case2", b"Jefe", b"what do ya want for nothing?",
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    ("case3", bytes.fromhex("aa" * 20), bytes.fromhex("dd" * 50),
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    ("case4", bytes(range(1, 26)), bytes.fromhex("cd" * 50),
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    ("case6-long-key", bytes.fromhex("aa" * 131),
     b"Test Using Larger Than Block-Size Key - Hash Key First",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
]

# NIST SP 800-38B, примеры AES-128 CMAC
CMAC_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
CMAC_KEY_HEX = CMAC_KEY.hex()
CMAC_MSG2 = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
CMAC_MSG3 = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411")
CMAC_MSG4 = CMAC_MSG3 + bytes.fromhex(
    "e5fbc1191a0a52eff69f2445df4f9b17"
    "ad2b417be66c3710")

NIST_CMAC_VECTORS = [
    ("empty", b"", "bb1d6929e95937287fa37d129b756746"),
    ("16-bytes", CMAC_MSG2, "070a16b46b4d4144f79bdd9dd04a287c"),
    ("40-bytes", CMAC_MSG3, "dfa66747de9ae63030ca32611497c827"),
    ("64-bytes", CMAC_MSG4, "51f0bebf7e3b9d92fc49741779363cfe"),
]


def _run_cli(*argv, stdin=None):
    """Запускает CLI отдельным процессом."""
    return subprocess.run(
        [sys.executable, "-m", "cryptocore.main", *argv],
        input=stdin, capture_output=True)


def _reference_mac(key, data):
    """Эталонный HMAC из stdlib."""
    return hmac_ref.new(key, data, "sha256").hexdigest()


# --- TEST-1 / MAC-1..MAC-4: векторы RFC 4231 ---


@pytest.mark.parametrize("name, key, data, expected", RFC_4231_VECTORS,
                         ids=[v[0] for v in RFC_4231_VECTORS])
def test_rfc_4231_vectors(name, key, data, expected):
    assert HMAC(key, "sha256").compute(data) == expected


# --- TEST-5 / MAC-2: размеры ключей, сверка с эталоном ---


@pytest.mark.parametrize("key_size", [1, 16, 63, 64, 65, 100, 131])
def test_hmac_matches_reference(key_size):
    # короче блока, ровно блок, длиннее блока
    key = bytes((i * 37 + 11) % 256 for i in range(key_size))
    for data in (b"", b"abc", b"q" * 70000):
        assert HMAC(key, "sha256").compute(data) == _reference_mac(key, data), \
            f"key_size={key_size}"


def test_hmac_rejects_other_hash_function():
    with pytest.raises(CryptoCoreError):
        HMAC(b"key", "sha3-256")


# --- MAC-5: потоковая обработка ---


def test_hmac_streaming_matches_oneshot():
    rng = random.Random(5)
    data = rng.randbytes(20000)
    key = rng.randbytes(100)
    for chunk in (1, 3, 64, 65, 135, 8192):
        h = HMAC(key, "sha256")
        for i in range(0, len(data), chunk):
            h.update(data[i:i + chunk])
        assert h.hexdigest() == _reference_mac(key, data), chunk


def test_hmac_digest_non_destructive():
    h = HMAC(b"key")
    h.update(b"abc")
    assert h.digest() == h.digest()
    h.update(b"def")
    assert h.hexdigest() == _reference_mac(b"key", b"abcdef")


# --- TEST-6: пустой вход ---


def test_hmac_empty_message_matches_reference():
    assert HMAC(b"\x0b" * 20).compute(b"") == _reference_mac(b"\x0b" * 20, b"")


# --- TEST-7: большой файл (чанковая обработка) ---


def test_hmac_large_file_chunked(tmp_path):
    f = tmp_path / "big.bin"
    data = os.urandom(4 << 20)
    f.write_bytes(data)
    assert compute_file_mac(str(f), CLI_KEY) == _reference_mac(CLI_KEY, data)


@pytest.mark.skipif(not SLOW,
                    reason="set CRYPTOCORE_SLOW_TESTS=1 (64 МБ, медленно)")
def test_hmac_very_large_file(tmp_path):
    f = tmp_path / "huge.bin"
    key = os.urandom(100)
    ref = hmac_ref.new(key, digestmod="sha256")
    with open(f, "wb") as fh:
        chunk = os.urandom(1 << 20)
        for _ in range(64):
            fh.write(chunk)
            ref.update(chunk)
    assert compute_file_mac(str(f), key) == ref.hexdigest()


# --- CLI: генерация HMAC (CLI-1..CLI-3) ---


def test_cli_hmac_sha256_format(tmp_path):
    # CLI-3: формат вывода HMAC_VALUE  INPUT_FILE_PATH
    f = tmp_path / "message.txt"
    f.write_bytes(b"some message")
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f))
    assert r.returncode == 0
    expected = _reference_mac(CLI_KEY, b"some message")
    assert r.stdout.decode() == f"{expected}  {f}\n"


def test_cli_hmac_stdin():
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", "-", stdin=b"abc")
    assert r.returncode == 0
    expected = _reference_mac(CLI_KEY, b"abc")
    assert r.stdout.decode() == f"{expected}  -\n"


def test_cli_hmac_output_flag(tmp_path):
    # IO-3: в файл пишется та же строка стандартного формата
    f = tmp_path / "data.bin"
    f.write_bytes(b"payload")
    out = tmp_path / "data.mac"
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f), "--output", str(out))
    assert r.returncode == 0
    assert r.stdout == b""
    expected = _reference_mac(CLI_KEY, b"payload")
    assert out.read_text() == f"{expected}  {f}\n"


def test_cli_hmac_missing_input_file():
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", "no_such_file.bin")
    assert r.returncode != 0
    assert "error" in r.stderr.decode().lower()


def test_cli_hmac_output_overwrite_input(tmp_path):
    f = tmp_path / "same.txt"
    f.write_bytes(b"precious")
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f), "--output", str(f))
    assert r.returncode != 0
    assert "overwrite" in r.stderr.decode().lower()
    assert f.read_bytes() == b"precious"


# --- TEST-2 / CLI-4: проверка по --verify ---


def _write_expected(path, mac, tail=""):
    path.write_text(f"{mac}{tail}\n", encoding="utf-8")


def test_cli_hmac_verify_ok(tmp_path):
    # TEST-2: инструмент подтверждает пару, которую сам же создал
    f = tmp_path / "message.txt"
    f.write_bytes(b"important data")
    expected = _reference_mac(CLI_KEY, b"important data")
    _write_expected(tmp_path / "expected_hmac.txt", expected, f"  {f}")

    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f),
                 "--verify", str(tmp_path / "expected_hmac.txt"))
    assert r.returncode == 0
    assert "[OK] HMAC verification successful" in r.stdout.decode()


def test_cli_hmac_verify_without_algorithm(tmp_path):
    # пример из ТЗ: --algorithm можно опустить, HMAC всегда sha256
    f = tmp_path / "message.txt"
    f.write_bytes(b"important data")
    expected = _reference_mac(CLI_KEY, b"important data")
    _write_expected(tmp_path / "expected_hmac.txt", expected, f"  {f}")

    r = _run_cli("dgst", "--hmac", "--key", CLI_KEY_HEX, "--input", str(f),
                 "--verify", str(tmp_path / "expected_hmac.txt"))
    assert r.returncode == 0


@pytest.mark.parametrize("tail", ["", "  message.txt", "  garbage extra"],
                         ids=["bare", "with-filename", "extra-fields"])
def test_cli_hmac_verify_flexible_parsing(tmp_path, tail):
    # IO-2: терпимый разбор файла с ожидаемым значением
    f = tmp_path / "message.txt"
    f.write_bytes(b"data")
    expected = _reference_mac(CLI_KEY, b"data")
    _write_expected(tmp_path / "expected.txt", expected, tail)

    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f),
                 "--verify", str(tmp_path / "expected.txt"))
    assert r.returncode == 0, r.stderr


def test_cli_hmac_verify_uppercase_expected(tmp_path):
    f = tmp_path / "message.txt"
    f.write_bytes(b"data")
    expected = _reference_mac(CLI_KEY, b"data")
    _write_expected(tmp_path / "expected.txt", expected.upper())

    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f),
                 "--verify", str(tmp_path / "expected.txt"))
    assert r.returncode == 0


# --- TEST-3: тамперинг файла ---


def test_cli_hmac_verify_tampered_file(tmp_path):
    f = tmp_path / "file.txt"
    f.write_bytes(b"original content")
    expected = _reference_mac(CLI_KEY, b"original content")
    _write_expected(tmp_path / "original_hmac.txt", expected, f"  {f}")

    data = bytearray(f.read_bytes())
    data[0] ^= 0x01  # меняем один байт входного файла
    f.write_bytes(bytes(data))

    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f),
                 "--verify", str(tmp_path / "original_hmac.txt"))
    assert r.returncode == 1
    assert "[ERROR] HMAC verification failed" in r.stdout.decode()


# --- TEST-4: тамперинг ключа ---


def test_cli_hmac_verify_wrong_key(tmp_path):
    f = tmp_path / "file.txt"
    f.write_bytes(b"original content")
    expected = _reference_mac(CLI_KEY, b"original content")
    _write_expected(tmp_path / "original_hmac.txt", expected, f"  {f}")

    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY2_HEX, "--input", str(f),
                 "--verify", str(tmp_path / "original_hmac.txt"))
    assert r.returncode == 1
    assert "[ERROR] HMAC verification failed" in r.stdout.decode()


def test_cli_verify_missing_expected_file(tmp_path):
    f = tmp_path / "file.txt"
    f.write_bytes(b"data")
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f), "--verify", "no_such.mac")
    assert r.returncode != 0
    assert "error" in r.stderr.decode().lower()


# --- CLI-2: ключ обязателен и валиден ---


def test_cli_hmac_requires_key(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--input", str(f))
    assert r.returncode != 0
    assert "key" in r.stderr.decode().lower()


def test_cli_hmac_bad_key_hex(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--key",
                 "zz-not-hex", "--input", str(f))
    assert r.returncode != 0
    assert "hex" in r.stderr.decode().lower()


def test_cli_hmac_rejects_sha3_256(tmp_path):
    # MAC-1: HMAC строится только на SHA-256
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--algorithm", "sha3-256", "--hmac", "--key",
                 CLI_KEY_HEX, "--input", str(f))
    assert r.returncode != 0


def test_cli_key_rejected_without_hmac(tmp_path):
    # Sprint 4 CLI-3: без --hmac/--cmac ключ по-прежнему запрещён
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--algorithm", "sha256", "--key", CLI_KEY_HEX,
                 "--input", str(f))
    assert r.returncode != 0


def test_cli_verify_rejected_without_mac(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--algorithm", "sha256", "--input", str(f),
                 "--verify", "any.file")
    assert r.returncode != 0


def test_cli_hmac_and_cmac_conflict(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--algorithm", "sha256", "--hmac", "--cmac",
                 "--key", CLI_KEY_HEX, "--input", str(f))
    assert r.returncode != 0


def test_cli_algorithm_optional_with_mac_required_without(tmp_path):
    # для MAC алгоритм не нужен, для обычного хеша обязателен
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--hmac", "--key", CLI_KEY_HEX, "--input", str(f))
    assert r.returncode == 0
    assert r.stdout.decode().startswith(
        _reference_mac(CLI_KEY, b"abc") + "  ")

    r = _run_cli("dgst", "--cmac", "--key", CMAC_KEY_HEX, "--input", str(f))
    assert r.returncode == 0
    assert len(r.stdout.decode().split()[0]) == 32

    r = _run_cli("dgst", "--input", str(f))
    assert r.returncode != 0
    assert "algorithm" in r.stderr.decode().lower()


# --- CLI-5 (бонус) / TEST-8: AES-CMAC ---


@pytest.mark.parametrize("name, data, expected", NIST_CMAC_VECTORS,
                         ids=[v[0] for v in NIST_CMAC_VECTORS])
def test_cmac_nist_vectors(name, data, expected):
    assert AES_CMAC(CMAC_KEY).compute(data) == expected


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 100, 1000])
def test_cmac_matches_pycryptodome_reference(size):
    rng = random.Random(size)
    data = rng.randbytes(size)
    ref = ref_CMAC.new(CMAC_KEY, ciphermod=ref_AES)
    ref.update(data)
    assert AES_CMAC(CMAC_KEY).compute(data) == ref.hexdigest()


def test_cmac_streaming_matches_oneshot():
    rng = random.Random(9)
    data = rng.randbytes(20000)
    for chunk in (1, 3, 16, 17, 33, 8192):
        mac = AES_CMAC(CMAC_KEY)
        for i in range(0, len(data), chunk):
            mac.update(data[i:i + chunk])
        assert mac.hexdigest() == AES_CMAC(CMAC_KEY).compute(data), chunk


def test_cmac_bad_key_size():
    with pytest.raises(ValueError):
        AES_CMAC(b"short")


def test_cli_cmac_format(tmp_path):
    f = tmp_path / "message.txt"
    f.write_bytes(b"some message")
    r = _run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                 CMAC_KEY_HEX, "--input", str(f))
    assert r.returncode == 0
    expected = AES_CMAC(CMAC_KEY).compute(b"some message")
    assert r.stdout.decode() == f"{expected}  {f}\n"


def test_cli_cmac_verify_ok_and_fail(tmp_path):
    f = tmp_path / "message.txt"
    f.write_bytes(b"bank transfer")
    expected = AES_CMAC(CMAC_KEY).compute(b"bank transfer")
    _write_expected(tmp_path / "expected.txt", expected, f"  {f}")

    r = _run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                 CMAC_KEY_HEX, "--input", str(f),
                 "--verify", str(tmp_path / "expected.txt"))
    assert r.returncode == 0
    assert "[OK] CMAC verification successful" in r.stdout.decode()

    _write_expected(tmp_path / "wrong.txt", "0" * 32, f"  {f}")
    r = _run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                 CMAC_KEY_HEX, "--input", str(f),
                 "--verify", str(tmp_path / "wrong.txt"))
    assert r.returncode == 1
    assert "[ERROR] CMAC verification failed" in r.stdout.decode()


def test_cli_cmac_bad_key_length(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                 "aabb", "--input", str(f))
    assert r.returncode != 0
    assert "key" in r.stderr.decode().lower()

    r = _run_cli("dgst", "--algorithm", "sha256", "--cmac", "--key",
                 "00" * 17, "--input", str(f))
    assert r.returncode != 0


def test_cli_cmac_requires_key(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"abc")
    r = _run_cli("dgst", "--algorithm", "sha256", "--cmac", "--input", str(f))
    assert r.returncode != 0
    assert "key" in r.stderr.decode().lower()