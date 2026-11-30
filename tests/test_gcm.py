"""Тесты GCM Sprint 6: векторы NIST SP 800-38D, AEAD-свойства, CLI, OpenSSL."""

import os
import shutil
import subprocess
import sys

import pytest
from Crypto.Cipher import AES as ref_AES

from cryptocore.aead import AuthenticationError
from cryptocore.modes.gcm import GCM, _inc32

SLOW = os.environ.get("CRYPTOCORE_SLOW_TESTS") == "1"

# Официальные тест-кейсы 1-6 из GCM spec (NIST SP 800-38D, AES-128)
# name, key, nonce, plaintext, aad, ciphertext, tag
NIST_GCM_VECTORS = [
    ("TC1", "00" * 16, "00" * 12, "", "",
     "", "58e2fccefa7e3061367f1d57a4e7455a"),
    ("TC2", "00" * 16, "00" * 12, "00" * 16, "",
     "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
    ("TC3", "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
     "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", "",
     "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
     "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
     "4d5c2af327cd64a62cf35abd2ba6fab4"),
    ("TC4", "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
     "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
     "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
     "5bc94fbc3221a5db94fae95ae7121a47"),
    ("TC5", "feffe9928665731c6d6a8f9467308308", "cafebabefacedbad",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
     "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423"
     "73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
     "3612d2e79e3b0785561be14aaca2fccb"),
    ("TC6", "feffe9928665731c6d6a8f9467308308",
     "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
     "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
     "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7"
     "01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
     "619cc5aefffe0bfa462af43c1699d050"),
]

CLI_KEY_HEX = "00112233445566778899aabbccddeeff"
CLI_AAD_HEX = "aabbccddeeff"


def _run_cli(*argv, stdin=None):
    """Запускает CLI отдельным процессом."""
    return subprocess.run(
        [sys.executable, "-m", "cryptocore.main", *argv],
        input=stdin, capture_output=True)


# --- TEST-1: векторы NIST SP 800-38D (разные длины AAD и сообщения) ---


@pytest.mark.parametrize("name, key, nonce, pt, aad, ct, tag", NIST_GCM_VECTORS,
                         ids=[v[0] for v in NIST_GCM_VECTORS])
def test_nist_vectors_encrypt(name, key, nonce, pt, aad, ct, tag):
    """AEAD-4/5: шифрование совпадает с вектором, выход nonce||C||T."""
    gcm = GCM(bytes.fromhex(key), bytes.fromhex(nonce))
    out = gcm.encrypt(bytes.fromhex(pt) if pt else b"",
                      bytes.fromhex(aad) if aad else b"")
    assert out == bytes.fromhex(nonce) + bytes.fromhex(ct) + bytes.fromhex(tag)


@pytest.mark.parametrize("name, key, nonce, pt, aad, ct, tag", NIST_GCM_VECTORS,
                         ids=[v[0] for v in NIST_GCM_VECTORS])
def test_nist_vectors_decrypt(name, key, nonce, pt, aad, ct, tag):
    """AEAD-6: расшифрование с явным nonce возвращает открытый текст."""
    gcm = GCM(bytes.fromhex(key), bytes.fromhex(nonce))
    blob = bytes.fromhex(nonce) + bytes.fromhex(ct) + bytes.fromhex(tag)
    assert gcm.decrypt(blob, bytes.fromhex(aad) if aad else b"") \
        == (bytes.fromhex(pt) if pt else b"")


@pytest.mark.parametrize("name, key, nonce, pt, aad, ct, tag", NIST_GCM_VECTORS[:4],
                         ids=[v[0] for v in NIST_GCM_VECTORS[:4]])
def test_nist_vectors_decrypt_nonce_from_file(name, key, nonce, pt, aad, ct, tag):
    """CLI-4: nonce читается из первых 12 байт файла, когда не задан явно."""
    gcm = GCM(bytes.fromhex(key))
    blob = bytes.fromhex(nonce) + bytes.fromhex(ct) + bytes.fromhex(tag)
    assert gcm.decrypt(blob, bytes.fromhex(aad) if aad else b"") \
        == (bytes.fromhex(pt) if pt else b"")


# --- AEAD-3: GF(2^128), таблицы и счётчик ---


def test_mult_table_matches_generic():
    """Предвычисленные таблицы совпадают с побитовым умножением на H."""
    gcm = GCM(os.urandom(16))
    h = int.from_bytes(gcm.aes.encrypt(b"\x00" * 16), "big")
    for _ in range(64):
        x = int.from_bytes(os.urandom(16), "big")
        assert gcm._mult_h(x) == gcm._mult_gf(x, h)


def test_inc32_wrap():
    """Счётчик GCM увеличивает только младшие 32 бита с переполнением."""
    assert _inc32(b"\x01" * 12 + b"\xff" * 4) == b"\x01" * 12 + b"\x00" * 4
    assert _inc32(b"\x00" * 12 + b"\x00\x00\x00\xff") == \
        b"\x00" * 12 + b"\x00\x00\x01\x00"
    assert _inc32(b"\x00" * 15 + b"\x01") == b"\x00" * 15 + b"\x02"


# --- TEST-2 / TEST-6: round-trip, пустой AAD и пустой текст ---


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 63, 64, 65, 100, 1000, 8192, 8193])
@pytest.mark.parametrize("aad", [b"", b"x", b"correct_aad"])
def test_round_trip(length, aad):
    key, nonce = os.urandom(16), os.urandom(12)
    pt = os.urandom(length)
    out = GCM(key, nonce).encrypt(pt, aad)
    assert len(out) == 12 + length + 16
    assert GCM(key, nonce).decrypt(out, aad) == pt


def test_round_trip_random_nonce_from_file():
    """Decrypt без явного nonce берёт его из файла (обычный сценарий CLI)."""
    key = os.urandom(16)
    pt = os.urandom(333)
    out = GCM(key).encrypt(pt, b"header")
    assert GCM(key).decrypt(out, b"header") == pt


# --- сверка с эталонной реализацией PyCryptodome ---


@pytest.mark.parametrize("nonce_len", [8, 12, 16, 60])
def test_reference_cross_check(nonce_len):
    """AEAD-4: nonce произвольной длины совпадает с эталоном в обе стороны."""
    key, nonce = os.urandom(16), os.urandom(nonce_len)
    pt, aad = os.urandom(123), os.urandom(45)
    ours = GCM(key, nonce).encrypt(pt, aad)
    ref = ref_AES.new(key, ref_AES.MODE_GCM, nonce=nonce)
    ref.update(aad)
    ref_ct, ref_tag = ref.encrypt_and_digest(pt)
    assert ours == nonce + ref_ct + ref_tag
    assert GCM(key, nonce).decrypt(ours, aad) == pt

    ref_blob = nonce + ref_ct + ref_tag
    assert GCM(key, nonce).decrypt(ref_blob, aad) == pt


# --- TEST-3 / TEST-4: тамперинг AAD, шифртекста, тега и ключа ---


def test_aad_tamper_raises():
    """TEST-3: неверный AAD вызывает AuthenticationError без вывода данных."""
    key = os.urandom(16)
    out = GCM(key).encrypt(b"Secret message", b"correct_aad")
    with pytest.raises(AuthenticationError):
        GCM(key).decrypt(out, b"wrong_aad")
    with pytest.raises(AuthenticationError):
        GCM(key).decrypt(out, b"correct_aadX")
    with pytest.raises(AuthenticationError):
        GCM(key).decrypt(out)


def test_ciphertext_and_tag_bitflip_tamper():
    """TEST-4: каждый бит шифртекста и тега ломает аутентификацию."""
    key = os.urandom(16)
    out = bytearray(GCM(key).encrypt(os.urandom(8), b"aad"))
    for pos in range(12, len(out)):
        for bit in range(8):
            tampered = bytearray(out)
            tampered[pos] ^= 1 << bit
            with pytest.raises(AuthenticationError):
                GCM(key).decrypt(bytes(tampered), b"aad")


def test_nonce_bitflip_tamper():
    """Изменение nonce тоже обнаруживается (J0 входит в вычисление тега)."""
    key = os.urandom(16)
    out = bytearray(GCM(key).encrypt(os.urandom(16), b"aad"))
    out[0] ^= 0x01
    with pytest.raises(AuthenticationError):
        GCM(key).decrypt(bytes(out), b"aad")


def test_wrong_key_raises():
    key = os.urandom(16)
    out = GCM(key).encrypt(b"data", b"aad")
    with pytest.raises(AuthenticationError):
        GCM(os.urandom(16)).decrypt(out, b"aad")


def test_truncated_input_rejected():
    """Вход короче nonce+tag не содержит ни шифртекста, ни тега."""
    gcm = GCM(os.urandom(16))
    with pytest.raises(Exception):
        gcm.decrypt(b"\x00" * 20)
    with pytest.raises(Exception):
        gcm.decrypt(b"")


# --- TEST-5: уникальность nonce ---


def test_nonce_uniqueness():
    """TEST-5: 1000 шифрований дают 1000 разных nonce."""
    key = os.urandom(16)
    nonces = {GCM(key).nonce for _ in range(1000)}
    assert len(nonces) == 1000
    assert all(len(n) == 12 for n in nonces)


# --- TEST-7: большой AAD, обработка поблочно ---


def test_large_aad():
    """TEST-7: AAD 1 МБ обрабатывается поблочно и совпадает с эталоном."""
    key, nonce = os.urandom(16), os.urandom(12)
    aad = os.urandom(1_000_000)
    pt = os.urandom(100_003)
    out = GCM(key, nonce).encrypt(pt, aad)
    ref = ref_AES.new(key, ref_AES.MODE_GCM, nonce=nonce)
    ref.update(aad)
    ref_ct, ref_tag = ref.encrypt_and_digest(pt)
    assert out == nonce + ref_ct + ref_tag
    assert GCM(key, nonce).decrypt(out, aad) == pt


# --- CLI: round-trip, вектор с явным nonce, сообщения и коды возврата ---


def test_cli_round_trip(tmp_path):
    """Успешное расшифрование печатает [SUCCESS] и завершается с кодом 0."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "plain.dec"
    src.write_bytes(b"Hello GCM world")
    r1 = _run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                  "--key", CLI_KEY_HEX, "--input", str(src), "--output", str(enc))
    assert r1.returncode == 0
    blob = enc.read_bytes()
    assert len(blob) == 15 + 12 + 16  # nonce(12) || ciphertext || tag(16)
    r2 = _run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                  "--key", CLI_KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r2.returncode == 0
    assert b"[SUCCESS] Decryption completed successfully" in r2.stdout
    assert dec.read_bytes() == b"Hello GCM world"


def test_cli_nist_vector_with_explicit_iv(tmp_path):
    """Воспроизведение TC2 командой из ТЗ: --iv задаёт nonce при шифровании."""
    src = tmp_path / "test_input.txt"
    out = tmp_path / "test_output.bin"
    src.write_bytes(bytes(16))
    r = _run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                 "--key", "00" * 16, "--iv", "00" * 12, "--aad", "",
                 "--input", str(src), "--output", str(out))
    assert r.returncode == 0
    assert out.read_bytes() == bytes(12) + bytes.fromhex(
        "0388dace60b6a392f328c2b971b2fe78") + bytes.fromhex(
        "ab6e47d42cec13bdf53a67b21257bddf")


def test_cli_wrong_aad_no_output(tmp_path):
    """TEST-3 через CLI: код 1, сообщение об ошибке, файл вывода не создан."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "should_fail.txt"
    src.write_bytes(b"Secret message")
    _run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
             "--key", CLI_KEY_HEX, "--aad", CLI_AAD_HEX,
             "--input", str(src), "--output", str(enc))
    r = _run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                 "--key", CLI_KEY_HEX, "--aad", "deadbeef",
                 "--input", str(enc), "--output", str(dec))
    assert r.returncode == 1
    assert b"[ERROR] Authentication failed" in r.stdout
    assert not dec.exists()


def test_cli_tampered_ciphertext_no_output(tmp_path):
    """TEST-4/IO-3 через CLI: испорченный файл не создаёт вывод,
    существующий файл вывода не изменяется."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "should_fail.txt"
    src.write_bytes(os.urandom(64))
    _run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
             "--key", CLI_KEY_HEX, "--input", str(src), "--output", str(enc))
    dec.write_bytes(b"PRECIOUS")
    blob = bytearray(enc.read_bytes())
    blob[50] ^= 0xFF
    enc.write_bytes(bytes(blob))
    r = _run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                 "--key", CLI_KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r.returncode == 1
    assert b"[ERROR] Authentication failed" in r.stdout
    assert dec.read_bytes() == b"PRECIOUS"


def test_cli_tampered_tag_no_output(tmp_path):
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "should_fail.txt"
    src.write_bytes(b"Hello GCM world")
    _run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
             "--key", CLI_KEY_HEX, "--input", str(src), "--output", str(enc))
    blob = bytearray(enc.read_bytes())
    blob[-1] ^= 0x01  # бит в теге
    enc.write_bytes(bytes(blob))
    r = _run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                 "--key", CLI_KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r.returncode == 1
    assert not dec.exists()


def test_cli_nonce_alias_and_defaults(tmp_path):
    """CLI-4: --nonce работает как псевдоним; без nonce — случайный 12 байт."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "plain.dec"
    src.write_bytes(b"nonce alias")
    r1 = _run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                  "--key", CLI_KEY_HEX, "--nonce", "00" * 12,
                  "--input", str(src), "--output", str(enc))
    assert r1.returncode == 0
    assert enc.read_bytes()[:12] == bytes(12)
    r2 = _run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                  "--key", CLI_KEY_HEX, "--nonce", "00" * 12,
                  "--input", str(enc), "--output", str(dec))
    assert r2.returncode == 0
    assert dec.read_bytes() == b"nonce alias"

    enc2 = tmp_path / "cipher2.bin"
    r3 = _run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                  "--key", CLI_KEY_HEX, "--input", str(src), "--output", str(enc2))
    assert r3.returncode == 0
    assert enc2.read_bytes()[:12] != bytes(12)


def test_cli_auto_generated_key(tmp_path):
    """GCM-шифрование без --key генерирует ключ и печатает его (Sprint 3)."""
    src = tmp_path / "plain.txt"
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "plain.dec"
    src.write_bytes(b"auto key")
    r = _run_cli("--algorithm", "aes", "--mode", "gcm", "--encrypt",
                 "--input", str(src), "--output", str(enc))
    assert r.returncode == 0
    line = next(l for l in r.stdout.decode().splitlines() if "Generated random key" in l)
    key_hex = line.split(": ")[1].strip()
    r2 = _run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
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
def test_cli_option_scoping(tmp_path, argv, stderr_part):
    """Флаги GCM запрещены вне gcm; --iv при шифровании CBC запрещён как раньше."""
    src = tmp_path / "x"
    src.write_bytes(b"data")
    fixed = [a if a != "x" else str(src) for a in argv]
    r = _run_cli(*fixed)
    assert r.returncode == 1
    assert stderr_part.encode() in r.stderr.lower() or \
        stderr_part.encode() in r.stderr


def test_cli_gcm_too_short_input(tmp_path):
    enc = tmp_path / "short.bin"
    dec = tmp_path / "out.txt"
    enc.write_bytes(b"\x00" * 20)
    r = _run_cli("--algorithm", "aes", "--mode", "gcm", "--decrypt",
                 "--key", CLI_KEY_HEX, "--input", str(enc), "--output", str(dec))
    assert r.returncode == 1
    assert not dec.exists()


# --- TEST-8 (Should): интероп с OpenSSL ---


def test_openssl_gcm_interop(tmp_path):
    """TEST-8: openssl enc может не поддерживать AEAD — тогда пропуск."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl not available")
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
    ours = GCM(key, nonce).encrypt(pt)
    assert out.read_bytes() == ours[12:-16]