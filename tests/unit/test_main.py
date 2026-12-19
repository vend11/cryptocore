"""Юнит-тесты точки входа main(): коды возврата, stdout/stderr, файлы."""
import hashlib
import hmac as hmac_ref
import os

import pytest

from cryptocore.main import main

KEY_HEX = "000102030405060708090a0b0c0d0e0f"


def _reference_mac(key, data):
    """Эталонный HMAC из stdlib."""
    return hmac_ref.new(key, data, "sha256").hexdigest()


def test_encrypt_decrypt_roundtrip_inprocess(tmp_path):
    src = tmp_path / "plain.bin"
    src.write_bytes(os.urandom(53))
    enc = tmp_path / "plain.enc"
    dec = tmp_path / "plain.dec"
    assert main(["--mode", "ecb", "--encrypt", "--key", KEY_HEX,
                 "--input", str(src), "--output", str(enc)]) == 0
    assert main(["--mode", "ecb", "--decrypt", "--key", KEY_HEX,
                 "--input", str(enc), "--output", str(dec)]) == 0
    assert dec.read_bytes() == src.read_bytes()


def test_cbc_iv_prefixed_file(tmp_path):
    src = tmp_path / "plain.bin"
    src.write_bytes(b"payload" * 4)  # 28 байт -> паддинг до 32
    enc = tmp_path / "plain.enc"
    assert main(["--mode", "cbc", "--encrypt", "--key", KEY_HEX,
                 "--input", str(src), "--output", str(enc)]) == 0
    raw = enc.read_bytes()
    assert len(raw) == 16 + 32  # IV(16) + шифртекст с паддингом


def test_dgst_prints_hash(tmp_path, capsys):
    f = tmp_path / "f.txt"
    f.write_bytes(b"abc")
    assert main(["dgst", "--algorithm", "sha256", "--input", str(f)]) == 0
    out = capsys.readouterr().out
    assert out == ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f"
                   "20015ad  " + str(f) + "\n")


def test_dgst_verify_ok(tmp_path, capsys):
    f = tmp_path / "f.txt"
    f.write_bytes(b"abc")
    mac_file = tmp_path / "f.mac"
    mac_file.write_text(_reference_mac(b"k", b"abc") + "\n")
    assert main(["dgst", "--hmac", "--key", "6b", "--input", str(f),
                 "--verify", str(mac_file)]) == 0
    assert "[OK]" in capsys.readouterr().out


def test_dgst_verify_fail(tmp_path, capsys):
    f = tmp_path / "f.txt"
    f.write_bytes(b"abc")
    mac_file = tmp_path / "f.mac"
    mac_file.write_text("0" * 64 + "\n")
    assert main(["dgst", "--hmac", "--key", "6b", "--input", str(f),
                 "--verify", str(mac_file)]) == 1
    assert "[ERROR]" in capsys.readouterr().out


def test_gcm_auth_failure_no_output(tmp_path, capsys):
    src = tmp_path / "plain.txt"
    src.write_bytes(b"secret")
    enc = tmp_path / "cipher.bin"
    dec = tmp_path / "plain.dec"
    assert main(["--mode", "gcm", "--encrypt", "--key", KEY_HEX,
                 "--aad", "aabb", "--input", str(src),
                 "--output", str(enc)]) == 0
    assert main(["--mode", "gcm", "--decrypt", "--key", KEY_HEX,
                 "--aad", "ccdd", "--input", str(enc),
                 "--output", str(dec)]) == 1
    captured = capsys.readouterr()
    assert "[ERROR] Authentication failed" in captured.out
    assert not dec.exists()


def test_derive_prints_key_and_salt(capsys):
    assert main(["derive", "--password", "password", "--salt", "73616c74",
                 "--iterations", "1", "--length", "20"]) == 0
    out = capsys.readouterr().out
    assert out == "120fb6cffcf8b32c43e7225256c4f837a86548c9 73616c74\n"


def test_derive_output_file(tmp_path, capsys):
    out_file = tmp_path / "key.bin"
    assert main(["derive", "--password", "p", "--salt", "73616c74",
                 "--iterations", "1", "--length", "20",
                 "--output", str(out_file)]) == 0
    key_hex = capsys.readouterr().out.split()[0]
    assert out_file.read_bytes() == bytes.fromhex(key_hex)


def test_missing_input_error(tmp_path, capsys):
    assert main(["--mode", "ecb", "--encrypt", "--key", KEY_HEX,
                 "--input", str(tmp_path / "nope.bin")]) == 1
    err = capsys.readouterr().err
    assert "error" in err.lower() and "nope.bin" in err


def test_iv_rejected_on_encrypt(tmp_path, capsys):
    src = tmp_path / "f.txt"
    src.write_text("abc")
    assert main(["--mode", "cbc", "--encrypt", "--key", KEY_HEX,
                 "--iv", "00" * 16, "--input", str(src)]) == 1
    assert "iv" in capsys.readouterr().err.lower()


def test_weak_key_warning(tmp_path, capsys):
    src = tmp_path / "f.txt"
    src.write_text("abc")
    assert main(["--mode", "ecb", "--encrypt", "--key", "00" * 16,
                 "--input", str(src)]) == 0
    assert "warning" in capsys.readouterr().err.lower()


def test_generated_key_printed(tmp_path, capsys):
    src = tmp_path / "f.txt"
    src.write_text("abc")
    enc = tmp_path / "f.enc"
    assert main(["--mode", "ecb", "--encrypt", "--input", str(src),
                 "--output", str(enc)]) == 0
    assert "Generated random key" in capsys.readouterr().out


def test_gcm_success_message(tmp_path, capsys):
    src = tmp_path / "f.txt"
    src.write_text("gcm")
    enc = tmp_path / "f.enc"
    dec = tmp_path / "f.dec"
    main(["--mode", "gcm", "--encrypt", "--key", KEY_HEX,
          "--input", str(src), "--output", str(enc)])
    capsys.readouterr()
    assert main(["--mode", "gcm", "--decrypt", "--key", KEY_HEX,
                 "--input", str(enc), "--output", str(dec)]) == 0
    assert "[SUCCESS]" in capsys.readouterr().out


def test_bad_args_raise_systemexit():
    with pytest.raises(SystemExit):
        main(["--input", "f.txt"])  # ни encrypt, ни decrypt, ни подкоманда
