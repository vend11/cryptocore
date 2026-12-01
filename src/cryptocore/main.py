"""Точка входа: связывает CLI, режимы шифрования, CSPRNG, хеши, MAC, AEAD и KDF."""

import os
import sys
from hmac import compare_digest

from . import CryptoCoreError
from .aead import AuthenticationError
from .cli_parser import parse_args
from .csprng import generate_random_bytes
from .file_io import read_file, write_file
from .hash import compute_file
from .kdf import pbkdf2_hmac_sha256, salt_to_bytes
from .mac import compute_file_mac
from .modes import cbc, cfb, ctr, ecb, ofb
from .modes.gcm import GCM

_MODES = {"ecb": ecb, "cbc": cbc, "cfb": cfb, "ofb": ofb, "ctr": ctr}


def _key_bytes(hex_key):
    """hex-строка ключа -> байты."""
    return bytes.fromhex(hex_key)


def _warn_weak_key(key):
    """Предупреждение о слабом ключе (нули, одинаковые или последовательные байты)."""
    weak = (len(set(key)) == 1
            or key == bytes(range(len(key)))
            or key == bytes(range(len(key) - 1, -1, -1)))
    if weak:
        print("[warning] weak key detected: do not use predictable keys",
              file=sys.stderr)


def _process(args, data):
    """Шифрует/расшифровывает данные выбранным режимом."""
    if args.mode == "gcm":
        return _process_gcm(args, data)
    if args.encrypt:
        if args.key:
            key = _key_bytes(args.key)
        else:
            key = generate_random_bytes(16)
            print(f"[INFO] Generated random key: {key.hex()}")
        _warn_weak_key(key)

        if args.mode == "ecb":
            return _MODES[args.mode].encrypt(key, data)
        iv = generate_random_bytes(16)
        return iv + _MODES[args.mode].encrypt(key, iv, data)

    key = _key_bytes(args.key)
    if args.mode == "ecb":
        return _MODES[args.mode].decrypt(key, data)
    if args.iv:
        iv = _key_bytes(args.iv)
    else:
        if len(data) < 16:
            raise CryptoCoreError("input file is too short to contain an IV")
        iv, data = data[:16], data[16:]
    return _MODES[args.mode].decrypt(key, iv, data)


def _process_gcm(args, data):
    """GCM: nonce из --nonce/--iv или случайный 12 байт; AAD hex -> байты."""
    nonce = args.nonce or args.iv or None
    if args.encrypt:
        if args.key:
            key = _key_bytes(args.key)
        else:
            key = generate_random_bytes(16)
            print(f"[INFO] Generated random key: {key.hex()}")
        _warn_weak_key(key)
        return GCM(key, nonce).encrypt(data, args.aad)
    key = _key_bytes(args.key)
    # тег проверяется до расшифрования; при ошибке output-файл не создаётся
    return GCM(key, nonce).decrypt(data, args.aad)


def _read_expected_mac(path):
    """Читает ожидаемый MAC: первый токен первой непустой строки (IO-2)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if parts:
                    token = parts[0].lower()
                    if not all(c in "0123456789abcdef" for c in token):
                        raise CryptoCoreError(f"invalid MAC value in '{path}'")
                    return token
    except OSError as e:
        raise CryptoCoreError(f"cannot read verify file: {e}")
    raise CryptoCoreError(f"no MAC value found in '{path}'")


def _verify_mac(args, mac_hex):
    """Проверка MAC из файла: [OK] и код 0 либо [ERROR] и код 1 (CLI-4)."""
    expected = _read_expected_mac(args.verify)
    label = "CMAC" if args.cmac else "HMAC"
    if compare_digest(mac_hex, expected):
        print(f"[OK] {label} verification successful")
        return 0
    print(f"[ERROR] {label} verification failed")
    return 1


def _run_dgst(args):
    """Подкоманда dgst: хеш/HMAC/CMAC файла; stdout, --output или --verify."""
    if args.dgst_key:
        kind = "cmac" if args.cmac else "hmac"
        mac_hex = compute_file_mac(args.input, bytes.fromhex(args.dgst_key),
                                   algorithm=kind)
    else:
        mac_hex = compute_file(args.input, args.algorithm)

    if args.verify:
        return _verify_mac(args, mac_hex)

    line = f"{mac_hex}  {args.input}"
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
        except OSError as e:
            raise CryptoCoreError(f"cannot write output file: {e}")
    else:
        print(line)
    return 0


def _read_password(args):
    """Пароль из --password, --password-file или CRYPTOCORE_PASSWORD (IO-1)."""
    if args.password is not None:
        return args.password.encode("utf-8")
    if args.password_file is not None:
        try:
            with open(args.password_file, "r", encoding="utf-8") as f:
                line = f.readline()
        except OSError as e:
            raise CryptoCoreError(f"cannot read password file: {e}")
        if not line:
            raise CryptoCoreError(f"password file '{args.password_file}' is empty")
        return line.rstrip("\r\n").encode("utf-8")
    env_password = os.environ.get("CRYPTOCORE_PASSWORD")
    if env_password:
        return env_password.encode("utf-8")
    raise CryptoCoreError(
        "--password is required (or --password-file, or CRYPTOCORE_PASSWORD)")


def _run_derive(args):
    """derive: PBKDF2-HMAC-SHA256; stdout 'KEY_HEX SALT_HEX' (CLI-3)."""
    password = _read_password(args)
    salt = (salt_to_bytes(args.salt) if args.salt is not None
            else generate_random_bytes(16))
    try:
        key = pbkdf2_hmac_sha256(password, salt, args.iterations, args.length)
    finally:
        del password  # IO-4: ссылка на пароль уходит из памяти как можно раньше
    if args.output:
        # сырые байты ключа; соль в файл не пишется (IO-3)
        write_file(args.output, key)
    print(f"{key.hex()} {salt.hex()}")
    return 0


def main(argv=None):
    """Точка входа CLI; ошибки выводятся в stderr с кодом возврата 1."""
    # на Windows print пишет \r\n в pipe, а тесты сравнивают вывод с \n
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
    try:
        args = parse_args(argv)
        if args.command == "dgst":
            return _run_dgst(args)
        if args.command == "derive":
            return _run_derive(args)
        data = read_file(args.input)
        result = _process(args, data)
        write_file(args.output, result)
        if args.mode == "gcm" and args.decrypt:
            print("[SUCCESS] Decryption completed successfully")
        return 0
    except AuthenticationError as e:
        # аутентификация не пройдена: данных в выводе быть не должно
        print(f"[ERROR] Authentication failed: {e}")
        return 1
    except (CryptoCoreError, ValueError) as e:
        print(f"cryptocore: error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())