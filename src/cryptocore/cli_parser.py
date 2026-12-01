"""Разбор и валидация аргументов командной строки."""

import argparse
import os

from . import CryptoCoreError

ALGORITHMS = ("aes",)
MODES = ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm")
KEY_SIZES = {"aes": 16}
IV_SIZES = {"aes": 16}
DIGEST_ALGORITHMS = ("sha256", "sha3-256")
KDF_ALGORITHMS = ("pbkdf2",)


def _same_file(path_a, path_b):
    """True, если оба пути указывают на один файл (регистр, symlink, '..')."""
    return (os.path.normcase(os.path.realpath(path_a))
            == os.path.normcase(os.path.realpath(path_b)))


def _build_parser():
    """Собирает парсер: крипто-операции на верхнем уровне + подкоманда dgst."""
    parser = argparse.ArgumentParser(
        prog="cryptocore",
        description="AES-128 encryption tool and hash calculator")
    parser.add_argument("--algorithm", choices=ALGORITHMS, default="aes",
                        help="algorithm for encryption (aes)")
    parser.add_argument("--mode", choices=MODES, default=None,
                        help="cipher mode (default: ecb)")
    parser.add_argument("--encrypt", action="store_true", help="encrypt")
    parser.add_argument("--decrypt", action="store_true", help="decrypt")
    parser.add_argument("--key", help="hex key (32 hex chars for aes)")
    parser.add_argument("--iv", help="hex IV (32 hex chars; in gcm any length)")
    parser.add_argument("--nonce", help="hex nonce for gcm (24 hex chars recommended)")
    parser.add_argument("--aad", help="additional authenticated data, hex (gcm only)")
    parser.add_argument("--input", help="input file path")
    parser.add_argument("--output", help="output file path")

    sub = parser.add_subparsers(dest="command")
    dgst = sub.add_parser("dgst", help="compute message digest or MAC of a file")
    dgst.add_argument("--algorithm", type=str.lower, choices=DIGEST_ALGORITHMS,
                      help="hash algorithm (required for plain digest)")
    dgst.add_argument("--input", required=True,
                      help="file to hash ('-' for stdin)")
    dgst.add_argument("--output", help="write 'HASH  PATH' line to file")
    dgst.add_argument("--hmac", action="store_true",
                      help="compute HMAC-SHA-256 instead of plain hash")
    dgst.add_argument("--cmac", action="store_true",
                      help="compute AES-CMAC instead of HMAC")
    dgst.add_argument("--key", dest="dgst_key", metavar="KEY",
                      help="hex key for --hmac/--cmac (any length for hmac)")
    dgst.add_argument("--verify", metavar="FILE",
                      help="verify MAC against the value stored in FILE")

    derive = sub.add_parser("derive",
                            help="derive a key from a password (PBKDF2-HMAC-SHA256)")
    derive.add_argument("--algorithm", type=str.lower, default="pbkdf2",
                        choices=KDF_ALGORITHMS, help="KDF algorithm (pbkdf2)")
    derive.add_argument("--password", help="password string (quoted by the shell)")
    derive.add_argument("--password-file", dest="password_file", metavar="FILE",
                        help="read the password from the first line of FILE")
    derive.add_argument("--salt", metavar="SALT",
                        help="salt: hex string or plain text "
                             "(default: random 16 bytes)")
    derive.add_argument("--iterations", type=int, default=100000, metavar="COUNT",
                        help="iteration count (default: 100000)")
    derive.add_argument("--length", type=int, default=32, metavar="LENGTH",
                        help="derived key length in bytes (default: 32)")
    derive.add_argument("--output", metavar="FILE",
                        help="write the derived key to FILE as raw bytes")
    return parser


def _parse_hex(value, name, size):
    """Проверяет hex-строку фиксированной длины, возвращает байты."""
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise CryptoCoreError(f"{name} must be a valid hex string")
    if len(raw) != size:
        raise CryptoCoreError(
            f"invalid {name.lstrip('-')} length: "
            f"{name} must be {size * 2} hex chars ({size} bytes)")
    return raw


def _parse_hex_variable(value, name):
    """Проверяет hex-строку произвольной чётной длины, возвращает байты."""
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise CryptoCoreError(f"{name} must be a valid hex string")
    if not raw:
        raise CryptoCoreError(f"{name} must not be empty")
    return raw


def _parse_aad(value):
    """AAD в hex; пустая строка означает пустой AAD (по умолчанию)."""
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise CryptoCoreError("--aad must be a valid hex string")


def _validate_dgst(args):
    """Правила dgst: хеш, HMAC (--hmac --key) или CMAC (--cmac --key)."""
    if args.key:
        raise CryptoCoreError("--key is not allowed with dgst")
    if args.iv:
        raise CryptoCoreError("--iv is not allowed with dgst")
    if args.mode:
        raise CryptoCoreError("--mode is not allowed with dgst")
    if args.encrypt or args.decrypt:
        raise CryptoCoreError("--encrypt/--decrypt is not allowed with dgst")
    if args.nonce:
        raise CryptoCoreError("--nonce is not allowed with dgst")
    if args.aad is not None:
        raise CryptoCoreError("--aad is not allowed with dgst")

    if args.hmac and args.cmac:
        raise CryptoCoreError("--hmac and --cmac are mutually exclusive")

    if args.cmac:
        if args.dgst_key is None:
            raise CryptoCoreError("--key is required with --cmac")
        _parse_hex(args.dgst_key, "--key", 16)
    elif args.hmac:
        if args.dgst_key is None:
            raise CryptoCoreError("--key is required with --hmac")
        _parse_hex_variable(args.dgst_key, "--key")
        if args.algorithm is not None and args.algorithm != "sha256":
            raise CryptoCoreError("--hmac requires --algorithm sha256")
    else:
        if args.dgst_key is not None:
            raise CryptoCoreError("--key is allowed only with --hmac or --cmac")
        if args.verify is not None:
            raise CryptoCoreError("--verify is allowed only with --hmac or --cmac")
        if args.algorithm is None:
            raise CryptoCoreError("--algorithm is required with dgst")

    if args.output and args.input != "-" and _same_file(args.input, args.output):
        raise CryptoCoreError(
            f"output file '{args.output}' would overwrite the input file")


def _validate_crypto(args):
    """Правила шифрования/расшифровки (спринты 1-3, gcm — спринт 6)."""
    if args.mode is None:
        args.mode = "ecb"
    if args.encrypt and args.decrypt:
        raise CryptoCoreError(
            "options --encrypt and --decrypt are mutually exclusive")
    if not args.encrypt and not args.decrypt:
        raise CryptoCoreError("either --encrypt or --decrypt is required")
    if not args.input:
        raise CryptoCoreError("--input is required")

    if args.decrypt and not args.key:
        raise CryptoCoreError("--key is required for decryption")
    if args.key:
        _parse_hex(args.key, "--key", KEY_SIZES[args.algorithm])

    if args.nonce and args.iv:
        raise CryptoCoreError("--nonce and --iv are mutually exclusive")
    if args.nonce:
        if args.mode != "gcm":
            raise CryptoCoreError("--nonce is only allowed in gcm mode")
        args.nonce = _parse_hex_variable(args.nonce, "--nonce")
    elif args.iv:
        if args.mode == "gcm":
            # в gcm --iv задаёт nonce: длина произвольная, разрешён и на шифровании
            args.iv = _parse_hex_variable(args.iv, "--iv")
        else:
            if args.encrypt:
                raise CryptoCoreError("--iv is not allowed with --encrypt")
            if args.mode == "ecb":
                raise CryptoCoreError("--iv is not allowed in ecb mode")
            _parse_hex(args.iv, "--iv", IV_SIZES[args.algorithm])

    if args.aad is not None:
        if args.mode != "gcm":
            raise CryptoCoreError("--aad is only allowed in gcm mode")
        args.aad = _parse_aad(args.aad)
    else:
        args.aad = b""

    if not args.output:
        args.output = args.input + (".enc" if args.encrypt else ".dec")
    elif _same_file(args.input, args.output):
        raise CryptoCoreError(
            f"output file '{args.output}' would overwrite the input file")


def _validate_derive(args):
    """Правила derive: пароль (arg/file/env), salt, iterations, length."""
    if args.mode:
        raise CryptoCoreError("--mode is not allowed with derive")
    if args.encrypt or args.decrypt:
        raise CryptoCoreError("--encrypt/--decrypt is not allowed with derive")
    if args.input:
        raise CryptoCoreError("--input is not allowed with derive")
    if args.key:
        raise CryptoCoreError("--key is not allowed with derive")
    if args.iv:
        raise CryptoCoreError("--iv is not allowed with derive")
    if args.nonce:
        raise CryptoCoreError("--nonce is not allowed with derive")
    if args.aad is not None:
        raise CryptoCoreError("--aad is not allowed with derive")

    if args.password is not None and args.password_file is not None:
        raise CryptoCoreError("--password and --password-file are mutually exclusive")
    if (args.password is None and args.password_file is None
            and not os.environ.get("CRYPTOCORE_PASSWORD")):
        raise CryptoCoreError(
            "--password is required (or --password-file, or CRYPTOCORE_PASSWORD)")
    if args.iterations < 1:
        raise CryptoCoreError("--iterations must be a positive integer")
    if args.length < 1:
        raise CryptoCoreError("--length must be a positive integer")


def parse_args(argv=None):
    """Разбирает и валидирует аргументы, возвращает namespace."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "dgst":
        _validate_dgst(args)
        return args

    if args.command == "derive":
        _validate_derive(args)
        return args

    if not args.encrypt and not args.decrypt:
        parser.error("either --encrypt/--decrypt or the dgst subcommand is required")

    _validate_crypto(args)
    return args