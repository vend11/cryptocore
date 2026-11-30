"""Коды аутентичности сообщений: HMAC (RFC 2104) и AES-CMAC (NIST SP 800-38B)."""

import sys

from .. import CryptoCoreError
from .hmac import HMAC
from .cmac import AES_CMAC

MACS = {"hmac": HMAC, "cmac": AES_CMAC}
CHUNK_SIZE = 8192


def compute_file_mac(path, key, algorithm="hmac", chunk_size=CHUNK_SIZE):
    """Считает MAC файла чанками (константная память), '-' = stdin."""
    try:
        mac = MACS[algorithm](key)
    except KeyError:
        raise CryptoCoreError(f"unknown mac algorithm: {algorithm}")
    try:
        if path == "-":
            while True:
                chunk = sys.stdin.buffer.read(chunk_size)
                if not chunk:
                    break
                mac.update(chunk)
        else:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(chunk_size), b""):
                    mac.update(chunk)
        return mac.hexdigest()
    except OSError as e:
        raise CryptoCoreError(f"cannot read input file: {e}")