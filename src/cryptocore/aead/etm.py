"""Encrypt-then-MAC: CTR-шифрование + HMAC-SHA-256 поверх шифртекста.

Парадигма EtM (AEAD-1): C = CTR(K_e, P), T = HMAC-SHA-256(K_m, C || AAD),
выход = IV(16) || C || T(32). Ключи K_e и K_m выводятся из мастер-ключа
через доменно разделённый KDF на собственной SHA-256.
"""

from hmac import compare_digest

from .. import CryptoCoreError
from ..csprng import generate_random_bytes
from ..hash.sha256 import SHA256
from ..mac.hmac import HMAC
from ..modes import ctr
from . import AuthenticationError

IV_SIZE = 16
TAG_SIZE = 32  # HMAC-SHA-256
KEY_SIZE = 16

_ENC_INFO = b"cryptocore/etm/v1/encrypt"
_MAC_INFO = b"cryptocore/etm/v1/mac"


def _derive_keys(master_key):
    """K_e = SHA-256(info_enc || K)[:16]; K_m = SHA-256(info_mac || K)."""
    enc = SHA256()
    enc.update(_ENC_INFO + master_key)
    mac = SHA256()
    mac.update(_MAC_INFO + master_key)
    return enc.digest()[:IV_SIZE], mac.digest()


def etm_encrypt(master_key, plaintext, aad=b"", iv=None):
    """Возвращает IV(16) || C || T(32); IV генерируется, если не задан."""
    master_key = bytes(master_key)
    if len(master_key) != KEY_SIZE:
        raise ValueError("master key must be 16 bytes")
    if iv is None:
        iv = generate_random_bytes(IV_SIZE)
    else:
        iv = bytes(iv)
        if len(iv) != IV_SIZE:
            raise ValueError("iv must be 16 bytes")
    aad = bytes(aad)
    enc_key, mac_key = _derive_keys(master_key)
    ciphertext = ctr.encrypt(enc_key, iv, plaintext)
    mac = HMAC(mac_key)
    mac.update(ciphertext)
    mac.update(aad)
    return iv + ciphertext + mac.digest()


def etm_decrypt(master_key, data, aad=b""):
    """Проверяет HMAC до расшифрования; иначе AuthenticationError."""
    master_key = bytes(master_key)
    if len(master_key) != KEY_SIZE:
        raise ValueError("master key must be 16 bytes")
    data = bytes(data)
    aad = bytes(aad)
    if len(data) < IV_SIZE + TAG_SIZE:
        raise CryptoCoreError("input is too short to contain an IV and a tag")
    iv, ciphertext, tag = data[:IV_SIZE], data[IV_SIZE:-TAG_SIZE], data[-TAG_SIZE:]
    enc_key, mac_key = _derive_keys(master_key)
    mac = HMAC(mac_key)
    mac.update(ciphertext)
    mac.update(aad)
    if not compare_digest(mac.digest(), tag):
        raise AuthenticationError("AAD mismatch or ciphertext tampered")
    return ctr.decrypt(enc_key, iv, ciphertext)