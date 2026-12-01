"""PBKDF2-HMAC-SHA256 по RFC 2898 на HMAC-SHA256 из Sprint 5."""

from ..hash.sha256 import SHA256
from ..mac.hmac import HMAC

# SHA-256 даёт 32 байта на блок T_i
DIGEST_SIZE = SHA256.digest_size


def salt_to_bytes(salt):
    """Соль: байты как есть, hex-строка -> байты, иначе utf-8."""
    if isinstance(salt, (bytes, bytearray)):
        return bytes(salt)
    if salt and len(salt) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in salt):
        return bytes.fromhex(salt)
    return salt.encode("utf-8")


def hmac_sha256(key, msg):
    """HMAC-SHA256 (RFC 2104) из Sprint 5 -> байты."""
    mac = HMAC(key)
    mac.update(msg)
    return mac.digest()


def pbkdf2_hmac_sha256(password, salt, iterations, dklen):
    """PBKDF2-HMAC-SHA256: DK = T1 || T2 || ... , Ti = F(P, S, c, i)."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    password = bytes(password)
    salt = salt_to_bytes(salt)
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValueError("iterations must be a positive integer")
    if not isinstance(dklen, int) or isinstance(dklen, bool) or dklen < 1:
        raise ValueError("dklen must be a positive integer")

    # PRF = HMAC из Sprint 5; ipad/opad поглощены один раз, дальше copy()
    prf = HMAC(password)
    derived = b""
    for i in range(1, (dklen + DIGEST_SIZE - 1) // DIGEST_SIZE + 1):
        u = prf.copy()
        u.update(salt + i.to_bytes(4, "big"))
        acc = int.from_bytes(u.digest(), "big")
        prev = acc
        for _ in range(iterations - 1):
            u = prf.copy()
            u.update(prev.to_bytes(DIGEST_SIZE, "big"))
            prev = int.from_bytes(u.digest(), "big")
            acc ^= prev
        derived += acc.to_bytes(DIGEST_SIZE, "big")
    return derived[:dklen]