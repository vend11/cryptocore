"""HMAC по RFC 2104 на собственной реализации SHA-256 из Sprint 4."""

from .. import CryptoCoreError
from ..hash.sha256 import SHA256

BLOCK_SIZE = SHA256.block_size  # 64 байта для SHA-256
_IPAD = 0x36
_OPAD = 0x5C


class HMAC:
    """HMAC-SHA-256 с потоковым API: update() -> digest(), вход любой длины."""

    block_size = BLOCK_SIZE
    digest_size = SHA256.digest_size

    def __init__(self, key, hash_function="sha256"):
        if hash_function != "sha256":
            raise CryptoCoreError("hmac supports only sha256")
        self.key = self._process_key(key)
        self._inner = SHA256()
        self._inner.update(self._pad(_IPAD))
        # opad-блок поглощается один раз: digest() только копирует состояние
        self._outer = SHA256()
        self._outer.update(self._pad(_OPAD))

    def _process_key(self, key):
        """Ключ длиннее блока сначала хешируется, короче — дополняется нулями."""
        key = bytes(key)
        if len(key) > BLOCK_SIZE:
            hasher = SHA256()
            hasher.update(key)
            key = hasher.digest()
        return key.ljust(BLOCK_SIZE, b"\x00")

    def _pad(self, constant):
        """XOR дополненного ключа с повтором константы (ipad/opad)."""
        return bytes(k ^ constant for k in self.key)

    def update(self, message):
        """Принимает очередную порцию данных любого размера."""
        self._inner.update(message)

    def digest(self):
        """HMAC байтами: H((K xor opad) || H((K xor ipad) || m))."""
        outer = self._outer.copy()
        outer.update(self._inner.digest())
        return outer.digest()

    def copy(self):
        """Копия состояния без пересчёта ipad/opad (нужно для PBKDF2)."""
        clone = object.__new__(HMAC)
        clone.key = self.key
        clone._inner = self._inner.copy()
        clone._outer = self._outer.copy()
        return clone

    def hexdigest(self):
        """HMAC строкой в нижнем регистре hex."""
        return self.digest().hex()

    def compute(self, message):
        """Одноразовый HMAC произвольных данных -> hex-строка."""
        hasher = HMAC(self.key)
        hasher.update(message)
        return hasher.hexdigest()