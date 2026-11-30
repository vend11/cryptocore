"""AES-CMAC по NIST SP 800-38B на примитиве AES из спринтов 1-2."""

from Crypto.Cipher import AES

BLOCK_SIZE = 16
_RB = 0x87


def _xor(a, b):
    """Побайтовый XOR двух блоков."""
    return bytes(x ^ y for x, y in zip(a, b))


def _shift_left(block):
    """Сдвиг 128-битного блока влево на 1 бит; единица в старшем бите — XOR с Rb."""
    value = int.from_bytes(block, "big")
    shifted = (value << 1) & ((1 << 128) - 1)
    if value >> 127:
        shifted ^= _RB
    return shifted.to_bytes(BLOCK_SIZE, "big")


class AES_CMAC:
    """AES-CMAC с потоковым API: update() -> digest(), вход любой длины."""

    block_size = BLOCK_SIZE
    digest_size = BLOCK_SIZE

    def __init__(self, key):
        key = bytes(key)
        if len(key) != BLOCK_SIZE:
            raise ValueError("key must be 16 bytes")
        self._key = key
        self._cipher = AES.new(key, AES.MODE_ECB)
        subkey = self._cipher.encrypt(b"\x00" * BLOCK_SIZE)
        self._k1 = _shift_left(subkey)
        self._k2 = _shift_left(self._k1)
        self._x = b"\x00" * BLOCK_SIZE
        self._buf = bytearray()

    def update(self, message):
        """Принимает очередную порцию данных; последний блок держит в буфере."""
        self._buf += bytes(message)
        while len(self._buf) > BLOCK_SIZE:
            self._x = self._cipher.encrypt(
                _xor(self._x, bytes(self._buf[:BLOCK_SIZE])))
            del self._buf[:BLOCK_SIZE]

    def digest(self):
        """CMAC байтами, состояние объекта не меняет."""
        buf = bytes(self._buf)
        if len(buf) == BLOCK_SIZE:
            last = _xor(buf, self._k1)
        else:
            padded = buf + b"\x80" + b"\x00" * (BLOCK_SIZE - 1 - len(buf))
            last = _xor(padded, self._k2)
        return self._cipher.encrypt(_xor(self._x, last))

    def hexdigest(self):
        """CMAC строкой в нижнем регистре hex."""
        return self.digest().hex()

    def compute(self, message):
        """Одноразовый CMAC произвольных данных -> hex-строка."""
        hasher = AES_CMAC(self._key)
        hasher.update(message)
        return hasher.hexdigest()