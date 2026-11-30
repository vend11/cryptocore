"""Режим GCM (NIST SP 800-38D): шифрование с аутентификацией в GF(2^128)."""

from hmac import compare_digest

from Crypto.Cipher import AES

from .. import CryptoCoreError
from ..aead import AuthenticationError
from ..csprng import generate_random_bytes

BLOCK_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
# Неприводимый многочлен x^128 + x^7 + x^2 + x + 1: 0xE1 в старшем байте
_R = 0xE1000000000000000000000000000000


def _xor_bytes(a, b):
    """Побайтовый XOR двух блоков."""
    return bytes(x ^ y for x, y in zip(a, b))


def _inc32(counter):
    """Увеличивает младшие 32 бита счётчика (big-endian, mod 2^32)."""
    head, tail = counter[:-4], counter[-4:]
    value = (int.from_bytes(tail, "big") + 1) % (1 << 32)
    return head + value.to_bytes(4, "big")


class GCM:
    """AES-128-GCM: encrypt() возвращает nonce || ciphertext || tag(16 байт).

    nonce задаётся явно (для векторов) или генерируется случайно;
    decrypt() читает nonce из первых len(nonce) байт входа и проверяет
    тег до вывода какого-либо открытого текста.
    """

    def __init__(self, key, nonce=None):
        key = bytes(key)
        if len(key) != BLOCK_SIZE:
            raise ValueError("key must be 16 bytes")
        if nonce is not None:
            nonce = bytes(nonce)
            if not nonce:
                raise ValueError("nonce must not be empty")
        self.aes = AES.new(key, AES.MODE_ECB)  # блочный примитив AES из спринта 1
        self._explicit_nonce = nonce is not None
        self.nonce = nonce if self._explicit_nonce else generate_random_bytes(NONCE_SIZE)
        self._precompute_table()

    def _mult_gf(self, x, y):
        """Умножение в GF(2^128) по многочлену x^128 + x^7 + x^2 + x + 1."""
        z = 0
        v = y
        for i in range(127, -1, -1):
            if (x >> i) & 1:
                z ^= v
            if v & 1:
                v = (v >> 1) ^ _R
            else:
                v >>= 1
        return z

    def _precompute_table(self):
        """Таблицы Шуупа для умножения на H: 16 XOR на блок вместо 128 итераций."""
        h = int.from_bytes(self.aes.encrypt(b"\x00" * BLOCK_SIZE), "big")
        powers = [0] * 128  # powers[i] = H * x^i
        powers[0] = h
        for i in range(1, 128):
            v = powers[i - 1]
            powers[i] = (v >> 1) ^ _R if v & 1 else v >> 1
        self._mult_table = []  # _mult_table[байт][значение байта] -> блок
        for b in range(16):
            base = 120 - 8 * b
            row = [0] * 256
            for j in range(1, 256):
                k = (j & -j).bit_length() - 1  # бит k байта j
                row[j] = row[j & (j - 1)] ^ powers[base + 7 - k]
            self._mult_table.append(row)

    def _mult_h(self, block_int):
        """Умножение блока на H по предвычисленным таблицам."""
        z = 0
        for b in range(16):
            z ^= self._mult_table[b][(block_int >> (8 * b)) & 0xFF]
        return z

    def _ghash(self, aad, ciphertext):
        """GHASH(H, A, C): дополнение нулями и блок длин в битах (SP 800-38D)."""
        y = 0
        for data in (aad, ciphertext):
            for i in range(0, len(data), BLOCK_SIZE):
                block = data[i:i + BLOCK_SIZE].ljust(BLOCK_SIZE, b"\x00")
                y = self._mult_h(y ^ int.from_bytes(block, "big"))
        lengths = (len(aad) * 8).to_bytes(8, "big")
        lengths += (len(ciphertext) * 8).to_bytes(8, "big")
        y = self._mult_h(y ^ int.from_bytes(lengths, "big"))
        return y.to_bytes(BLOCK_SIZE, "big")

    def _j0(self, nonce):
        """J0 = nonce||0^31||1 для 12 байт; иначе GHASH от дополненного IV."""
        if len(nonce) == NONCE_SIZE:
            return nonce + b"\x00\x00\x00\x01"
        pad = (-len(nonce)) % BLOCK_SIZE
        block = nonce + b"\x00" * pad + (len(nonce) * 8).to_bytes(8, "big")
        y = 0
        for i in range(0, len(block), BLOCK_SIZE):
            y = self._mult_h(y ^ int.from_bytes(block[i:i + BLOCK_SIZE], "big"))
        return y.to_bytes(BLOCK_SIZE, "big")

    def _gctr(self, icb, data):
        """GCTR: XOR данных с AES(icb), AES(inc32(icb)), ..."""
        out = []
        counter = icb
        for i in range(0, len(data), BLOCK_SIZE):
            block = data[i:i + BLOCK_SIZE]
            out.append(_xor_bytes(block, self.aes.encrypt(counter)))
            counter = _inc32(counter)
        return b"".join(out)

    def encrypt(self, plaintext, aad=b""):
        """Шифрует и аутентифицирует: nonce || C || T."""
        plaintext = bytes(plaintext)
        aad = bytes(aad)
        j0 = self._j0(self.nonce)
        ciphertext = self._gctr(_inc32(j0), plaintext)
        tag = _xor_bytes(self.aes.encrypt(j0), self._ghash(aad, ciphertext))
        return self.nonce + ciphertext + tag

    def decrypt(self, data, aad=b""):
        """Проверяет тег до расшифрования; иначе AuthenticationError (AEAD-6)."""
        data = bytes(data)
        aad = bytes(aad)
        prefix = len(self.nonce)
        if len(data) < prefix + TAG_SIZE:
            raise CryptoCoreError(
                "input file is too short to contain a nonce and a tag")
        nonce, ciphertext, tag = data[:prefix], data[prefix:-TAG_SIZE], data[-TAG_SIZE:]
        if self._explicit_nonce and nonce != self.nonce:
            raise AuthenticationError("nonce mismatch: wrong nonce for this file")
        j0 = self._j0(nonce)
        expected = _xor_bytes(self.aes.encrypt(j0), self._ghash(aad, ciphertext))
        if not compare_digest(tag, expected):
            raise AuthenticationError("AAD mismatch or ciphertext tampered")
        return self._gctr(_inc32(j0), ciphertext)