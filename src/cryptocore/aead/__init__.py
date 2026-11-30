"""AEAD: аутентифицированное шифрование — GCM и Encrypt-then-MAC."""

from .. import CryptoCoreError


class AuthenticationError(CryptoCoreError):
    """Аутентификация не пройдена: неверный AAD, ключ или изменённые данные."""