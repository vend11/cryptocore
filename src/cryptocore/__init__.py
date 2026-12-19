"""CryptoCore: утилита шифрования AES-128, хеширования и MAC."""

__version__ = "0.8.0"


class CryptoCoreError(Exception):
    """Ошибки CLI, ввода/вывода, ключей, IV, padding и аутентификации."""
