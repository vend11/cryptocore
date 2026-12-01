"""Иерархия ключей: детерминированный вывод HMAC(master_key, context || counter)."""

from .pbkdf2 import hmac_sha256


def derive_key(master_key, context, length=32):
    """Выводит из мастер-ключа ключ длины length для строки-контекста."""
    if isinstance(master_key, str):
        master_key = master_key.encode("utf-8")
    master_key = bytes(master_key)
    if isinstance(context, str):
        context = context.encode("utf-8")
    context = bytes(context)
    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise ValueError("length must be a positive integer")

    derived = b""
    counter = 1
    while len(derived) < length:
        derived += hmac_sha256(master_key, context + counter.to_bytes(4, "big"))
        counter += 1
    return derived[:length]