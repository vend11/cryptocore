"""Примеры работы с CryptoCore: шифрование и расшифрование файла."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from cryptocore.csprng import generate_random_bytes
from cryptocore.file_io import read_file, write_file
from cryptocore.modes import cbc
from cryptocore.modes.gcm import GCM

data = b"CryptoCore example: encrypt a small payload."

# GCM: ключ и nonce 12 байт из CSPRNG, AAD аутентифицируется
key = generate_random_bytes(16)
blob = GCM(key).encrypt(data, b"example-aad")
plain = GCM(key).decrypt(blob, b"example-aad")
assert plain == data

# CBC: IV генерируем сами и сохраняем в начале файла (как делает CLI)
iv = generate_random_bytes(16)
write_file("example.cbc", iv + cbc.encrypt(key, iv, data))
iv_stored, ciphertext = read_file("example.cbc")[:16], read_file("example.cbc")[16:]
assert cbc.decrypt(key, iv_stored, ciphertext) == data

Path("example.cbc").unlink()
print("GCM и CBC: шифрование и расшифрование выполнены")
