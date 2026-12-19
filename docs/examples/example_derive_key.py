"""Примеры вывода ключей: PBKDF2 из пароля и иерархия ключей."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf import derive_key, pbkdf2_hmac_sha256

# Ключ шифрования из пароля: случайная соль; для скорости примера
# 10000 итераций — в реальных сценариях используйте >=100000
salt = generate_random_bytes(16)
key = pbkdf2_hmac_sha256("correct horse battery staple", salt, 10000, 32)
print("PBKDF2 key:", key.hex())
print("salt:      ", salt.hex())

# Воспроизводимый вывод: та же соль и пароль дают тот же ключ
assert pbkdf2_hmac_sha256("correct horse battery staple", salt, 10000, 32) == key

# Иерархия: один мастер-ключ даёт независимые ключи по контекстам
master = pbkdf2_hmac_sha256("master-password", salt, 10000, 32)
enc_key = derive_key(master, "encryption", 32)
mac_key = derive_key(master, "authentication", 32)
file_key = derive_key(master, "file-1", 16)
assert len({enc_key, mac_key, file_key}) == 3
print("hierarchy: encryption/mac/file-1 keys derived independently")
