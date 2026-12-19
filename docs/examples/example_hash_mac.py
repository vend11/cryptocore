"""Примеры хеширования и кодов аутентичности."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256
from cryptocore.mac.cmac import AES_CMAC
from cryptocore.mac.hmac import HMAC

message = b"verify this message integrity"

# Хеши: SHA-256 и SHA3-256, потоковое добавление данных
h = SHA256()
h.update(b"verify this ")
h.update(b"message integrity")
assert h.hexdigest() == SHA256().hash(message)
assert SHA3_256().hash(message) == SHA3_256().hash(message)

# HMAC-SHA-256: ключ любой длины, сравнение через constant-time
mac = HMAC(b"shared-secret-key")
mac.update(message)
tag = mac.digest()

mac2 = HMAC(b"shared-secret-key")
mac2.update(message)
import hmac
assert hmac.compare_digest(tag, mac2.digest())

# AES-CMAC: ключ ровно 16 байт
cmac = AES_CMAC(b"0123456789abcdef")
cmac.update(message)
print("SHA-256:", h.hexdigest())
print("HMAC:   ", tag.hex())
print("CMAC:   ", cmac.hexdigest())
