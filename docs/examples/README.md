# Примеры использования CryptoCore

Маленькие самодостаточные скрипты: каждый можно запустить из корня
репозитория — они сами добавляют `src/` в путь поиска (`python
docs/examples/example_encrypt_decrypt.py`). Подробности API —
в [../API.md](../API.md), сценарии командной строки — в
[../USERGUIDE.md](../USERGUIDE.md).

| Файл | Что демонстрирует |
| --- | --- |
| `example_encrypt_decrypt.py` | GCM с AAD и CBC с IV в начале файла |
| `example_hash_mac.py` | SHA-256, SHA3-256, HMAC, AES-CMAC, сравнение MAC |
| `example_derive_key.py` | PBKDF2 из пароля и иерархия ключей по контекстам |
