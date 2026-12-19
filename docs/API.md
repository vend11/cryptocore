# CryptoCore — документация API

Версия: **0.8.0** (см. [CHANGELOG.md](../CHANGELOG.md)). Пользовательские сценарии — в [USERGUIDE.md](USERGUIDE.md), устройство проекта — в [DEVELOPMENT.md](DEVELOPMENT.md).

Документ описывает все публичные функции, классы и модули библиотеки
`cryptocore`. CLI-интерфейс (аргументы `cryptocore`, коды возврата, формат
вывода) описан в USERGUIDE.md; здесь сосредоточено библиотечное API.

## Общие соглашения

-   **Байты или hex.** Ключи, IV/nonce, AAD и данные — `bytes`/`bytearray`.
    Функции KDF дополнительно принимают `str` (пароль — UTF-8, соль — hex или
    текст, см. `salt_to_bytes`). Возвращаемые значения — `bytes`; методы
    `hexdigest()`/`compute()` возвращают hex-строку в нижнем регистре.
-   **Потоковый API.** Хеши и MAC построены по одной схеме: конструктор →
    `update(data)` любое число раз → `digest()`/`hexdigest()`. `digest()` не
    меняет состояние: после него можно продолжать `update()`. У `SHA256` и
    `HMAC` есть `copy()` — снимок состояния без пересчёта.
-   **Исключения.** Все ошибки ввода-вывода CLI и недопустимые параметры
    передаются через `CryptoCoreError`; ошибка аутентификации — через его
    подкласс `AuthenticationError`. Некорректные длины ключей/IV/счётчиков
    в библиотечном API вызывают `ValueError`.
-   **Единицы.** Все размеры указаны в байтах; итерации KDF — целые числа ≥ 1;
    длины hex-строк в CLI — чётное число hex-символов (2 символа на байт).

## Обзор модулей

| Модуль | Назначение |
| --- | --- |
| `cryptocore` | пакет верхнего уровня: исключение `CryptoCoreError`, `__version__` |
| `cryptocore.csprng` | криптостойкие случайные байты для ключей и IV/nonce |
| `cryptocore.padding` | дополнение PKCS#7 до блока AES |
| `cryptocore.file_io` | чтение/запись файлов целиком, конвертация ошибок ОС |
| `cryptocore.hash` | SHA-256 и SHA3-256 (собственные реализации) + хеширование файлов |
| `cryptocore.mac` | HMAC-SHA-256 и AES-CMAC + MAC файлов |
| `cryptocore.modes` | режимы AES-128: ECB, CBC, CFB, OFB, CTR, GCM |
| `cryptocore.aead` | Encrypt-then-MAC (CTR + HMAC) и `AuthenticationError` |
| `cryptocore.kdf` | PBKDF2-HMAC-SHA256 и иерархия ключей |
| `cryptocore.cli_parser` | разбор и валидация аргументов командной строки |
| `cryptocore.main` | точка входа CLI, связывание всех модулей |

Блочный примитив AES-128 берётся из библиотеки `pycryptodome`
(`Crypto.Cipher.AES`); все режимы работы, хеши, MAC, AEAD и KDF реализованы
в проекте самостоятельно и покрыты официальными тестовыми векторами.

---

# cryptocore

Исключение верхнего уровня и версия пакета.

## `CryptoCoreError(Exception)`

Базовая ошибка проекта: CLI, ввод-вывод, ключи, IV, padding, MAC-значения,
неизвестные алгоритмы.

-   **Возвращает:** исключение с человекочитаемым сообщением (по-английски,
    без чувствительных данных).

``` python
from cryptocore import CryptoCoreError
try:
    from cryptocore.file_io import read_file
    read_file("missing.bin")
except CryptoCoreError as e:
    print(type(e).__name__)  # CryptoCoreError
```

Подкласс `cryptocore.aead.AuthenticationError` описан в разделе
`cryptocore.aead`.

---

# cryptocore.csprng

Криптостойкий источник случайных байтов. Используется `os.urandom`
(системный источник энтропии: `getrandom()` / `/dev/urandom`), пригодный
для генерации ключей, IV и nonce.

## `generate_random_bytes(num_bytes)`

Возвращает `num_bytes` криптостойких случайных байтов.

-   **Параметры:** `num_bytes` (`int`) — размер в байтах, целое ≥ 1 (bool
    отвергается).
-   **Возвращает:** `bytes` длины `num_bytes`.
-   **Исключения:** `ValueError` — некорректный размер; `CryptoCoreError`
    если системный источник энтропии недоступен.
-   **Безопасность:** это единственный источник случайности в проекте;
    использовать `random` стандартной библиотеки для ключей запрещено.

``` python
from cryptocore.csprng import generate_random_bytes
key = generate_random_bytes(16)   # 128-битный ключ AES
iv = generate_random_bytes(16)    # IV для CBC/CFB/OFB/CTR
```

---

# cryptocore.padding

PKCS#7-дополнение до кратности размеру блока AES. Константа
`BLOCK_SIZE = 16`.

## `pad(data)`

Дополняет данные до кратности 16 байтам; добавляется всегда от 1 до 16
байт (полный блок при кратном входе).

-   **Параметры:** `data` (`bytes`) — произвольной длины.
-   **Возвращает:** `bytes`, длина кратна 16.

## `unpad(data)`

Проверяет и убирает PKCS#7-дополнение.

-   **Параметры:** `data` (`bytes`) — длина положительна и кратна 16.
-   **Возвращает:** `bytes` без дополнения.
-   **Исключения:** `ValueError` — пустой вход, длина не кратна 16 или
    некорректные байты дополнения (включая случай, когда все байты
    дополнения не совпадают с заявленной длиной).

``` python
from cryptocore.padding import pad, unpad
pad(b"AAAA")            # b"AAAA" + b"\x0c" * 12
unpad(pad(b"AAAA"))     # b"AAAA"
```

-   **Безопасность:** проверка дополнения не равна по времени, поэтому
    режимы с паддингом (ECB, CBC) теоретически уязвимы к padding-oracle
    атакам при интерактивном использовании; для защищённого канала
    используйте GCM или Encrypt-then-MAC.

---

# cryptocore.file_io

Чтение и запись файлов целиком в бинарном режиме с конвертацией ошибок ОС
в `CryptoCoreError`.

## `read_file(path)`

Читает файл целиком.

-   **Параметры:** `path` (`str`) — путь к файлу.
-   **Возвращает:** `bytes` — содержимое файла.
-   **Исключения:** `CryptoCoreError` — файл не существует, нет прав и
    прочие `OSError` (исходная ошибка не теряется: текст включён в
    сообщение).

## `write_file(path, data)`

Записывает данные в файл (создаёт или перезаписывает).

-   **Параметры:** `path` (`str`), `data` (`bytes`).
-   **Возвращает:** `None`.
-   **Исключения:** `CryptoCoreError` — недопустимый путь, нет прав.

``` python
from cryptocore.file_io import read_file, write_file
write_file("out.bin", b"\x00\x01")
read_file("out.bin")    # b"\x00\x01"
```

---

# cryptocore.hash

Хеш-функции SHA-256 (NIST FIPS 180-4) и SHA3-256 (NIST FIPS 202) —
собственные реализации, покрытые официальными векторами. Константы:
`ALGORITHMS = {"sha256": SHA256, "sha3-256": SHA3_256}`,
`CHUNK_SIZE = 8192`.

## `compute_file(path, algorithm, chunk_size=CHUNK_SIZE)`

Считает дайджест файла, читая его чанками — память постоянна независимо
от размера файла.

-   **Параметры:** `path` (`str`) — путь к файлу или `"-"` для stdin;
    `algorithm` (`str`) — `"sha256"` или `"sha3-256"`; `chunk_size`
    (`int`) — размер чанка чтения в байтах.
-   **Возвращает:** `str` — hex-дайджест в нижнем регистре (64 символа).
-   **Исключения:** `CryptoCoreError` — ошибка чтения файла; `KeyError` —
    неизвестный алгоритм (CLI проверяет это заранее).

``` python
from cryptocore.hash import compute_file
compute_file("doc.txt", "sha256")
compute_file("-", "sha3-256")       # дайджест стандартного ввода
```

## Класс `SHA256`

SHA-256 с потоковым API. Атрибуты: `block_size = 64`, `digest_size = 32`.

### `SHA256()`

Конструктор без аргументов — начальное состояние из FIPS 180-4.

### `update(message)`

Принимает очередную порцию данных любого размера (`bytes`/`bytearray`).
Возвращает `None`.

### `digest()`

Возвращает 32-байтовый дайджест `bytes`. Состояние объекта не меняет —
после вызова можно продолжать `update()`.

### `hexdigest()`

То же значение строкой в нижнем регистре hex.

### `copy()`

Возвращает независимую копию текущего состояния (как у хешей `hashlib`).
Используется HMAC для переиспользования ipad/opad-состояния в PBKDF2.

### `hash(data)`

Одноразовый вариант: создаёт новый объект, возвращает hex-строку.
Состояние текущего экземпляра не трогает.

### `padding(message)` / `process_block(block)`

Вспомогательные методы (дополнение полного сообщения; сжатие одного
512-битного блока в текущее состояние). Публичны для тестирования
структуры паддинга и векторов.

``` python
from cryptocore.hash.sha256 import SHA256
SHA256().hash(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
h = SHA256(); h.update(b"abc"); clone = h.copy(); h.update(b"def")
clone.hexdigest() == SHA256().hash(b"abc")
```

## `sha256_hex(data)`

Одноразовый SHA-256 произвольных данных → hex-строка.

## Класс `SHA3_256`

SHA3-256 — губка Keccak с перестановкой Keccak-f[1600], rate 1088 бит.
Атрибуты: `block_size = 136`, `digest_size = 32`. API совпадает с
`SHA256`, кроме `copy()` (у SHA3-256 не реализован):

-   `update(message)`, `digest()`, `hexdigest()`, `hash(data)`;
-   `absorb_block(block)` — вспомогательный метод (XOR блока в состояние
    и применение перестановки), публичен для тестирования.

## `sha3_256_hex(data)`

Одноразовый SHA3-256 произвольных данных → hex-строка.

``` python
from cryptocore.hash.sha3_256 import SHA3_256
SHA3_256().hash(b"") == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
```

---

# cryptocore.mac

Коды аутентичности сообщений: HMAC (RFC 2104) и AES-CMAC
(NIST SP 800-38B). Константы: `MACS = {"hmac": HMAC, "cmac": AES_CMAC}`,
`CHUNK_SIZE = 8192`.

## `compute_file_mac(path, key, algorithm="hmac", chunk_size=CHUNK_SIZE)`

Считает MAC файла чанками — память постоянна.

-   **Параметры:** `path` (`str`) — путь или `"-"` для stdin; `key`
    (`bytes`) — для HMAC любая длина (длиннее 64 байт хешируется), для
    CMAC ровно 16 байт; `algorithm` — `"hmac"` или `"cmac"`.
-   **Возвращает:** `str` — hex-MAC в нижнем регистре (HMAC — 64
    символа, CMAC — 32).
-   **Исключения:** `CryptoCoreError` — неизвестный алгоритм или ошибка
    чтения файла.

``` python
from cryptocore.mac import compute_file_mac
compute_file_mac("file.bin", b"secret-key")                 # HMAC-SHA-256
compute_file_mac("file.bin", b"0" * 16, algorithm="cmac")   # AES-CMAC
```

## Класс `HMAC`

HMAC-SHA-256 (RFC 2104) на собственной реализации SHA-256. Атрибуты:
`block_size = 64`, `digest_size = 32`. Поддерживается только
`hash_function="sha256"`.

### `HMAC(key, hash_function="sha256")`

-   **Параметры:** `key` (`bytes`) — любая длина: ключ длиннее 64 байт
    сначала хешируется (RFC 2104), короче — дополняется нулями до блока;
    `hash_function` (`str`) — только `"sha256"`, иначе `CryptoCoreError`.

### `update(message)` / `digest()` / `hexdigest()`

Как у хешей: `digest()` возвращает 32 байта и не меняет состояние.

### `copy()`

Копия состояния без пересчёта ipad/opad — основа ускорения PBKDF2
(внутренний и внешний хеши уже поглотили блок ключа).

### `compute(message)`

Одноразовый HMAC → hex-строка.

``` python
from cryptocore.mac.hmac import HMAC
HMAC(b"Jefe", "sha256").compute(b"what do ya want for nothing?") == \
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"  # RFC 4231 case 2
```

-   **Безопасность:** сравнение MAC-значений выполняйте функцией
    `hmac.compare_digest` (в проекте так и сделано), а не оператором `==`.

## Класс `AES_CMAC`

AES-CMAC по NIST SP 800-38B на примитиве AES-128. Атрибуты:
`block_size = 16`, `digest_size = 16`.

### `AES_CMAC(key)`

-   **Параметры:** `key` (`bytes`) — ровно 16 байт, иначе `ValueError`.

### `update(message)` / `digest()` / `hexdigest()` / `compute(message)`

Потоковый API как у `HMAC`; последний неполный блок удерживается в
буфере до `digest()`.

``` python
from cryptocore.mac.cmac import AES_CMAC
key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
AES_CMAC(key).compute(b"") == "bb1d6929e95937287fa37d129b756746"  # SP 800-38B
```

---

# cryptocore.modes

Режимы шифрования AES-128. Модули `ecb`, `cbc` принимают/возвращают
данные с PKCS#7-дополнением; `cfb`, `ofb`, `ctr` — потоковые, длина
сохраняется. Константа всех модулей: `BLOCK_SIZE = 16`. Блочный
шифр — AES-128 из `pycryptodome`; ключ всегда 16 байт.

## `cryptocore.modes.ecb`

### `encrypt(key, plaintext)`

Шифрует: pad → поблочное AES-128 → конкатенация.

-   **Параметры:** `key` (`bytes`) — 16 байт; `plaintext` (`bytes`) —
    любая длина.
-   **Возвращает:** `bytes` с длиной, кратной 16 (как минимум на 16 байт
    длиннее входа).
-   **Исключения:** исключения `pycryptodome` при неверном ключе.

### `decrypt(key, ciphertext)`

Расшифровывает и снимает паддинг.

-   **Возвращает:** `bytes` — исходные данные.
-   **Исключения:** `ValueError` — пустой шифртекст, длина не кратна 16,
    некорректное паддинг.

``` python
from cryptocore.modes import ecb
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
ct = ecb.encrypt(key, b"example")
ecb.decrypt(key, ct) == b"example"
```

-   **Безопасность:** одинаковые блоки открытого текста дают одинаковые
    блоки шифртекста; ECB допустим только для данных короче одного блока
    и для тестовых векторов. Для реальных данных используйте GCM или
    CBC/CTR с Integrity-проверкой (EtM).

## `cryptocore.modes.cbc`

### `encrypt(key, iv, plaintext)` / `decrypt(key, iv, ciphertext)`

C_i = E(P_i XOR C_{i-1}), для первого блока C_{-1} = IV. С паддингом.

-   **Параметры:** `key` (`bytes`) — 16 байт; `iv` (`bytes`) — ровно 16
    байт; данные любой длины.
-   **Возвращает:** `encrypt` — шифртекст длиной, кратной 16; `decrypt`
    — открытый текст.
-   **Исключения:** `ValueError` — IV не 16 байт; пустой шифртекст или
    длина не кратна 16 в `decrypt`; некорректный паддинг.

``` python
from cryptocore.modes import cbc
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
cbc.decrypt(key, iv, cbc.encrypt(key, iv, b"example")) == b"example"
```

## `cryptocore.modes.cfb`

CFB128 (сегмент 128 бит, обратная связь по шифртексту). Без паддинга:
длина выхода равна длине входа. Сигнатуры и ограничения как у CBC,
`decrypt` пустого входа возвращает `b""`. Несовместимо с OpenSSL-режимом
CFB8 — используется только CFB128.

## `cryptocore.modes.ofb`

OFB: гамма register = AES(register) не зависит от данных; шифрование и
расшифрование — одна функция. Без паддинга.

## `cryptocore.modes.ctr`

CTR: гамма AES(IV), AES(IV+1), ... — 128-битный big-endian счётчик с
переполнением. Без паддинга.

``` python
from cryptocore.modes import ctr
key, iv = os.urandom(16), os.urandom(16)
ctr.decrypt(key, iv, ctr.encrypt(key, iv, b"example")) == b"example"
```

-   **Безопасность (CBC/CFB/OFB/CTR):** IV должен быть случайным и
    уникальным для каждого шифрования (в проекте генерируется CSPRNG и
    сохраняется в начале файла); повтор IV в CTR/OFB полностью
    компрометирует конфиденциальность.

## `cryptocore.modes.gcm` — класс `GCM`

AES-128-GCM по NIST SP 800-38D: шифрование с аутентификацией, GHASH в
GF(2^128) с таблицами Шуупа, счётчик inc32. Константы: `BLOCK_SIZE = 16`,
`NONCE_SIZE = 12`, `TAG_SIZE = 16`. Формат выхода: `nonce || ciphertext || tag`.

### `GCM(key, nonce=None)`

-   **Параметры:** `key` (`bytes`) — ровно 16 байт; `nonce` (`bytes`
    или `None`) — явный nonce любой непустой длины (для векторов и
    интеропа) или `None` — тогда случайный 12-байтный из CSPRNG;
    сгенерированный nonce доступен в атрибуте `.nonce`.
-   **Исключения:** `ValueError` — ключ не 16 байт или пустой nonce.

### `encrypt(plaintext, aad=b"")`

Шифрует и аутентифицирует.

-   **Параметры:** `plaintext`, `aad` (`bytes`) — AAD аутентифицируется,
    но не шифруется.
-   **Возвращает:** `bytes` — `nonce || ciphertext || tag(16)`.

### `decrypt(data, aad=b"")`

Проверяет тег **до** расшифрования и возвращает открытый текст только
при успехе.

-   **Параметры:** `data` (`bytes`) — `nonce || ciphertext || tag`;
    длина nonce берётся из первого блока данных, если в конструкторе
    nonce не задан явно.
-   **Возвращает:** `bytes` — открытый текст.
-   **Исключения:** `AuthenticationError` — несовпадение тега (неверный
    AAD, ключ, изменённые nonce/шифртекст/тег); `CryptoCoreError` — вход
    короче `nonce + tag`.

``` python
from cryptocore.modes.gcm import GCM
key, nonce = os.urandom(16), os.urandom(12)
blob = GCM(key, nonce).encrypt(b"secret", b"header")
GCM(key).decrypt(blob, b"header") == b"secret"   # nonce читается из blob
```

-   **Безопасность:** проверка тега — `hmac.compare_digest` (constant-time);
    при ошибке аутентификации открытый текст не возвращается никогда
    (катастрофический отказ); nonce нельзя повторять с одним ключом.

---

# cryptocore.aead

Encrypt-then-MAC (парадигма AEAD-1): C = CTR(K_e, P), T = HMAC-SHA-256(K_m,
C || AAD), выход = `IV(16) || C || T(32)`. Ключи K_e и K_m выводятся из
мастер-ключа с доменным разделением (`cryptocore/etm/v1/encrypt` и
`cryptocore/etm/v1/mac`). Константы: `IV_SIZE = 16`, `TAG_SIZE = 32`,
`KEY_SIZE = 16`.

## `AuthenticationError(CryptoCoreError)`

Аутентификация не пройдена: неверный AAD, ключ или изменённые данные.

## `etm_encrypt(master_key, plaintext, aad=b"", iv=None)`

-   **Параметры:** `master_key` (`bytes`) — 16 байт; `plaintext`
    (`bytes`) — любая длина; `aad` (`bytes`); `iv` (`bytes` или `None`)
    — явный 16-байтный IV (для воспроизводимых тестов) или `None` —
    случайный из CSPRNG.
-   **Возвращает:** `bytes` — `IV(16) || C || HMAC(32)`.
-   **Исключения:** `ValueError` — мастер-ключ или IV неверной длины.

## `etm_decrypt(master_key, data, aad=b"")`

Проверяет HMAC до расшифрования.

-   **Возвращает:** `bytes` — открытый текст.
-   **Исключения:** `AuthenticationError` — несовпадение MAC;
    `CryptoCoreError` — вход короче IV+tag; `ValueError` — ключ не 16 байт.

``` python
from cryptocore.aead.etm import etm_encrypt, etm_decrypt
blob = etm_encrypt(master, b"payload", b"header")
etm_decrypt(master, blob, b"header") == b"payload"
```

-   **Безопасность:** проверка MAC — constant-time; при ошибке открытый
    текст не раскрывается; мастер-ключ не используется напрямую ни для
    шифрования, ни для MAC (разделение ключей).

---

# cryptocore.kdf

Вывод ключей: PBKDF2-HMAC-SHA256 (RFC 2898 / PKCS#5 v2.0) и иерархия
ключей из мастер-ключа. Все функции — собственные реализации на HMAC из
`cryptocore.mac`.

## `pbkdf2_hmac_sha256(password, salt, iterations, dklen)`

Выводит ключ длины `dklen` из пароля: DK = T_1 || T_2 || ...,
T_i = F(P, S, c, i), F — XOR-цепочка HMAC-SHA256. ipad/opad ключа
поглощаются один раз, каждая итерация работает через `copy()`.

-   **Параметры:** `password` (`bytes` или `str` — UTF-8); `salt`
    (`bytes` или `str` — hex или текст, см. `salt_to_bytes`); `iterations`
    (`int`) — ≥ 1 (bool отвергается); `dklen` (`int`) — длина ключа в
    байтах, ≥ 1.
-   **Возвращает:** `bytes` длины `dklen`.
-   **Исключения:** `ValueError` — некорректные `iterations`/`dklen`.

``` python
from cryptocore.kdf import pbkdf2_hmac_sha256
pbkdf2_hmac_sha256(b"password", b"salt", 1, 20).hex() == \
    "120fb6cffcf8b32c43e7225256c4f837a86548c9"   # семейство RFC 6070
```

-   **Безопасность:** для паролей используйте ≥ 100 000 итераций (OWASP
    для PBKDF2-HMAC-SHA256 рекомендует 600 000); соль — случайные 16+
    байт на каждый вывод ключа; результат совместим с
    `hashlib.pbkdf2_hmac("sha256", ...)` и `openssl kdf`.

## `salt_to_bytes(salt)`

Нормализация соли: `bytes` — как есть; `str` из чётного числа hex-символов
— байты из hex; иначе `str` — UTF-8-байты.

-   **Возвращает:** `bytes`.
-   **Исключения:** нет (некорректный hex трактуется как текст).

``` python
salt_to_bytes("73616c74") == b"salt"            # hex
salt_to_bytes("fixedappsalt") == b"fixedappsalt" # текст
```

## `hmac_sha256(key, msg)`

HMAC-SHA256 (RFC 2104) — обёртка над `HMAC`; принимает любые ключи и
сообщения, возвращает 32 байта.

## `derive_key(master_key, context, length=32)`

Иерархия ключей: детерминированный вывод подключа для строки-контекста —
конкатенация HMAC(master_key, context || counter), counter = 1, 2, ...,
big-endian 4 байта, до набора `length` байт.

-   **Параметры:** `master_key` (`bytes` или `str` — UTF-8); `context`
    (`bytes` или `str`) — доменное имя назначения ключа, например
    `"encryption"`, `"authentication"`, `"file-1"`; `length` (`int`) — ≥ 1.
-   **Возвращает:** `bytes` длины `length`; ключ меньшей длины — префикс
    ключа большей длины.
-   **Исключения:** `ValueError` — `length` < 1 или не целое.

``` python
from cryptocore.kdf import derive_key
master = b"0" * 32
derive_key(master, "encryption", 32).hex() ==
    "bd40f17beb04b988460ad2588d2b4072b75406352d1c43cf03e98cf9f48ddab5"
derive_key(master, "authentication", 32) != derive_key(master, "encryption", 32)
```

-   **Безопасность:** разные контексты дают независимые ключи
    (доменное разделение), один мастер-ключ безопасно даёт ключи для
    шифрования, MAC, IV и т. д.

---

# cryptocore.cli_parser

Разбор и валидация аргументов командной строки. Публичные константы:
`ALGORITHMS = ("aes",)`, `MODES = ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm")`,
`KEY_SIZES = {"aes": 16}`, `IV_SIZES = {"aes": 16}`,
`DIGEST_ALGORITHMS = ("sha256", "sha3-256")`, `KDF_ALGORITHMS = ("pbkdf2",)`.

## `parse_args(argv=None)`

Разбирает `argv` (по умолчанию — `sys.argv[1:]`), валидирует по правилам
каждой операции и возвращает `argparse.Namespace`.

-   **Параметры:** `argv` (`list[str]` или `None`).
-   **Возвращает:** `Namespace` с полями: `algorithm`, `mode`, `encrypt`,
    `decrypt`, `key`, `iv`, `nonce`, `aad`, `input`, `output`,
    `command` (`None` / `"dgst"` / `"derive"`), плюс поля подкоманд
    (`dgst_key`, `hmac`, `cmac`, `verify`, `password`, `password_file`,
    `salt`, `iterations`, `length`).
-   **Исключения:** `SystemExit` — синтаксические ошибки argparse
    (неизвестный флаг, недопустимый выбор, отсутствие обязательного
    аргумента); `CryptoCoreError` — нарушения правил операции
    (конфликты флагов, неверный hex, длины ключей/IV, перезапись входа,
    отсутствие пароля и т. п.).
-   **Безопасность:** валидатор запрещает `--output`, перезаписывающий
    `--input` (в т. ч. через symlink и `..` — `_same_file`), и ограничивает
    применимость `--iv`, `--nonce`, `--aad` только нужными режимами.

``` python
from cryptocore.cli_parser import parse_args
args = parse_args(["--mode", "gcm", "--encrypt", "--key", "00" * 16,
                   "--input", "f.txt"])
args.mode, args.output   # ("gcm", "f.txt.enc")
```

---

# cryptocore.main

Точка входа CLI: связывает парсер, файловый ввод-вывод, CSPRNG, режимы,
хеши, MAC, AEAD и KDF.

## `main(argv=None)`

Выполняет операцию; возвращает код возврата.

-   **Параметры:** `argv` (`list[str]` или `None` — берётся `sys.argv`).
-   **Возвращает:** `int`: `0` — успех (и `[OK]`-проверка MAC), `1` —
    ошибка (`[ERROR] Authentication failed` в stdout для ошибок
    аутентификации; `cryptocore: error: ...` в stderr для остальных).
-   **Особенности:**
    -   шифрование без `--key` генерирует случайный ключ и печатает его
        в stdout (`[INFO] Generated random key: <hex>`);
    -   слабый ключ (все байты одинаковые, последовательные) даёт
        предупреждение в stderr, но работа продолжается;
    -   при ошибке аутентификации GCM/EtM файл вывода не создаётся и не
        изменяется (катастрофический отказ);
    -   `dgst --verify` печатает `[OK]/[ERROR]` и возвращает 0/1;
    -   `derive` печатает `KEY_HEX SALT_HEX`, пароль удаляется из
        локальных переменных сразу после использования (`del`);
    -   вывод в stdout нормализован по `\n` (важно для Windows-пайпов).

``` python
from cryptocore.main import main
import sys
sys.exit(main(["dgst", "--algorithm", "sha256", "--input", "f.txt"]))
```

## Форматы файлов (стабильный контракт)

| Операция | Формат выходного файла |
| --- | --- |
| ECB | шифртекст (PKCS#7) |
| CBC/CFB/OFB/CTR | `IV(16) || шифртекст` |
| GCM | `nonce || шифртекст || tag(16)` (nonce 12 байт, если не задан явно) |
| EtM (библиотека) | `IV(16) || C || HMAC(32)` |
| `derive --output` | сырые байты ключа (соль не сохраняется) |
| `dgst` | `HASH  PATH\n` — формат совместим с `sha256sum` |

---

# Граф зависимостей модулей (DOC-4)

``` mermaid
graph TD
    main[main] --> cli_parser[cli_parser]
    main --> file_io[file_io]
    main --> hash[hash: SHA-256, SHA3-256]
    main --> mac[mac: HMAC, CMAC]
    main --> kdf[kdf: PBKDF2, иерархия]
    main --> modes[modes: ECB/CBC/CFB/OFB/CTR]
    main --> gcm[modes.gcm]
    main --> csprng[csprng]
    gcm --> csprng
    gcm --> aead_err[aead: AuthenticationError]
    etm[aead.etm] --> csprng
    etm --> hash
    etm --> mac
    etm --> modes.ctr
    hmac_impl[mac.hmac] --> sha256[hash.sha256]
    pbkdf2[kdf.pbkdf2] --> sha256
    pbkdf2 --> hmac_impl
    hkdf[kdf.hkdf] --> pbkdf2
    ecb_cbc[modes.ecb, modes.cbc] --> padding[padding]
    modes_ecb_cbc_cfb[modes.*] --> pycryptodome[(pycryptodome AES-128)]
```

Уровни снизу вверх: `pycryptodome` (AES) и `padding` → `hash.sha256` →
`mac.hmac` → `kdf` и `aead.etm` → режимы и `main`. Уровень `hash.sha256`
не зависит ни от чего, кроме стандартной библиотеки.

# Версия и совместимость (DOC-5)

-   **Версия:** `cryptocore.__version__ == "0.8.0"` (semver; история —
    [CHANGELOG.md](../CHANGELOG.md)).
-   **Python:** ≥ 3.8 (только стандартная библиотека + `pycryptodome`).
-   **pycryptodome:** `>= 3.15` (в `requirements.txt` закреплён
    `3.23.0` — проверенная версия).
-   **OpenSSL:** вывод CBC/CFB128/OFB/CTR взаимно расшифровывается с
    `openssl enc -aes-128-*`; PBKDF2 совпадает с `openssl kdf PBKDF2`;
    хеши совпадают с `sha256sum` и `openssl dgst`. GCM через
    `openssl enc` не поддерживается (AEAD в enc отключён) — векторы
    сверяются с NIST SP 800-38D и `pycryptodome` напрямую.
-   **Форматы файлов:** перечислены выше; между версиями 0.x формат не
    менялся — файлы, зашифрованные в 0.1.0, расшифровываются в 0.8.0.
