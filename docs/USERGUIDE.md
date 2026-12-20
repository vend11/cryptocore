# CryptoCore — руководство пользователя

Версия 0.8.0. Документ API — [API.md](API.md), для разработчиков —
[DEVELOPMENT.md](DEVELOPMENT.md), история изменений —
[CHANGELOG.md](../CHANGELOG.md).

**CryptoCore** — консольная утилита для шифрования файлов (AES-128:
ECB, CBC, CFB, OFB, CTR, GCM), вычисления хешей (SHA-256, SHA3-256),
кодов аутентичности (HMAC-SHA-256, AES-CMAC) и вывода ключей из паролей
(PBKDF2-HMAC-SHA-256). Реализации алгоритмов проверены официальными
тестовыми векторами NIST/RFC и совместимы с OpenSSL.

## Требования

-   Python 3.8 или новее (Windows, Linux, macOS);
-   пакет `pycryptodome` (устанавливается автоматически);
-   для тестов совместимости — OpenSSL (на Windows достаточно того,
    что входит в Git for Windows).

## Установка

### Windows

1.  Установите Python с [python.org](https://www.python.org/downloads/)
    (при установке отметьте «Add Python to PATH»).
2.  Склонируйте репозиторий и перейдите в его папку:

    ``` bash
    git clone <URL-репозитория>
    cd cryptocore
    ```

3.  Создайте виртуальное окружение и установите пакет в режиме
    разработки:

    ``` powershell
    python -m venv .venv
    .venv\Scripts\activate
    pip install -e .
    ```

### Linux / macOS

``` bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### Проверка установки

``` bash
cryptocore --help
# если команда cryptocore не найдена, работайте через модуль:
python -m cryptocore.main --help
```

Далее в примерах используется короткая команда `cryptocore`; при работе
через модуль замените её на `python -m cryptocore.main`.

## Быстрый старт

``` bash
# зашифровать файл случайным ключом (ключ будет напечатан)
cryptocore --algorithm aes --mode cbc --encrypt --input secret.txt

# расшифровать тем же ключом
cryptocore --algorithm aes --mode cbc --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input secret.txt.enc --output secret.txt

# посчитать хеш файла
cryptocore dgst --algorithm sha256 --input secret.txt

# вывести ключ из пароля
cryptocore derive --password "correct horse" --iterations 100000
```

## Шифрование и расшифрование файлов

### Базовое AES-шифрование с ключом

Ключ — 32 hex-символа (16 байт). При шифровании IV генерируется
автоматически и сохраняется в начале файла; указывать `--iv` при
шифровании запрещено.

``` bash
cryptocore --algorithm aes --mode cbc --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input secret.txt \
  --output secret.enc
```

Без `--output` файл создаётся рядом с входным с суффиксом `.enc`
(при расшифровании — `.dec`). Режимы: `ecb`, `cbc`, `cfb`, `ofb`,
`ctr`, `gcm` (см. «Режимы и когда их использовать» ниже).

### Расшифрование

По умолчанию IV читается из первых 16 байт файла — достаточно указать
ключ:

``` bash
cryptocore --algorithm aes --mode cbc --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input secret.enc \
  --output secret.txt
```

Если файл содержит только шифртекст (без IV-заголовка), передайте IV
явно:

``` bash
cryptocore --algorithm aes --mode ctr --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --iv f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff \
  --input raw_cipher.bin --output plain.bin
```

### Шифрование без ключа (автогенерация)

Если `--key` не задан, CryptoCore генерирует случайный 128-битный ключ
и печатает его в stdout:

``` bash
cryptocore --algorithm aes --mode cbc --encrypt --input secret.txt
# [INFO] Generated random key: 96c7d0b7e5a34e0f9d21c1b8a3fe2d55
```

Сохраните ключ: без него расшифровать файл невозможно. Слабые ключи
(нули, последовательные байты) дают предупреждение в stderr, но не
останавливают работу.

### Формат зашифрованного файла

| Режим | Содержимое файла |
| --- | --- |
| ECB | только шифртекст |
| CBC, CFB, OFB, CTR | `IV (16 байт)` + шифртекст |
| GCM | `nonce` + шифртекст + `tag (16 байт)` |

## GCM и дополнительные данные (AAD)

GCM обеспечивает и конфиденциальность, и целостность. AAD — данные,
которые не шифруются, но аутентифицируются (заголовки, версии формата).
AAD задаётся hex-строкой; например, заголовку `db-header-v1` соответствует
hex `64622d6865616465722d7631`.

``` bash
# шифрование с AAD
cryptocore --algorithm aes --mode gcm --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input database.sql \
  --output database.enc \
  --aad 64622d6865616465722d7631

# расшифрование с тем же AAD (проверка автоматическая)
cryptocore --algorithm aes --mode gcm --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input database.enc \
  --output database_decrypted.sql \
  --aad 64622d6865616465722d7631
```

Если AAD не совпадает или шифртекст был изменён, инструмент выведет
`[ERROR] Authentication failed` и **не создаст** файл результата.

Для явного контроля nonce используйте `--nonce` (или `--iv` в режиме
gcm): рекомендуется 24 hex-символа (12 байт); без него nonce
генерируется случайно.

## Хеширование файлов

``` bash
# SHA-256 (формат строки совпадает с sha256sum)
cryptocore dgst --algorithm sha256 --input archive.tar

# SHA3-256
cryptocore dgst --algorithm sha3-256 --input archive.tar

# хеш стандартного ввода
cat archive.tar | cryptocore dgst --algorithm sha256 --input -

# сохранить строку "HASH  FILE" в файл
cryptocore dgst --algorithm sha256 --input archive.tar --output archive.sha256
```

## HMAC и CMAC

``` bash
# HMAC-SHA-256 (ключ — hex любой длины)
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff \
  --input message.txt

# AES-CMAC (ключ — ровно 32 hex-символа)
cryptocore dgst --cmac --key 00112233445566778899aabbccddeeff --input message.txt
```

### Проверка целостности (--verify)

Типовой процесс: отправитель генерирует MAC и передаёт его отдельно
(надёжный канал), получатель проверяет:

``` bash
# отправитель: сохранить MAC
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff \
  --input message.txt --output message.mac

# получатель: проверить (файл message.mac содержит строку "MAC  FILE")
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff \
  --input message.txt --verify message.mac
# [OK] HMAC verification successful      (код возврата 0)
# [ERROR] HMAC verification failed      (код возврата 1 — файл изменён)
```

В файле `--verify` допускаются лишние поля и верхний регистр — берётся
первое поле первой непустой строки.

## Вывод ключей из паролей (derive)

``` bash
# базовый вариант: пароль, случайная соль, 100000 итераций, 32 байта
cryptocore derive --password "correct horse battery staple"

# фиксированная соль (hex или текст), 200000 итераций, 32 байта
cryptocore derive --password "correct horse battery staple" \
  --salt 73616c74 --iterations 200000 --length 32

# ключ в бинарный файл, соль только в stdout
cryptocore derive --password "p" --salt 73616c74 --iterations 100000 \
  --length 32 --output key.bin

# пароль из файла (первая строка) или переменной окружения
cryptocore derive --password-file secret.txt --iterations 100000
CRYPTOCORE_PASSWORD="p" cryptocore derive --iterations 100000
```

Вывод: `KEY_HEX SALT_HEX` в stdout. Соль выводится, чтобы процесс был
воспроизводимым: для повторного вывода того же ключа передайте ту же
соль через `--salt`. Ключ можно сразу использовать для шифрования:

``` bash
# AES-128 требует ключ 16 байт (32 hex-символа), поэтому --length 16
KEY=$(cryptocore derive --password "p" --salt 73616c74 --iterations 100000 --length 16 | cut -d' ' -f1)
cryptocore --mode gcm --encrypt --key "$KEY" --input data.bin
```

## Решение проблем

| Сообщение или симптом | Причина | Решение |
| --- | --- | --- |
| `either --encrypt or --decrypt is required` | не указана операция | добавьте `--encrypt` или `--decrypt` |
| `--encrypt and --decrypt are mutually exclusive` | оба флага сразу | оставить один |
| `--key is required for decryption` | расшифрование без ключа | передайте `--key` |
| `invalid key length: --key must be 32 hex chars (16 bytes)` | ключ не 16 байт | ключ AES-128 — ровно 32 hex-символа |
| `--key must be a valid hex string` | не hex | используйте символы 0-9a-f |
| `--iv is not allowed with --encrypt` | IV передан при шифровании | IV генерируется сам; `--iv` — только для расшифрования файла без заголовка |
| `--iv is not allowed in ecb mode` | ECB не использует IV | уберите `--iv` |
| `invalid iv length: --iv must be 32 hex chars (16 bytes)` | IV не 16 байт | IV — ровно 32 hex-символа (в GCM — длина nonce) |
| `input file is too short to contain an IV` | файл короче 16 байт при расшифровании без `--iv` | это не файл CryptoCore; передайте `--iv` |
| `[ERROR] Authentication failed` | неверный AAD/ключ или файл изменён (GCM, EtM) | проверьте AAD и ключ; файл результата не создаётся |
| `output file ... would overwrite the input file` | `--output` совпадает с `--input` | укажите другой выходной файл |
| `--password is required (or --password-file, or CRYPTOCORE_PASSWORD)` | derive без пароля | задайте пароль любым из трёх способов |
| `--hmac and --cmac are mutually exclusive` | оба флага сразу | выбрать один |
| `--key is required with --hmac/--cmac` | MAC без ключа | добавьте `--key` |
| `cryptocore: command not found` | пакет не установлен или venv не активен | `pip install -e .` внутри активированного окружения или используйте `python -m cryptocore.main` |
| OpenSSL-тесты пропущены (`skipped`) | openssl не в PATH | необязательно; на Windows доступен из Git Bash |

Код возврата: `0` — успех, `1` — любая ошибка (в том числе несовпадение
MAC при `--verify`).

## Рекомендации по безопасности

### Управление ключами

-   Генерируйте ключи только CSPRNG: `generate_random_bytes(16)` или
    автоматическая генерация при шифровании без `--key`.
-   Не используйте предсказуемые ключи («1234...», последовательные
    байты) — инструмент предупреждает о них, но не блокирует.
-   Храните ключи отдельно от шифруемых данных (менеджер секретов,
    файл с ограниченными правами), не записывайте ключ в тот же файл
    и в логи.
-   Передавайте ключ по отдельному от файла каналу.

### Выбор режима

-   **GCM** — по умолчанию: шифрование + аутентификация.
-   **CBC/CTR + отдельный MAC** — если нужен составной формат
    (библиотечный Encrypt-then-MAC делает это автоматически).
-   **CFB/OFB/CTR** — потоковые данные без паддинга; обязательна
    проверка целостности отдельно.
-   **ECB** — только для данных меньше одного блока и тестовых
    векторов: одинаковые блоки дают одинаковый шифртекст.

### IV и nonce

-   IV (CBC/CFB/OFB/CTR) — случайный и уникальный на каждое
    шифрование; инструмент делает это сам и сохраняет IV в файле.
-   Nonce в GCM — уникальный на пару «ключ + сообщение»; повтор nonce
    с тем же ключом разрушает безопасность GCM. Не шифруйте два
    файла с одним ключом и явно заданным `--nonce`.

### Пароли и KDF

-   Используйте длинные уникальные пароли (парольные фразы).
-   Оставляйте итерации ≥ 100 000 (значение по умолчанию); для новых
    систем ориентироваться на 600 000 и выше (OWASP, PBKDF2-HMAC-SHA256).
-   Соль должна быть случайной и храниться рядом с данными (инструмент
    выводит её в stdout, чтобы процесс был воспроизводимым).
-   Пароль удобнее передавать через `--password-file` или
    `CRYPTOCORE_PASSWORD`, чем в аргументах (аргументы видны в истории
    shell и списке процессов).

### Общие правила

-   Проверяйте код возврата и `[ERROR]/[OK]` в скриптах.
-   При ошибке аутентификации файл результата не создаётся — не
    пытайтесь «восстановить» данные из повреждённого шифртекста.
-   CryptoCore — учебный проект: перед производственным использованием
    проведите независимый аудит (см. SECURITY.md).

## Шпаргалка (быстрая справка)

| Задача | Команда |
| --- | --- |
| Шифровать (GCM) | `cryptocore --mode gcm --encrypt --key K --input F` |
| Шифровать (CBC) | `cryptocore --mode cbc --encrypt --key K --input F` |
| Расшифровать | `cryptocore --mode cbc --decrypt --key K --input F.enc` |
| Расшифровать файл без IV-заголовка | `cryptocore --mode ctr --decrypt --key K --iv IV --input F` |
| Шифровать случайным ключом | `cryptocore --mode cbc --encrypt --input F` |
| SHA-256 файла | `cryptocore dgst --algorithm sha256 --input F` |
| SHA3-256 файла | `cryptocore dgst --algorithm sha3-256 --input F` |
| HMAC | `cryptocore dgst --hmac --key K --input F` |
| CMAC | `cryptocore dgst --cmac --key K --input F` |
| Проверить MAC | `cryptocore dgst --hmac --key K --input F --verify M.mac` |
| Ключ из пароля | `cryptocore derive --password P --iterations 100000` |
| Ключ из пароля в файл | `cryptocore derive --password P --output key.bin` |
| Справка | `cryptocore --help` |

Во всех командах: `K` — 32 hex-символа, `IV` — 32 hex-символа,
`M.mac` — файл со строкой MAC. Без `--output` результат создаётся рядом
(`.enc`/`.dec`).

## Сравнение с OpenSSL и GPG

| Задача | CryptoCore | OpenSSL | GPG |
| --- | --- | --- | --- |
| Шифрование AES-128-CBC | `cryptocore --mode cbc --encrypt --key K --input F` | `openssl enc -aes-128-cbc -K K -iv IV -in F` | `gpg --symmetric F` |
| Расшифрование | `cryptocore --mode cbc --decrypt --key K --input F.enc` | `openssl enc -d -aes-128-cbc -K K -iv IV -in F.enc` | `gpg --decrypt F` |
| SHA-256 | `cryptocore dgst --algorithm sha256 --input F` | `openssl dgst -sha256 F` | — |
| HMAC-SHA-256 | `cryptocore dgst --hmac --key K --input F` | `openssl dgst -sha256 -hmac K F` | — |
| AES-CMAC | `cryptocore dgst --cmac --key K --input F` | `openssl dgst -mac cmac ...` (зависит от версии) | — |
| PBKDF2 | `cryptocore derive --password P` | `openssl kdf -kdfopt ... PBKDF2` | — |
| AEAD | `cryptocore --mode gcm --encrypt ...` | не поддерживается в `enc` | `gpg` (собственный формат) |

Отличия: CryptoCore хранит IV в начале файла (OpenSSL — ожидает IV в
опции `-iv`), вывод MAC совместим с форматом `sha256sum`, ключи —
AES-128 (16 байт) во всех режимах. Для GCM-совместимости с другими
инструментами используйте формат `nonce || C || tag`.

## Ограничения

-   Только AES-128 (ключ 16 байт) и только HMAC-SHA-256/CMAC-AES-128.
-   `--password-file` читает первую строку файла (без завершающего
    перевода строки).
-   Файлы читаются целиком (кроме `dgst` и `derive`, где память
    постоянна) — для файлов больше доступной RAM используйте потоковые
    сценарии хеширования.
-   Учебный характер проекта: криптографические примитивы реализованы
    самостоятельно (за исключением блочного AES из pycryptodome) и
    проверены векторами, но код не проходил внешний аудит.
