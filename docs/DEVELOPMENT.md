# CryptoCore — руководство разработчика

Пользовательская документация — [USERGUIDE.md](USERGUIDE.md), описание
библиотечного API — [API.md](API.md). Этот документ — про то, как
устроен проект, как запускать тесты и как добавлять новые алгоритмы.

## Архитектура

CryptoCore — CLI-утилита и библиотека. Поток данных:

``` text
argv ──> cli_parser.parse_args ──> main
                                    ├─ шифрование: file_io → modes.{ecb,cbc,cfb,ofb,ctr,gcm} → file_io
                                    ├─ dgst:       hash.compute_file / mac.compute_file_mac → stdout
                                    └─ derive:     kdf.pbkdf2_hmac_sha256 → stdout / file_io
```

Уровни (снизу вверх; менять можно только в направлении «сверху вниз»):

1.  `hash.sha256` / `hash.sha3_256` — самодостаточные реализации хешей,
    зависят только от stdlib. Базис для всего остального.
2.  `mac.hmac` (на `hash.sha256`), `mac.cmac` (на pycryptodome AES).
3.  `kdf` (PBKDF2 на `mac.hmac` + `hash.sha256`; иерархия на PBKDF2-модуле),
    `modes` (режимы на pycryptodome AES + `padding`), `csprng` (os.urandom),
    `file_io`, `padding`.
4.  `aead.etm` (композиция `modes.ctr` + `mac.hmac` с разделением ключей),
    `modes.gcm` (собственная аутентифицированная логика поверх AES).
5.  `cli_parser` + `main` — CLI-слой, валидация, форматы файлов, коды
    возврата.

Ключевые инварианты:

-   ошибки аутентификации (`AuthenticationError`) не раскрывают открытый
    текст и не создают/не меняют файл вывода;
-   MAC-сравнение только через `hmac.compare_digest`;
-   вся случайность — через `cryptocore.csprng`;
-   `digest()` хешей и MAC не разрушает состояние (можно продолжать `update`).

## Структура репозитория

``` text
cryptocore/
├── docs/                     # документация (Sprint 8)
│   ├── API.md                # API: все публичные функции и классы
│   ├── USERGUIDE.md          # руководство пользователя
│   ├── DEVELOPMENT.md        # этот документ
│   └── examples/             # небольшие runnable-примеры
├── src/cryptocore/           # пакет (см. API.md за описанием модулей)
├── tests/                    # тестовый набор (см. ниже)
│   ├── unit/                 # юнит-тесты функций и классов
│   ├── integration/          # end-to-end тесты CLI и интероп
│   ├── vectors/              # официальные KAT-векторы (NIST/RFC)
│   ├── performance/          # производительность и большие файлы
│   ├── run_tests.py          # раннер: весь набор одной командой
│   └── conftest.py           # путь к src/ и fixture запуска CLI
├── scripts/                  # бенчмарки и утилиты верификации
├── pytest.ini                # testpaths: unit + integration + vectors
├── requirements.txt          # runtime-зависимости (закреплены)
├── requirements-dev.txt      # dev-зависимости (закреплены)
├── setup.py                  # метаданные пакета, версия
├── CHANGELOG.md              # история изменений по спринтам
├── CONTRIBUTING.md           # как вносить изменения
├── SECURITY.md               # политика безопасности
└── README.md                 # обзор проекта
```

## Настройка окружения

``` bash
git clone <URL-репозитория>
cd cryptocore
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -r requirements-dev.txt
pip install -e .
```

Версии закреплены (`==`) и описаны в QA-разделе CHANGELOG; обновлять их
осознанно, отдельным коммитом с прогоном всего набора тестов.

## Запуск тестов

Одна команда для всего набора (TEST-8):

``` bash
python tests/run_tests.py            # unit + integration + vectors
```

или эквивалентно:

``` bash
pytest                               # наборы заданы в pytest.ini
pytest tests/unit                    # только один каталог
```

Тесты производительности и больших файлов (>1 ГБ) по умолчанию
пропускаются:

``` bash
python tests/run_tests.py --perf     # + tests/performance (CRYPTOCORE_SLOW_TESTS=1)
pytest tests/performance             # напрямую, с переменной окружения
```

Ожидаемое поведение:

-   OpenSSL/sha256sum/sha3sum-тесты пропускаются, если инструмента нет
    в PATH — набор остаётся зелёным на любой машине;
-   тесты прав доступа (POSIX) пропускаются на Windows и под root;
-   тесты не требуют установки пакета: `tests/conftest.py` добавляет
    `src/` в `sys.path` и в `PYTHONPATH` запускаемых subprocess-CLI.

### Покрытие

``` bash
pytest --cov=cryptocore --cov-report=term-missing
```

Цель — не менее 90% по библиотечному коду (TEST-1). Текущий замер:
**94% по пакету** (`pytest --cov=cryptocore`); модули библиотеки 90–100%,
у `main.py` ~78% — остаток приходится на редкие ветки обработки ошибок.
Интеграционные CLI-тесты запускают `main()` в subprocess — такое покрытие
не измеряется этим способом, поэтому ключевая логика `main()` дополнительно
покрыта in-process тестами `tests/unit/test_main.py`.

### Бенчмарки

``` bash
python scripts/bench_pbkdf2.py       # PBKDF2: 10k/100k/1M итераций
python scripts/bench_sha256.py       # скорость SHA-256
python tests/run_tests.py --perf     # AES/HMAC/hashlib + большие файлы
```

Скрипты печатают метрики; жёстких порогов нет — используйте их для
наблюдения за регрессиями при изменениях.

## Стандарты кода

-   Документация: docstring у каждого модуля, класса и публичной функции;
    комментарии — редко, коротко, по-русски; имена — по PEP 8 (англ.).
-   Типизация: сигнатуры библиотечных функций — по месту (аннотации там,
    где они не требуют новых зависимостей); валидация параметров —
    явными проверками с `ValueError`/`CryptoCoreError`.
-   Исключения: библиотечный слой — `ValueError` для неверных длин и
    `CryptoCoreError` для ошибок ОС/CLI; CLI-слой переводит всё в код
    возврата 1 и сообщение в stderr/stdout.
-   Тесты: имя файла — `test_<модуль>.py`; комментарии-ссылки на
    требования (TEST-n, CLI-n, IO-n) сохраняются; официальные векторы
    вставляются литералами в `tests/vectors/` вместе с кросс-проверкой
    по эталону (hashlib/pycryptodome/openssl).
-   Перед коммитом: полный набор тестов зелёный; новые публичные функции
    появляются одновременно с тестами и разделом в API.md.

## Как добавить новый алгоритм

На примере нового режима шифрования:

1.  Модуль в `src/cryptocore/modes/<name>.py`: функции
    `encrypt(key, iv, plaintext)` / `decrypt(key, iv, ciphertext)`; если
    режим требует IV — валидация `ValueError`; docstring с формулой режима.
2.  Регистрация в `cli_parser.py`: добавить режим в `MODES`, при
    необходимости — правила для `--iv`/`--nonce` в `_validate_crypto`.
3.  Обработка в `main._process` (префикс IV в файле и т. п.).
4.  Векторы: официальный KAT в `tests/vectors/test_<источник>_<name>.py`
    (литералы + кросс-проверка по эталону).
5.  Юнит-тесты в `tests/unit/test_modes.py` (round-trip, эталонная
    реализация, негативные), интеграционные в `tests/integration/`.
6.  Документация: раздел в API.md, пример в USERGUIDE.md, строка в
    CHANGELOG.md, bump версии в `setup.py` и `src/cryptocore/__init__.py`.

Для нового MAC/KDF/хеша — аналогично: модуль → регистрация (`MACS`,
`DIGEST_ALGORITHMS`, `KDF_ALGORITHMS`) → векторы → тесты → доки.

## Версионирование

Semver, история — CHANGELOG.md («Keep a Changelog»): каждая версия —
заголовок с датой и разделами Added/Changed/Security. Версия
проставляется в двух местах: `setup.py` и `src/cryptocore/__init__.py`
(`__version__`); они должны совпадать. Текущая версия — 0.8.0.

## Соглашения по коммитам

Формат сообщения — «тип: описание» по-русски, настоящее время,
одно предложение в первой строке:

``` text
feat(kdf): вывод ключа PBKDF2-HMAC-SHA256
fix(cli): запрет --iv при шифровании в режимах с автогенерацией IV
test(vectors): официальные векторы NIST SP 800-38A для ECB
docs: руководство пользователя и описание API
```

Типы: `feat`, `fix`, `test`, `docs`, `refactor`, `perf`, `chore`.
Подробности — в CONTRIBUTING.md.
