# Справочник CLI и параметров времени выполнения `tachyon-core`

Документ описывает интерфейс командной строки `tachyon-core` (v0.7.7), глобальные и локальные флаги, автоопределение форматов конфигурации, коды завершения, переменные окружения, обработку сигналов операционной системы и подсистему логирования.

## Общий синтаксис

```text
tachyon-core [глобальные-флаги] <команда> [флаги-команды]
```

Глобальные флаги допускается указывать как до, так и после имени команды (например, `tachyon-core -c config.yaml check` и `tachyon-core check -c config.yaml` эквивалентны). При запуске без команды выводится справка (`help`).

### Глобальные флаги

| Флаг | Альтернативная форма | Описание |
|---|---|---|
| `-c <path>` | `--config <path>`, `-c=<path>`, `--config=<path>` | Путь к файлу конфигурации (`tachyon/v1` YAML, Clash/Mihomo YAML или Legacy JSON). Значение `-` читает конфигурацию из `stdin`. Флаг можно передавать несколько раз; если указан каталог, из него загружаются все файлы `*.yaml`, `*.yml` и `*.json` в лексикографическом порядке. |
| `-C <dir>` | `--config-directory <dir>`, `-C=<dir>`, `--config-directory=<dir>` | Путь к каталогу с фрагментами конфигурации (`*.yaml`, `*.yml`, `*.json`). Файлы сортируются лексикографически и объединяются. Флаг можно повторять. |
| `--overlay <path>` | `--overlay=<path>` | Путь к YAML/JSON-оверлею, накладываемому поверх основной конфигурации (поддерживается в `check`, `run`, `reload-preview`, `desync`). |
| `-D <dir>` | `--directory <dir>`, `--directory=<dir>` | Сменить рабочий каталог процесса перед выполнением команды. Влияет на все относительные пути (файл состояния `cache.db`, локальные наборы правил, сертификаты). |
| `--disable-color` | - | Отключает ANSI-раскраску вывода (принимается для совместимости со сценариями инициализации). |
| `-v` | `--version` | Выводит версию движка (если указан до имени команды). |
| `-h` | `--help` | Выводит краткую справку (если указан до имени команды). |

### Автоопределение формата и объединение файлов

При загрузке конфигурации (`check`, `run`, `reload-preview`, `reload-plan`, `desync check`) формат определяется автоматически:
1. **`tachyon/v1` YAML** (YAML-документы или JSON с `schema: "tachyon/v1"` и маркерами v1 без legacy-ключей);
2. **Clash/Mihomo YAML** (при обнаружении профилей Clash с полями уровня `mixed-port`/`proxies` автоматически конвертируется встроенным импортёром);
3. **Legacy JSON** (`inbounds`, `outbounds`, `route`, `experimental` и т. д.).

Если через `-c` и/или `-C` передано более одного файла, документы объединяются в порядке их следования:
- объекты (mappings) объединяются рекурсивно по ключам;
- массивы (lists) конкатенируются (элементы последующих файлов добавляются в конец);
- при конфликте скалярных значений значение из последующего файла перезаписывает предыдущее.

При использовании `--overlay` массивы `listeners`, `upstreams`, `sources` и `servers` объединяются по идентификатору `id` (или `tag`): совпадающие элементы дополняются полями оверлея, а новые добавляются в конец списка.

---

## Команды CLI

| Команда | Псевдонимы | Назначение |
|---|---|---|
| `check` | - | Проверка синтаксиса и схемы конфигурации (`tachyon/v1` YAML, Clash YAML, Legacy JSON) без запуска слушателей. |
| `run` | - | Валидация конфигурации и запуск прокси-ядра с поддержкой горячей перезагрузки. |
| `reload-plan` | - | Расчёт структурированного плана перезагрузки в JSON (`-c <old> -n <new>`). |
| `reload-preview` | - | Проверка, применится ли новая конфигурация на месте без разрыва соединений (`in_place`). |
| `generate` | - | Генерация ключевых пар и самоподписанных сертификатов (`reality-keypair`, `tls-keypair`, `wg-keypair`). |
| `rule-set` | - | Компиляция, декомпиляция, проверка совпадений и конвертация AdBlock/hosts-списков в наборы правил (`.srs` / `.trs`). |
| `subscription` | `sub` | Загрузка, разбор, расшифровка, бенчмарк подписок и вывод аппаратного HWID. |
| `probe-tls` | - | Диагностика TCP + TLS-рукопожатия и HTTP-запроса с выбором uTLS-отпечатка и привязкой к интерфейсу/метке. |
| `desync` | - | Зондирование, диагностика сетевого пути, калибровка TTL, список рецептов и проверка секций десинхронизации пакетов. |
| `inspect` | - | Анализатор сетевого пути и подбора транспортных стратегий (`audit`, `protocols`, `watch`, `diff`, `ram-check`). |
| `fptn` | - | Декодирование токенов `fptn:` / `fptnb:` в JSON. |
| `version` | `-v`, `--version` | Вывод версии (`tachyon-core 0.7.7`) или JSON-флагов сборки (`--json`). |
| `help` | `-h`, `--help` | Вывод справки по командам. |

---

### `run`

Запускает движок с указанной конфигурацией. Перед открытием портов и интерфейсов выполняется полная валидация конфигурации; предупреждения об устаревших полях выводятся в `stderr` с префиксом `[WARN]`.

```bash
tachyon-core run -c /etc/tachyon-core/config.yaml -D /usr/share/tachyon-core
tachyon-core run -c /etc/tachyon-core/config.yaml --overlay /tmp/tachyon-runtime.yaml
tachyon-core -D /etc/tachyon-core -C /etc/tachyon-core/conf.d run
```

Особенности запуска:
- На Linux и Android процесс при старте автоматически поднимает мягкий лимит открытых файловых дескрипторов (`RLIMIT_NOFILE`) до `min(rlim_max, 65535)`.
- Параметры рантайма Tokio (число рабочих потоков и пул блокирующих задач) автоматически рассчитываются по аппаратному профилю (доступные CPU, cgroup-квоты, доступная ОЗУ). При одном рабочем потоке (`workers == 1`) используется однопоточный планировщик `current_thread`, при `workers > 1` используется `multi_thread`.
- На Unix-системах активна обработка `SIGHUP` (перезагрузка конфигурации), `SIGTERM` и `SIGINT` (корректное завершение).

---

### `check`

Проверяет один или несколько файлов конфигурации (а также `stdin` через `-c -`) на синтаксис YAML/JSON, схему `tachyon/v1` или Legacy JSON, ссылки между идентификаторами/тегами, разрешение `env://`/`file://`/`secret://` и разворачивание блоков `subscription` и `fptn`.

```bash
tachyon-core check -c /etc/tachyon-core/config.yaml
tachyon-core check -c /etc/tachyon-core/config.yaml --overlay /tmp/override.yaml
tachyon-core check -C /etc/tachyon-core/conf.d
cat config.yaml | tachyon-core check -c -
```

При успехе завершается с кодом `0` без вывода в `stdout`. При ошибке выводит диагностическое сообщение в `stderr` (для `tachyon/v1` YAML с указанием строки и столбца) и завершается с кодом `1`.

---

### `version`

Выводит строку идентификации и текущую версию движка (или JSON с профилем сборки и включёнными модулями при передаче `--json`):

```bash
tachyon-core version
# tachyon-core 0.7.7

tachyon-core version --json
# {"version":"0.7.7","edition":"full","server_inbounds":true,"router_inbounds":true,"clash_api":true,"inspect":true}
```

---

### `reload-plan`

Сравнивает текущую и кандидатскую конфигурации без запуска рантайма и выводит подробный план перезагрузки в JSON. Секции Control Plane (`meta`, `router`, `devices`, `policies`, `panel`, `telegram`, `desktop`, `x-*`) перед расчётом дайджеста отбрасываются, поэтому изменения только в Control Plane дают `mode: "noop"`.

```bash
tachyon-core reload-plan -c /etc/tachyon-core/config.yaml -n /tmp/config.new.yaml
```

| Флаг | Описание |
|---|---|
| `-c <old>`, `--config <old>` | Текущая активная конфигурация (обязательно). |
| `-n <new>`, `--new <new>` | Кандидатская конфигурация (обязательно). |
| `-h`, `--help` | Вывод справки по команде. |

Формат вывода (`stdout`):

```json
{
  "mode": "in_place",
  "in_place": true,
  "reasons": [],
  "changed_sections": ["outbounds", "route"],
  "direct_proxy_changed": false,
  "current_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "candidate_digest": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
  "changed": true
}
```

Поле `mode` принимает значения `noop`, `in_place` или `restart_required`. В `reasons` перечисляются секции Data Plane, требующие холодной перезагрузки (`inbounds`, `clash_api`, `cache_file`, `ntp`).

---

### `reload-preview`

Сравнивает текущую и кандидатскую конфигурации и сообщает в JSON, возможна ли горячая перезагрузка без остановки входящих слушателей (`in_place: true`) или потребуется пересоздание слушателей (`in_place: false`). В отличие от `reload-plan`, для кандидата поддерживаются `-c`, `-C` и `--overlay`.

```bash
tachyon-core reload-preview --current /etc/tachyon-core/config.yaml /tmp/config.new.yaml
tachyon-core reload-preview --current=/etc/tachyon-core/config.yaml -c /tmp/config.new.yaml --overlay /tmp/override.yaml
```

| Флаг / аргумент | Описание |
|---|---|
| `--current <file>`, `--current=<file>` | Обязательный путь к текущей активной конфигурации. |
| `<file>` или `-c`/`-C`/`--overlay` | Кандидатская конфигурация (поддерживается один позиционный путь либо стандартные флаги загрузки). |

Формат вывода (`stdout`):

```json
{
  "mode": "in_place",
  "changed": true,
  "in_place": true,
  "current_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "candidate_digest": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
}
```

`current_digest` и `candidate_digest` являются SHA-256 от скомпилированного представления Data Plane (64 hex-символа).

Условия для `in_place: true`:
- Не изменились секции `api` (`experimental.clash_api`), `state` (`experimental.cache_file`) и `system.ntp` (`ntp`).
- Не изменился состав и параметры `listeners` (`inbounds`), за тремя исключениями, поддерживаемыми на лету:
  1. добавление, изменение или удаление динамического слушателя с идентификатором `direct-proxy-in` (типы `mixed`, `socks`, `http`);
  2. изменение непустого списка `users` у слушателей `vless`, `trojan`, `vmess`, `hysteria2`, `tuic`, `anytls`;
  3. обновление TLS-сертификата/ключа (`certificate`, `certificate_path`, `key`, `key_path`) у слушателей с обычным TLS (без REALITY).

Изменения в `upstreams` (`outbounds` и `endpoints`), `routing` (`route`), `dns`, `sources`, `log.level` и `log.disabled` применяются в режиме `in_place`.

---

### `generate`

Генерирует ключевые пары и самоподписанные сертификаты с использованием криптографического ГСЧ ОС (`OsRng`).

```bash
tachyon-core generate <подкоманда> [параметры]
```

| Подкоманда | Аргументы / флаги | Формат вывода |
|---|---|---|
| `reality-keypair` | - | Пара ключей X25519 в URL-safe Base64 без padding (`PrivateKey:` и `PublicKey:`). |
| `tls-keypair` | `[server_name]` (по умолчанию `localhost`), `-m`/`--months <N>` (по умолчанию `12`) | Приватный ключ и самоподписанный сертификат X.509 в формате PEM. |
| `wg-keypair` | - | Пара ключей Curve25519 (с clamping) для WireGuard/AmneziaWG в стандартном Base64 (`PrivateKey:` и `PublicKey:`). |

Примеры:

```bash
tachyon-core generate reality-keypair
tachyon-core generate tls-keypair example.com --months 24
tachyon-core generate wg-keypair
```

---

### `rule-set`

Инструменты для работы с наборами правил в текстовом (`.json`), двоичном sing-box (`.srs`), AdBlock/hosts и zero-copy mmap-формате `tachyon-core` (`.trs` / TSRS). Подробнее о форматах см. [Форматы наборов правил](../03-protocols-and-formats/ruleset-formats.md).

Во всех подкомандах вместо пути к файлу можно передать `-` или `stdin` для чтения из стандартного ввода.

| Подкоманда | Синтаксис | Описание |
|---|---|---|
| `compile` | `rule-set compile [флаги] <source-path>` | Компилирует JSON (или перекодирует `.srs`, а также списки AdBlock/hosts при `-f trs`/`-f adblock` или `-o *.trs`) в `.srs` либо `.trs`. |
| `decompile` | `rule-set decompile [флаги] <binary-path>` | Декомпилирует `.srs` или `.trs` в отформатированный JSON (одноэлементные списки сворачиваются в скаляры). |
| `match` | `rule-set match [флаги] <rule-set-path> [target]` | Проверяет совпадение домена или IP-адреса с правилами в JSON, `.srs` или `.trs`. |
| `convert-adblock` (`convert`) | `rule-set convert-adblock <input...> [флаги]` | Конвертирует один или несколько списков AdGuard/AdBlock/hosts в `.trs` (или в 4 уровневых `.trs`-файла через `--split-tiers`). |

Флаги подкоманд `rule-set`:

| Флаг | Подкоманды | Описание |
|---|---|---|
| `-o <path>`, `--output <path>` | `compile`, `decompile`, `convert-adblock` | Путь к выходному файлу. По умолчанию для `compile` заменяет `.json`/`.srs` на `.srs` (или `.trs`), для `decompile` заменяет `.srs`/`.trs`/`.tsr` на `.json`, для `convert-adblock` заменяет `.txt`/`.hosts`/`.adblock`/`.json` на `.trs`. |
| `-f <fmt>`, `--format <fmt>` | `compile` | Целевой формат компиляции: `trs` / `tsr` (zero-copy `mmap`), `adblock` / `hosts` (принудительный разбор списка в `.trs`) или `srs` (по умолчанию). Формат `.trs` также выбирается автоматически, если `-o` оканчивается на `.trs` или `.tsr`. |
| `--split-tiers <dir>` | `convert-adblock` | Записывает до 4 раздельных наборов в указанный каталог: `adguard-allow-important.trs`, `adguard-block-important.trs`, `adguard-allow.trs`, `adguard-block.trs`. |
| `-d <domain>`, `--domain <domain>` | `match` | Проверяемое доменное имя (сравнение без учёта регистра). |
| `-i <ip>`, `--ip <ip>` | `match` | Проверяемый IPv4- или IPv6-адрес. |

Примеры:

```bash
# Компиляция в zero-copy .trs из .json или существующего .srs
tachyon-core rule-set compile -f trs -o /tmp/geo.trs rules.json
tachyon-core rule-set compile -o /tmp/geo.trs geosite.srs

# Компиляция в стандартный .srs
tachyon-core rule-set compile -o rules.srs rules.json

# Конвертация AdBlock/hosts в .trs (один файл или 4 уровня приоритета)
tachyon-core rule-set convert-adblock filters.txt -o /tmp/adguard.trs
tachyon-core rule-set convert-adblock filters.txt --split-tiers /tmp/adguard-tiers

# Декомпиляция .trs или .srs обратно в JSON
tachyon-core rule-set decompile -o rules.json /tmp/geo.trs

# Проверка домена или IP (аргумент может быть позиционным или через -d / -i)
tachyon-core rule-set match /tmp/geo.trs example.com
tachyon-core rule-set match --ip 192.168.1.10 rules.srs
```

Для `.trs`-файлов `rule-set match` открывает файл через zero-copy `mmap` и выводит `[0] match` либо `no match`. Для JSON и `.srs` выводятся индексы всех сработавших правил (`[0] match`, `[3] match`, ...).

---

### `subscription` (псевдоним `sub`)

Загрузка подписок с адаптивным подбором `User-Agent`, разбор поддерживаемых форматов (URI-списки, Base64, Xray JSON, sing-box JSON, Clash YAML, SIP008, FPTN), расшифровка защищённых ссылок, тестирование узлов и инспекция HWID устройства.

#### `subscription fetch`

```bash
tachyon-core subscription fetch <url> [флаги]
```

| Флаг | Описание |
|---|---|
| `--ua <ua>`, `--user-agent <ua>` | Принудительный заголовок `User-Agent` (отключает автоматический перебор профилей). |
| `--hwid [id]`, `--hwid=<id\|true\|false>` | Включить отправку HWID-заголовков (включено по умолчанию) или задать явный идентификатор. |
| `--no-hwid` | Отключить отправку HWID-заголовков. |
| `-k`, `--insecure` | Пропустить проверку TLS-сертификата сервера подписки. |
| `-x <url>`, `--proxy <url>` | Выполнить HTTP-запрос через указанный прокси (например, `socks5://127.0.0.1:2080`). |
| `-H "Key: Value"`, `--header "Key: Value"` | Добавить произвольный HTTP-заголовок (можно повторять). |
| `-f <fmt>`, `--format <fmt>` | Формат вывода: `outbounds` (по умолчанию: JSON-массив аутбаундов), `links` (URI по строкам), `raw` (исходное тело ответа), `full` / `json` (полный объект с `user_agent`, `user_info`, `metadata`, `primary_tags`, `raw_body`, `outbounds`). |
| `-o <file>`, `--output <file>` | Записать результат в файл вместо `stdout`. |

#### `subscription parse`

Разбирает подписку из файла, `stdin` (`-`) или непосредственно переданного URI.

```bash
tachyon-core subscription parse [<file>|-|<uri>] [флаги]
```

| Флаг | Описание |
|---|---|
| `-c <file>`, `--config <file>` | Альтернативный способ указать входной файл. |
| `--headers <file>` | Файл с сохранёнными HTTP-заголовками ответа (по одной паре `Key: Value` на строку; используется в том числе для синтеза WireGuard-профилей из заголовков). |
| `-H "Key: Value"`, `--header "Key: Value"` | Передать отдельный HTTP-заголовок ответа. |
| `--hwid <id>` | Явный HWID для расшифровки содержимого. |
| `-f <fmt>`, `--format <fmt>` | Формат вывода: `outbounds` (по умолчанию), `links`, `full` / `json`, `raw` / `url` (выводит только расшифрованное/развёрнутое содержимое). |
| `-o <file>`, `--output <file>` | Записать результат в файл вместо `stdout`. |

#### `subscription decrypt`

Расшифровывает зашифрованную ссылку или тело ответа подписки и выводит результат в `stdout`.

```bash
tachyon-core subscription decrypt [<link>|<file>|-] [--hwid <id>] [--url <source-url>] [--tag <encrypt-tag>]
```

| Флаг | Описание |
|---|---|
| `--hwid <id>` | Кандидат ключа HWID для расшифровки. |
| `--url <url>` | Исходный URL подписки (используется для расшифровки тела ответа). |
| `--tag <tag>`, `--encrypt-tag <tag>` | Тег шифрования из заголовков ответа сервера подписки. |

#### `subscription benchmark` (псевдонимы `profile`, `bench`)

Тестирует узлы подписки на реальном трафике с замером задержки и скорости загрузки и выводит таблицу или JSON-отчёт:

```bash
tachyon-core subscription benchmark [<url>|<file>|-] [флаги]
```

Также принимает флаги загрузки удалённой подписки (`--ua`, `--hwid`, `--no-hwid`, `-k`/`--insecure`, `-x`/`--proxy`, `-H`/`--header`, `-c`/`--config`).

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--url <probe>` | `https://www.gstatic.com/generate_204` | Целевой URL для замера задержки. |
| `--rounds <n>` | Внутренний профиль | Число раундов замера задержки на узел. |
| `--timeout <ms>` | Внутренний профиль | Таймаут одной пробы в миллисекундах. |
| `--concurrency <n>` | Внутренний профиль | Максимум одновременно тестируемых узлов. |
| `--download-url <url>` | - | URL тестового файла для замера скорости скачивания. |
| `--download-bytes <n>` | - | Лимит байт при тесте скорости скачивания. |
| `--top <n>` | - | Ограничить вывод первыми `N` узлами. |
| `--filter <s>` | - | Фильтр узлов по имени. |
| `-f`, `--format <table\|json>` | `table` | Формат отчёта (`table` или `json`). |
| `-o <file>`, `--output <file>` | `stdout` | Сохранить отчёт в файл. |

#### `subscription hwid`

Выводит JSON-объект с автоматически определёнными заголовками идентификации устройства:

```bash
tachyon-core subscription hwid
```

```json
{
  "X-HWID": "a1b2-c3d4-e5f6-7890",
  "X-Device-OS": "OpenWrt",
  "X-Ver-OS": "24.10.0",
  "X-Device-Model": "Xiaomi Mi Router AX3000T"
}
```

---

### `probe-tls`

Диагностическая проверка TCP + TLS-рукопожатия (с заданным uTLS-профилем) и опционального HTTP GET-запроса; на роутере может выходить напрямую через WAN с помощью `--routing-mark` / `--bind-interface` без петли через TUN/TProxy:

```bash
tachyon-core probe-tls <host[:port]> [опции]
```

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--ip <addr>` | Разрешение по DNS | Явный целевой IP-адрес. |
| `--sni <sni>` | `<host>` | Значение SNI в ClientHello. |
| `-p`, `--port <port>` | `443` (или из `host:port`) | Целевой TCP-порт. |
| `--fingerprint <fp>`, `--fp <fp>` | `chrome` | uTLS-профиль (`chrome`, `firefox`, `safari`, `none` и др.). |
| `--alpn <list>` | - | Список ALPN через запятую (например, `h2,http/1.1`). |
| `--min-version <1.2\|1.3>` | - | Минимальная версия TLS. |
| `--max-version <1.2\|1.3>` | - | Максимальная версия TLS. |
| `--timeout-ms <ms>` | `5000` | Таймаут операции в миллисекундах. |
| `--http-get <path>` | - | Выполнить HTTP GET по указанному пути после TLS-рукопожатия. |
| `--routing-mark <mark>` | - | Метка маршрутизации Linux (`SO_MARK`, dec или `0x...`). |
| `--bind-interface <iface>` | - | Привязать сокет к исходящему интерфейсу (`SO_BINDTODEVICE`). |
| `-f`, `--format <text\|json>` | `text` | Формат вывода результата. |

---

### `desync`

CLI для диагностики сетевого пути и тестирования параметров адаптивной десинхронизации пакетов.

```bash
tachyon-core desync <подкоманда> [опции]
```

| Подкоманда | Назначение |
|---|---|
| `probe <host[:port]>` | Проверка TCP/TLS/QUIC десинхронизации для цели (`--ip`, `-p`/`--port`, `--sweep`, `--max-recipes`, `--recipe <id>`, `--192k`, `--verify-bytes <n>`, `--pq-hello`, `--tls12`, `--quic`, `--path`, `--method`, `--timeout-ms`). |
| `diagnose <host[:port]>` | Диагностика фильтрации пути, доступности TLS/QUIC и границы TTL. |
| `ttl <host[:port]>` | Калибровка рабочего диапазона хопов TTL (`--binary` для бинарного поиска). |
| `recipes` | Вывод списка встроенных адаптивных рецептов десинхронизации. |
| `check -c <config>` | Проверка конфигурации и сводка настроенных исходящих подключений с `desync`. |

Общие флаги `desync`: `-c`/`--config <path>`, `-C`/`--config-directory <dir>`, `--overlay <path>`, `--outbound <tag>`, `--routing-mark <mark>`, `--bind-interface <iface>`, `-f`/`--format <text|json>`.

---

### `inspect`

Встроенный анализатор сетевого пути, подборщик параметров десинхронизации и инструмент проверки пригодности транспортных протоколов (при сборке с Cargo-фичей `inspect`, включённой в стандартных релизах).

```bash
tachyon-core inspect <подкоманда> [опции]
```

| Подкоманда | Назначение |
|---|---|
| `audit [TARGETS...] [OPTIONS]` | Проверка списка доменов/наборов правил (`--trs`, `--srs`, `--list`, `--port`, `--limit`, `--all`, `--concurrency`, `--routing-mark`, `--iface`, `--ipv4-only`/`--ipv6-only`, `--no-quic`, `--brute`, `--max-attempts`, `--confirm-runs`, `--pace-ms`, `--verify-kb`, `--probe-protocols`/`--no-proto-probe`, `--show-ok`, `--format yaml\|json`, `--out FILE`, `--min-ram-mb MB`). |
| `protocols [OPTIONS]` | Активная матрица пригодности протоколов и вероятности доставки (`--routing-mark`, `--iface`, `--ipv4-only`/`--ipv6-only`, `--format yaml\|json`, `--out FILE`, `--min-ram-mb MB`). |
| `watch [OPTIONS]` | Наблюдение аномалий трафика на интерфейсе (`--iface DEV`, `--trs FILE`, `--srs FILE`, `--list FILE`, `--duration SECS`, `--max-events N`, `--pcap FILE`, `--format yaml\|json`, `--out FILE`). |
| `diff <BEFORE.yaml> <AFTER.yaml>` | Сравнение двух отчётов `inspect`. |
| `ram-check [--min-ram-mb 20]` | Проверка доступного объёма свободной ОЗУ Linux (`MemAvailable`). |

---

### `fptn`

Декодирует токен доступа `fptn:` (Base64) или `fptnb:` (Brotli + Base64) в структурированный JSON.

```bash
tachyon-core fptn decode "fptn:..."
```

---

## Коды возврата

| Код | Значение |
|---|---|
| `0` | Успешное выполнение команды или корректное завершение `run` по `SIGTERM` / `SIGINT`. |
| `1` | Ошибка аргументов CLI, невозможность сменить каталог (`-D`), ошибка валидации конфигурации (`check`/`run`), ошибка запуска слушателей или неуспешный откат после критического сбоя перезагрузки. |
| `2` | Ошибка разбора аргументов `inspect` (или вызов `inspect` в сборке без фичи `inspect`). |
| `3` | Срабатывание защиты по памяти `--min-ram-mb` в `inspect`. |

---

## Переменные окружения

Движок автоматически адаптирует размеры буферов, окон и пулов под аппаратный профиль системы (см. [Адаптация к памяти и оборудованию](../01-architecture/memory-and-hardware.md)). При необходимости параметры переопределяются следующими переменными окружения:

### Рантайм, память и планировщик

| Переменная | Допустимые значения | По умолчанию | Назначение |
|---|---|---|---|
| `TACHYON_WORKERS` | Целое число `>= 1` | Авто (`min(allowed_cpus, cgroup_quota, total_ram_mb / 48)`) | Число рабочих потоков Tokio. Значение `1` включает однопоточный `current_thread` рантайм. Во встроенном C ABI на iOS без этой переменной число потоков ограничено `2`. |
| `TACHYON_RAM_MB` | Целое число `16..=1048576` | Авто (`/proc/meminfo`, cgroup, `sysctl`, `GlobalMemoryStatusEx`) | Принудительно задаёт объём ОЗУ устройства в MiB для расчёта профилей буферов и лимитов. |
| `TACHYON_MEMLIMIT_MB` | Число (MiB) или строка с суффиксом (`64MB`, `70MiB`, `1GiB`, байты, `off`) | Не задано | Лимит RSS процесса для подсистемы контроля давления памяти (имеет приоритет над `GOMEMLIMIT`). |
| `GOMEMLIMIT` | Аналогично `TACHYON_MEMLIMIT_MB` (голые числа считаются в байтах) | Не задано | Поддерживается для совместимости со сценариями инициализации OpenWrt и контейнерами. |
| `TACHYON_LINK_MBPS` | Целое число `1..=100000` | Авто (`/sys/class/net/*/speed`, `ethtool`, иначе `1000`) | Скорость сетевого канала в Mbit/s для расчёта BDP и размеров окон H2/QUIC. |
| `TACHYON_RTT_MS` | Целое число `1..=1000` | `20` (при канале `< 1 Gbit/s`) или `2` (при `>= 1 Gbit/s`) | Расчётный RTT в миллисекундах для формулы BDP. |

### Буферы, транспорт и криптография

| Переменная | Допустимые значения | По умолчанию | Назначение |
|---|---|---|---|
| `TACHYON_RELAY_BUF` | Целое число `4096..=1048576` (байт) | `65536` при ОЗУ `< 96 MiB`, иначе `122880` (120 KiB) | Размер буфера копирования при ретрансляции потоков. |
| `TACHYON_RELAY_QUANTUM_KIB` | Целое число `>= 0` (KiB) | `4 * relay_buf` (buffered) / `4096` (Linux `splice`) | Объём данных на одно направление до передачи управления противоположному направлению. Значение `0` отключает принудительную уступку. |
| `TACHYON_SMOL_TCP_BUF` | Целое число `64..=4096` (KiB, округляется до степени двойки) | Авто `64..=256 KiB` по объёму ОЗУ | Размер TCP-буфера (объявляемого окна) userspace-стека `smoltcp` для TUN/WireGuard. |
| `TACHYON_VMESS_BATCH` | Целое число `>= 4096` (байт) | `min(relay_buf_size, 262144)` | Размер пакета записи кадра VMess (также задаёт размер одного сообщения при передаче поверх gRPC). |
| `TACHYON_AF_ALG` | `0`/`off`, `1`/`on`/`force` | Автокалибровка | Управление ядерным криптоинтерфейсом Linux `AF_ALG` для AES-GCM и ChaCha20-Poly1305. При наличии аппаратных SIMD (`AES-NI`/`ARMv8` для AES-GCM, `AVX2`/`NEON` для ChaCha) автокалибровка выбирает userspace-реализацию; `1`/`on`/`force` принудительно включает `AF_ALG`. |
| `TACHYON_CRYPTO_CACHE` | `on`, `mock`/`readonly`/`ro`, `off`/`0`/`false`/`no` | `on` | Управление кэшем криптопрофиля (`/tmp/tachyon-core/crypto_profile.json`): `mock`/`ro` читает готовый кэш без записи новых замеров, `off` отключает чтение и запись кэша. |
| `TACHYON_TCP_CONGESTION` | Имя алгоритма Linux (`bbr`, `cubic`, ...) | Системный по умолчанию | Устанавливает сокетную опцию `TCP_CONGESTION` на исходящие TCP-соединения (только Linux). |
| `TACHYON_WG_USERSPACE` | Любое значение (присутствие переменной) | Не задано | Принудительно использует userspace-стек WireGuard вместо ядерного пути. |

### Наборы правил, TUN, подписки и диагностика

| Переменная | Допустимые значения | По умолчанию | Назначение |
|---|---|---|---|
| `TACHYON_RULESET_SOFT_START` | `0` / `false` / `no` (выкл.), любое иное (вкл.) | Включено (`1`) | Мягкий старт удалённых наборов правил: при недоступности сети на старте движок не завершается с ошибкой, а запускается с пустым набором и догружает его в фоне. |
| `TACHYON_TUN_FD` | Целое число `>= 0` | Не задано | Резервный способ передать готовый файловый дескриптор TUN-интерфейса (Linux, Android, macOS, iOS), если поле `fd` не задано в конфигурации слушателя `tun`. |
| `TACHYON_HWID` | Произвольная непустая строка | Авто (из MAC и модели устройства) | Переопределяет значение заголовка `X-HWID` при загрузке подписок. |
| `TACHYON_DEVICE_MODEL` | Произвольная непустая строка | Авто (`/tmp/sysinfo/model`, device-tree, DMI) | Переопределяет значение заголовка `X-Device-Model`. |
| `TACHYON_SUBSCRIPTION_HWID` | Произвольная непустая строка | Не задано | Дополнительный ключ-кандидат HWID при расшифровке зашифрованных подписок. |
| `TACHYON_ALLOCSTAT` | Любое значение (присутствие переменной) | Не задано | Включает ежесекундный дамп статистики кучи в `/tmp/tachyon-allocstat.txt`. Работает только в диагностических сборках с Cargo-фичей `allocstat` (в релизных бинарниках не скомпилировано). |

---

## Обработка сигналов ОС

На Unix-платформах (Linux, OpenWrt, macOS) команда `run` устанавливает обработчики сигналов:

| Сигнал | Поведение |
|---|---|
| `SIGHUP` | Горячая перезагрузка конфигурации без остановки процесса. |
| `SIGTERM` | Корректное завершение работы (`graceful shutdown`). |
| `SIGINT` | Корректное завершение работы (аналогично `SIGTERM` и `Ctrl+C` на Windows). |

### Алгоритм перезагрузки по `SIGHUP`

1. Движок повторно читает конфигурацию из тех же путей `-c`/`-C`/`--overlay`, с которыми был запущен.
2. Выполняется полная проверка схемы и компиляция в runtime IR. При ошибке чтения, разбора или валидации текущая работающая конфигурация не затрагивается, ошибка пишется в лог.
3. Проверяется возможность обновления на месте (`can_reload_in_place`):
   - **Обновление без простоя (`in_place`)**: заранее собираются и валидируются новый маршрутизатор, DNS-сервис, эндпоинты и удалённые наборы правил; при успехе состояние атомарно подменяется, активные TCP/UDP-соединения не обрываются, кэши DNS и FakeIP мигрируют в новый экземпляр.
   - **Перезапуск слушателей (cold reload)**: если изменились `listeners` (`inbounds`), `api` (`experimental.clash_api`), `state` (`experimental.cache_file`) или `system.ntp` (`ntp`), выполняется полное ожидание освобождения всех TCP/UDP/QUIC-сокетов (`shutdown_wait`), затем запускается новая конфигурация. При ошибке старта новой конфигурации движок автоматически откатывается к предыдущей рабочей конфигурации. Если не удалось поднять ни новую, ни прежнюю конфигурацию, процесс завершается с кодом `1`, чтобы сервис-менеджер (`procd`/`systemd`) перезапустил службу.

### Алгоритм корректного завершения (`SIGTERM` / `SIGINT`)

1. Отменяются фоновые задачи слушателей, зондов и эндпоинтов; QUIC-эндпоинтам отправляется кадр закрытия.
2. Сбрасываются на диск накопленные счётчики устройств и грязные бакеты `cache.db`, освобождается lock-файл кэша.
3. Движок дожидается фактического закрытия всех UDP- и QUIC-сокетов (с периодическими предупреждениями watchdog каждые 20 с, если какой-либо сокет удерживается).
4. Рантайм Tokio завершается с таймаутом 250 мс для блокирующих потоков, чтобы процесс не задерживал перезапуск службы.

---

## Логирование

> **Важно:** переменная окружения `RUST_LOG` в `tachyon-core` **не используется** и никак не влияет на вывод. В движке не применяется фильтрация логов через `env_logger` или `tracing_subscriber`.

Все параметры логирования задаются исключительно в секции `log` конфигурации (см. [Обзор схемы конфигурации](../02-config/schema-overview.md)):

```yaml
schema: tachyon/v1
log:
  disabled: false
  level: info
  output: /tmp/tachyon-core/tachyon-core.log
  timestamp: true
```

| Поле `log` | Значения | По умолчанию | Описание |
|---|---|---|---|
| `disabled` | `true` / `false` | `false` | Полностью отключает запись логов (уровень можно включить повторно через `PATCH /configs` или перезагрузку). |
| `level` | `trace`, `debug`, `info`, `warn` (или `warning`), `error` (или `fatal`) | `info` | Минимальный уровень важности записываемых сообщений. |
| `output` | `""`, `stderr`, `stdout` или путь к файлу | `stderr` | Назначение вывода. При указании пути к файлу консольный вывод отключается. На роутерах OpenWrt стандартный путь: `/tmp/tachyon-core/tachyon-core.log` (в `tmpfs`). |
| `timestamp` | `true` / `false` | `false` | Добавляет локальную метку времени `YYYY-MM-DD HH:MM:SS` перед уровнем сообщения. |

Особенности подсистемы логирования:
- **Защита от переполнения диска/tmpfs**: при записи в файл ведётся учёт размера; при превышении `2 MiB` файл автоматически усекается до `0` байт и запись продолжается с начала.
- **Кольцевой буфер в памяти**: последние записи (`256` при ОЗУ `<= 64 MiB`, `512` при `65-256 MiB`, `1024` при `> 256 MiB`) хранятся в памяти и доступны через потоковый эндпоинт `GET /logs` (HTTP chunked / WebSocket) и через `GET /tachyon/logs/recent`.
- **Изменение уровня без перезапуска**: уровень `log.level` можно изменить на лету через `PATCH /configs` (включая временное повышение уровня с автоматическим откатом по `ttl_sec` от 5 до 300 секунд) либо через `SIGHUP` / `PUT /configs`. Смена `log.output` требует перезапуска процесса.
