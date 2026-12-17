# Нативный формат YAML (`tachyon/v1`) и профили Clash / Mihomo

> **Язык:** **Русский** · [English](../en/02-config/tachyon-v1-yaml.md)

Начиная с версии `v0.7.2`, `tachyon-core` (`v0.7.7`) наряду с классическим JSON поддерживает собственный декларативный формат конфигурации **Tachyon Config v1** (`schema: tachyon/v1`) в YAML или JSON, а также прямой запуск YAML-профилей **Clash / Mihomo** без ручной конвертации.

---

## Содержание

- [Автоопределение формата](#автоопределение-формата)
- [Структура верхнего уровня (Data Plane и Control Plane)](#структура-верхнего-уровня-data-plane-и-control-plane)
- [Ссылки на секреты и маскирование](#ссылки-на-секреты-и-маскирование)
- [Переиспользуемые профили (`profiles`) и `use`](#переиспользуемые-профили-profiles-и-use)
- [Справочник секций `tachyon/v1`](#справочник-секций-tachyonv1)
  - [`log`, `api` и `state`](#log-api-и-state)
  - [`sources` (подписки)](#sources-подписки)
  - [`listeners` (входящие подключения)](#listeners-входящие-подключения)
  - [`upstreams` (исходящие узлы, группы и эндпоинты)](#upstreams-исходящие-узлы-группы-и-эндпоинты)
  - [`dns`](#dns)
  - [`routing`, наборы правил и компактный DSL](#routing-наборы-правил-и-компактный-dsl)
  - [`system`](#system)
- [Наложение оверлеев (`--overlay`) и стандартный ввод (`-c -`)](#наложение-оверлеев---overlay-и-стандартный-ввод--c--)
- [Прямой запуск профилей Clash / Mihomo YAML](#прямой-запуск-профилей-clash--mihomo-yaml)
- [Команды CLI для работы с `tachyon/v1`](#команды-cli-для-работы-с-tachyonv1)

---

## Автоопределение формата

При запуске (`run`) и проверке (`check`) ядро автоматически определяет формат входного документа:

1. **Legacy JSON**: если документ начинается с `{`, не содержит `"schema": "tachyon/v1"` и содержит классические ключи (`inbounds`, `outbounds`, `route`, `experimental`, `endpoints`).
2. **Clash / Mihomo YAML**: если YAML-документ содержит корневые маркеры Clash/Mihomo (`proxies:`, `proxy-groups:`, `proxy-providers:`, `rule-providers:`, `mixed-port:`, `socks-port:`, `redir-port:`, `tproxy-port:`).
3. **Tachyon Config v1 (`tachyon/v1`)**: YAML-документ или JSON-объект с `"schema": "tachyon/v1"` (либо нативными ключами `listeners`, `upstreams`, `routing`, `api`, `state`, `profiles`, `sources`, `system` без legacy-ключей).

Ошибки синтаксиса и неизвестных секций в `tachyon/v1` выводятся с точным указанием номера строки и столбца (`line L:C`) и подсказкой ближайшего допустимого ключа.

---

## Структура верхнего уровня (Data Plane и Control Plane)

Формат `tachyon/v1` позволяет хранить настройки самого сетевого ядра и пользовательских оболочек в одном файле YAML без дублирования. Все корневые ключи делятся на две группы:

### Секции Data Plane (обрабатываются ядром)

| Ключ | Назначение | Эквивалент в Legacy JSON |
|---|---|---|
| `schema` | Идентификатор схемы (строго `"tachyon/v1"`). | - |
| `log` | Параметры журналирования (`disabled`, `level`, `output`, `timestamp`). | `log` |
| `api` | Настройки REST / WebSocket контроллера (Clash API и `/tachyon/*`). | `experimental.clash_api` |
| `state` | Постоянное хранилище кэша (`cache.db`). | `experimental.cache_file` |
| `profiles` | Переиспользуемые шаблоны параметров (`tls`, `transport`, `mux`, `dial`, `desync`, `listener`). | - |
| `sources` | Удалённые и локальные источники подписок. | `subscriptions` |
| `listeners` | Входящие слушатели и перехватчики трафика. | `inbounds` |
| `upstreams` | Единый список исходящих прокси, групп балансировки, цепочек и туннельных эндпоинтов. | `outbounds` + `endpoints` |
| `dns` | Конфигурация Smart DNS, FakeIP, `hosts` и правил разрешения имён. | `dns` |
| `routing` | Наборы правил (`rulesets`) и правила маршрутизации (`rules`, `default`). | `route` |
| `system` | Системные настройки (`ntp`, `http_clients`). | `ntp`, `http_clients` |

### Секции Control Plane (сохраняются в файле, не влияют на Data Plane)

Ключи `meta`, `router`, `devices`, `policies`, `panel`, `telegram`, `desktop`, а также любые пользовательские секции с префиксом `x-` (например, `x-notes`) проходят валидацию верхнего уровня, но **исключаются** перед расчётом дайджеста Data Plane и при определении возможности горячей перезагрузки без разрыва соединений (`in-place`). Пользовательские комментарии в YAML сохраняются при хранении файла.

---

## Ссылки на секреты и маскирование

Любое строковое значение в документе `tachyon/v1` может ссылаться на внешний секрет вместо хранения открытого текста в конфиге:

| Схема ссылки | Источник значения | Примечание |
|---|---|---|
| `env://VAR_NAME` | Переменная окружения `VAR_NAME` | При отсутствии переменной проверка/запуск завершается ошибкой с указанием пути и строки. |
| `file:///path/to/file` | Содержимое файла на диске | Конечные символы `\r` и `\n` автоматически обрезаются. |
| `secret://name` | `$TACHYON_SECRET_<NAME>` или `/etc/tachyon/secrets/<name>` | В имени переменной окружения дефисы `-` и точки `.` заменяются на `_`, буквы приводятся к верхнему регистру. Например, `secret://api-token` ищет `$TACHYON_SECRET_API_TOKEN`, а при отсутствии - файл `/etc/tachyon/secrets/api-token`. |

Для безопасного вывода конфигурации в коде и диагностике (через функцию `redact_config_value` в крейте `core-config`) чувствительные поля (`secret`, `password`, `uuid`, `private_key`, `token`, `auth`, `psk`, `short_id`, `admin_pass_hash`, `admin_pass_salt`, `session_secret`, `bot_token`, `api_key`, `access_key`, `secret_key`, `credentials`, `pre_shared_key`, `obfuscator_key`, `header_protection_key`) автоматически заменяются на `***REDACTED***`.

---

## Переиспользуемые профили (`profiles`) и `use`

Секция `profiles` определяет именованные шаблоны по категориям:
- `profiles.tls.<name>` - параметры TLS / uTLS / REALITY (подключается в `listeners[].tls.use`, `upstreams[].tls.use`, `dns.servers[].tls.use`).
- `profiles.transport.<name>` - параметры транспорта (`ws`, `grpc`, `http`, `httpupgrade`, `xhttp`, `quic`), подключается через `transport.use`.
- `profiles.mux.<name>` - параметры мультиплексирования (`h2mux`, `smux`, `yamux`), подключается через `upstreams[].mux.use`.
- `profiles.dial.<name>` - параметры диалера (`connect_timeout`, `bind_interface`, `routing_mark`, `tcp_fast_open`, `domain_resolver` и др.), подключается через `dial: <name>` или `dial: { use: <name>, ... }`.
- `profiles.desync.<name>` - параметры десинхронизации, подключается через `desync: <name>` или `desync: { use: <name>, ... }`. Поддерживаются краткие алиасы: `mode: "tls_record"`, `mode: "tls_fragment"` / `"tcp_fragment"`, `split` / `length` (соответствуют `tls_fragment_size`), `delay` (соответствует `tls_fragment_fallback_delay`) и любые поля фрагментации/подмены.
- `profiles.listener.<name>` - общие параметры слушателя, подключается через `listeners[].use`.

При наложении профиля локальные поля объекта выполняют глубокое слияние поверх полей профиля и имеют приоритет.

---

## Справочник секций `tachyon/v1`

### `log`, `api` и `state`

Секция `log` идентична legacy JSON (`disabled`, `level`, `output`, `timestamp`).

Поля секции `api`:

| Поле `tachyon/v1` | Алиас | Назначение |
|---|---|---|
| `listen` | `external_controller` | Адрес и порт контроллера, например `127.0.0.1:9090`. |
| `secret` | - | Токен авторизации `Bearer` (поддерживает `env://`, `file://`, `secret://`). |
| `ui` | `external_ui` | Каталог или встроенная веб-панель. |
| `ui_url` | `external_ui_download_url` | URL для загрузки веб-панели. |
| `ui_via` | `external_ui_download_detour` | Тег апстрима для загрузки веб-панели. |
| `default_mode` | - | Режим маршрутизации по умолчанию (`rule`, `global`, `direct`). |
| `cors_origins` | `access_control_allow_origin` | Разрешённые CORS-источники. |
| `cors_private` | `access_control_allow_private_network` | Заголовок `Access-Control-Allow-Private-Network`. |
| `compat_clash` | - | Информационный флаг совместимости с Clash REST API. |

Поля секции `state` (по умолчанию `enabled: true`, если секция задана):

| Поле | Тип | Назначение |
|---|---|---|
| `enabled` | `boolean` | Включение/отключение `cache.db`. |
| `path` | `string` | Путь к файлу состояния (на OpenWrt рекомендуется `/tmp/tachyon-core/cache.db` в `tmpfs`). |
| `cache_id` | `string` | Идентификатор изоляции записей в базе. |
| `rdrc_timeout` | `string` | Время жизни кэша RDRC. |
| `persist` | `array<string>` | Удобный список сохраняемых категорий: `"fakeip"`, `"dns"`, `"rdrc"`, `"selectors"`. Также принимаются прямые флаги `store_fakeip`, `store_dns`, `store_rdrc`. |
| `buffer_size` | `integer` | Размер буфера записи кэша. |
| `flush_interval` | `string` | Интервал сброса буфера на диск/флеш для снижения износа памяти. |

### `sources` (подписки)

Каждый элемент массива `sources` описывает источник подписки:
- `id` (алиас `tag`) - уникальный идентификатор источника;
- `url` - адрес загрузки или локальный путь;
- `refresh` (алиас `interval`) - интервал обновления;
- `include` / `exclude` - строка-фильтр или массив строк (элементы массива автоматически объединяются через `|`);
- `group` - по умолчанию `true` (создаёт группу из загруженных узлов).

В `upstreams[].members` на узлы из подписки можно ссылаться как `source:<id>` (либо напрямую по `<id>`).

### `listeners` (входящие подключения)

Каждый элемент массива `listeners` поддерживает все параметры соответствующего [инбаунда](inbounds/README.md), а также шорткаты `tachyon/v1`:
- `id` - преобразуется в `tag`.
- `listen: "addr:port"` или отдельное поле `port` - автоматически разделяется на `listen` и `listen_port` (поддерживаются IPv6-адреса вида `[::]:7893` или `:7893`).
- `sniff: true` - автоматически добавляет правило `{ "inbound": "<id>", "action": "sniff" }` в начало правил маршрутизации (если глобальное правило `sniff` ещё не задано).
- `tls`: поле `enabled` выставляется в `true` по умолчанию; доступны краткие ключи `sni` (`server_name`), `cert` (`certificate_path`), `key` (`key_path`), `fingerprint` (автоматически включает `utls.enabled: true`), `use` (ссылка на `profiles.tls`), а также `reality` (автоматически выставляет `reality.enabled: true`).
- `transport.use` - подключение профиля из `profiles.transport`.

### `upstreams` (исходящие узлы, группы и эндпоинты)

В `tachyon/v1` все исходящие прокси, балансировщики, цепочки и туннельные эндпоинты (`wireguard`/`awg`, `tailscale`, `openvpn-client`, `openconnect` с параметрами системного туннеля) описываются в едином списке `upstreams`:

- **Прямой импорт по URI**: если `type` не задан (или `type: uri`), можно указать `uri: "vless://..."` (или другую поддерживаемую ссылку) - поля узла извлекаются из ссылки, а остальные ключи YAML дополняют или переопределяют их.
- **Шорткаты полей**:
  - `id` → `tag`;
  - `via` → `detour`;
  - `port` → `server_port`;
  - `server: "host:port"` (включая `[ipv6]:port`) → разделяется на `server` и `server_port`;
  - `flow: vision` → `flow: xtls-rprx-vision`;
  - `members` → `outbounds` (префикс `source:<id>` разворачивается в `<id>`);
  - `probe: { url, interval, tolerance, ... }` → переносится в параметры проверки группы;
  - `mux` (поддерживает `use: <name>` и автоматически включает `enabled: true`) → `multiplex`;
  - `dial` / `desync` → разворачиваются из `profiles.dial` / `profiles.desync`;
  - `tls` / `transport` → поддерживают `use` и все шорткаты `normalize_tls`.
- **Алиасы типов `type`**:

| Тип в `tachyon/v1` | Целевой тип ядра |
|---|---|
| `select` | `selector` |
| `auto` | `urltest` |
| `fallback` | `urltest` (`mode: "failover"`) |
| `balance` | `urltest` (`mode: "round_robin"`) |
| `priority` | `urltest` (`mode: "priority"`) |
| `awg` | `wireguard` |

- **Автоматическое отнесение к `endpoints`**: записи с `type: tailscale | openvpn-client`, записи `wireguard` (или `awg`) с `peers` / `address` / `local_address` / `private_key`, а также `openconnect` с параметрами системного туннеля (`system`, `name`, `udp_mapping`, `auth_group`, `token` и др.) автоматически компилируются как `endpoints`; остальные передаются в `outbounds`. Записи `masque` с `uri` и клиентский `openconnect` с `cookie` / `flavor` остаются в `outbounds`.

### `dns`

- `servers[]`: поддерживают `id` (`tag`), `via` (`detour`), `dial`, `tls` и компактный `url:`:
  - `local`, `dhcp`, `fakeip`, `mdns` задают соответствующий `type`;
  - `udp://`, `tcp://`, `tls://` (`dot://`), `https://` (`doh://`), `h3://` (`doh3://`), `quic://` (`doq://`), `tdns://` автоматически разбираются на `type`, `server`, `server_port` и `path`.
- `fakeip`: сокращённый блок `{ enabled: true, id: fakeip, cidr4: "198.18.0.0/15", cidr6: "fc00::/18" }`.
- `hosts`: словарь статических записей, автоматически компилируемый в сервер `type: hosts`.
- `default` (алиас `final`): сервер DNS по умолчанию.
- `cache`: булевый флаг (`false` компилируется в `disable_cache: true`).
- `rules`: правила DNS в компактном DSL или структурированном формате `when`/`to`.

### `routing`, наборы правил и компактный DSL

- `default` (`final`), `default_resolver` (`default_domain_resolver`) и остальные поля секции `route` (`auto_detect_interface`, `default_interface`, `default_mark`, `fullcone`, `smart_queue`).
- `rulesets`: можно задать списком объектов или словарём `tag: spec`:
  - `trs://<name>` разворачивается в удалённый бинарный набор правил `.trs`;
  - `http://...` / `https://...` становятся `type: remote` (формат `source` для `.json` или `binary` для остальных);
  - локальные пути становятся `type: local`;
  - при указании объекта поле `tag` подставляется из ключа словаря.
- **Компактный DSL правил** (строка вида `"<предикаты> -> <цель>"`):
  - Предикаты перечисляются через `&` или `+` (логическое И); значения внутри предиката - через запятую `,` (например, `"port:80,443"` или `"suffix:example.com,example.org"`).
  - Поддерживаемые короткие имена предикатов: `ruleset` (`rule_set`), `suffix` (`domain_suffix`), `keyword` (`domain_keyword`), `regex` (`domain_regex`), `cidr` (`ip_cidr`), `src_cidr` (`source_ip_cidr`), `listener` (`inbound`), `src_port` (`source_port`), `ip_private` (без значения → `ip_is_private: true`), `src_ip_private` (без значения → `source_ip_is_private: true`), а также любые стандартные ключи матчеров (`protocol`, `domain`, `network`, `port`, `clash_mode`, `process_name` и др.).
  - Цели после `->`: в маршрутизации - `reject`, `hijack-dns`, `sniff`, `resolve` (компилируются в `action`) или тег аутбаунда (`outbound`); в DNS - `reject` (`action`) или тег DNS-сервера (`server`).
- **Структурированные правила**: объект с полями `when` (поддержка логических блоков `any`, `all`, `not`, алиасов `ruleset`, `cidr`, `src_cidr`, `listener`, `ip_private`, `src_ip_private`, а также `device` по IP, CIDR, MAC-адресу или hostname), `match` (DSL-строка условий без `->`) и `to` (цель/действие).

### `system`

Объединяет поддерживаемые в `tachyon/v1` системные секции конфигурации:
- `system.ntp` -> `ntp`;
- `system.http_clients` -> `http_clients`.

Секции `certificate`, `network_namespaces`, `services` и `lx` относятся только к корневому уровню Legacy JSON и не компилируются из `system` в `tachyon/v1`.

---

## Наложение оверлеев (`--overlay`) и стандартный ввод (`-c -`)

При проверке (`check`), предпросмотре перезагрузки (`reload-preview`) и запуске (`run`) поддерживаются:
- **`--overlay <path>`** (или `--overlay=<path>`): поверх основного конфига накладывается дополнительный YAML/JSON файл. Обычные объекты сливаются рекурсивно, а списки `listeners`, `upstreams`, `sources` и `servers` объединяются по `id` (или `tag`) - это позволяет держать базовый конфиг на флеше, а динамические узлы из подписок, временные маршруты и переключатели подкладывать в `tmpfs`.
- **`-c -`**: чтение конфигурации со стандартного ввода (`stdin`), например из конвейера генератора.
- **`-C <dir>`**: загрузка и объединение всех `.yaml`, `.yml` и `.json` файлов из каталога в алфавитном порядке.

---

## Прямой запуск профилей Clash / Mihomo YAML

Ядро может запускать профили формата Clash / Mihomo напрямую без предварительной ручной конвертации (`tachyon-core check -c clash.yaml` и `tachyon-core run -c clash.yaml`):

- **Автоматические входящие порты**:
  - `mixed-port`: инбаунд `mixed` (`mixed-in`);
  - `socks-port`: инбаунд `socks` (`socks-in`);
  - `port`: инбаунд `http` (`http-in`);
  - `tproxy-port`: инбаунд `tproxy` (`tproxy-in`, слушает `::`).
  - Адрес прослушивания для `mixed`/`socks`/`http`: `0.0.0.0` при `allow-lan: true`, иначе `127.0.0.1`.
- **Прокси и группы**: импортируются `proxies` (с раскладкой туннельных узлов в `endpoints`), `proxy-groups` (селекторы, автотесты, fallback, балансировка), `rules` (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `DST-PORT`, `SRC-PORT`, `NETWORK`, `PROCESS-NAME`, `MATCH`), настройки `sniffer` (исключения адресов и доменов) и `dns` (`nameserver`, `default-nameserver`, `enhanced-mode: fake-ip`, `fake-ip-range`, `fake-ip-range6`).
- Поддерживаются YAML-якоря и слияния (`&anchor`, `*alias`, `<<:`), а также наложение `--overlay`.

Рабочий пример: [`09-clash-profile-direct.yaml`](../06-examples/09-clash-profile-direct.yaml).

---

## Команды CLI для работы с `tachyon/v1`

Основные команды `tachyon-core` для проверки, запуска и анализа перезагрузки YAML/JSON-конфигураций:

```bash
# Проверка синтаксиса, профилей и семантики (с поддержкой --overlay)
tachyon-core check -c /etc/tachyon/config.yaml --overlay /tmp/tachyon/override.yaml

# Запуск ядра с конфигом tachyon/v1 и опциональным оверлеем
tachyon-core run -c /etc/tachyon/config.yaml --overlay /tmp/tachyon/override.yaml

# Чтение конфигурации из stdin или загрузка каталога конфигов (01..09.yaml)
tachyon-core check -c - < /etc/tachyon/config.yaml
tachyon-core run -C /etc/tachyon/conf.d

# Расчёт плана перезагрузки между двумя конфигурациями (JSON-отчёт)
tachyon-core reload-plan -c /etc/tachyon/active.yaml -n /etc/tachyon/new.yaml

# Предпросмотр возможности горячей перезагрузки без разрыва соединений
tachyon-core reload-preview --current /etc/tachyon/active.yaml /etc/tachyon/new.yaml
```

> Примечание: функция автоматической миграции Legacy JSON в формат `tachyon/v1` (`migrate_legacy_json_to_tachyon_v1`) в настоящее время реализована на уровне Rust-крейта `core-config`.

Рабочий пример конфигурации `tachyon/v1`: [`08-tachyon-v1-router.yaml`](../06-examples/08-tachyon-v1-router.yaml).
