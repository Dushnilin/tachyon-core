# Секции `state`, `api` и `experimental`

> **Язык:** **Русский** · [English](../en/02-config/experimental.md)

В формате `tachyon/v1` YAML (`v0.7.7`) локальное хранилище состояния и REST/WebSocket-контроллер задаются на верхнем уровне как **`state`** и **`api`**. В Legacy JSON они располагаются внутри секции `experimental` (`experimental.cache_file` и `experimental.clash_api`).

В Legacy JSON валидатор принимает в `experimental` строго два ключа:

| Поле (`tachyon/v1` / Legacy JSON) | Тип | По умолчанию | Описание |
|---|---|---|---|
| `state` (`experimental.cache_file`) | `object` | - | Параметры локального bbolt-хранилища кэша, FakeIP и состояния переключателей. |
| `api` (`experimental.clash_api`) | `object` | - | Параметры встроенного Clash-совместимого REST и WebSocket API. |

Ключ `v2ray_api` **не поддерживается** и отсутствует в схеме `experimental`: его указание приводит к ошибке валидации `experimental.v2ray_api: unknown field "v2ray_api"`.

---

## `state` (`experimental.cache_file`)

Постоянное хранилище в формате bbolt, совместимом с sing-box. Сохраняет выбор в группах `selector` (`select`), состояние раскрытия групп, текущий `clash_mode`, метаданные удалённых наборов правил (`rulesets` / `rule_set`), отображения FakeIP, адаптивное состояние и кэш DNS.

### Поля `state` (`experimental.cache_file`)

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `enabled` | `bool` | `true` в `tachyon/v1` `state` (`false` в Legacy JSON) | Включает файловое хранилище. Для активации на диске также требуется непустой `path`. |
| `path` | `string` | `""` | Путь к основному файлу базы (например, `"/tmp/tachyon-core/cache.db"` на OpenWrt или `"/var/lib/tachyon-core/cache.db"`). Родительские каталоги создаются автоматически. При пустом `path` хранилище не открывается. |
| `cache_id` | `string` | `""` | Идентификатор профиля кэша. Хранится в служебном бакете `_id`. Если задан непустой `cache_id` и он отличается от сохранённого в файле, существующие данные очищаются, а файлы `.volatile` и `.ephemeral` удаляются. |
| `persist` | `array<string>` | `[]` | *(Только `tachyon/v1`)* Список категорий для сохранения: `"fakeip"`, `"rdrc"`, `"dns"`, `"selectors"`. Разворачивается в соответствующие флаги `store_*`. |
| `store_fakeip` | `bool` | `false` | Сохраняет таблицу соответствий `FakeIP <-> домен` между перезапусками ядра (включается через `persist: [fakeip]`). |
| `store_rdrc` | `bool` | `false` | Включает сохранение кэша отклонённых DNS-ответов (RDRC) в эфемерном сайдкаре (включается через `persist: [rdrc]`). |
| `rdrc_timeout` | `Duration` | - | Срок хранения записей RDRC (строка `Duration`, например `"7d"`). |
| `store_dns` | `bool` | `false` | Сохраняет записи кэша DNS между перезапусками в эфемерном сайдкаре (включается через `persist: [dns]`). |
| `buffer_size` | `int \| string` | `0` | Порог накопленных изменений для немедленного сброса на диск: неотрицательное целое число байт либо строка с единицей `b`, `k`, `kb`, `m`, `mb`, `g`, `gb` (регистронезависимо, например `"64k"` или `"1mb"`). Значение `0` означает сброс только по таймеру `flush_interval`. |
| `flush_interval` | `Duration` | `"60s"` | Максимальный интервал между атомарными сбросами изменённых бакетов на диск. |

### Трёхуровневое разделение файлов (защита flash-памяти)

Для снижения числа перезаписей на встроенных маршрутизаторах (NAND/NOR SPI flash) `tachyon-core` автоматически разделяет бакеты по частоте обновлений и переписывает файлы атомарно только при фактическом изменении значений:

| Файл | Расположение | Содержимое (бакеты) | Назначение |
|---|---|---|---|
| Основной (`<path>`) | Задано в `path` | `_id`, `selected`, `group_expand`, `clash_mode`, `rule_set`, `chain_disabled_lx` | Редко изменяемое постоянное состояние (выбор пользователя, метаданные наборов правил). |
| Сайдкар `.volatile` (`<path>.volatile`) | Рядом с `<path>` | `fakeip`, `fakeip_address`, `fakeip_domain4`, `fakeip_domain6`, `desync_adaptive` | Среднечастотное состояние, которое важно перенести через перезапуск, не переписывая основной `cache.db`. |
| Сайдкар `.ephemeral` | На Linux при `<path>` внутри `/etc/` или `/usr/`: `/tmp/tachyon-core/<имя_файла>.ephemeral`; иначе `<path>.ephemeral` | `dns_cache`, `rdrc2`, `tachyon_devices`, `tachyon_delays` | Высокочастотные кэши и замеры задержек. Вынос в `/tmp/tachyon-core/` (tmpfs в ОЗУ) полностью исключает их запись на flash-накопитель. |
| Файл блокировки `.lock` | На Linux при `<path>` внутри `/etc/` или `/usr/`: `/tmp/tachyon-core/<хеш>-<имя_файла>.lock`; иначе `<path>.lock` | Файловая блокировка ОС | Предотвращает одновременную запись в один `cache.db` двумя разными процессами. |

При удалении основного файла `<path>` устаревшие сайдкары `.volatile` и `.ephemeral` автоматически очищаются при следующем открытии.

---

## `api` (`experimental.clash_api`)

Встроенный HTTP/WebSocket-сервер, совместимый с панелями управления Clash / Yacd / MetaCubeX. Сервер запускается только при заданном непустом `listen` (`external_controller` в Legacy JSON).

### Поля `api` (`experimental.clash_api`)

| Поле `tachyon/v1` | Поле в Legacy JSON | Тип | По умолчанию | Описание |
|---|---|---|---|---|
| `listen` | `external_controller` | `string` | `""` (отключён) | Адрес и порт прослушивания API (например, `"127.0.0.1:9090"` или `":9090"`). Если пусто, контроллер не запускается. |
| `ui` | `external_ui` | `string` | - | Локальный каталог со статическими файлами веб-интерфейса (монтируется по пути `/ui/`). Если каталог отсутствует или пуст, ядро создаёт его и однократно распаковывает архив из `ui_url`. |
| `ui_url` | `external_ui_download_url` | `string` | `"https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip"` | URL ZIP-архива веб-интерфейса для автоматической загрузки при пустом каталоге `ui`. |
| `ui_via` | `external_ui_download_detour` | `string` | - | Идентификатор/тег исходящего подключения, через которое загружается архив `ui_url`. |
| `secret` | `secret` | `string` | `""` | Секретный ключ авторизации запросов (передаётся в заголовке `Authorization: Bearer <secret>` или в query-параметре `?token=<secret>` для WebSocket; в `tachyon/v1` поддерживает `env://`, `file://`, `secret://`). Если не задан, аутентификация не требуется. |
| `default_mode` | `default_mode` | `string` | `"rule"` | Начальный режим маршрутизации (валидируется как строка). Допустимые режимы во время выполнения: `"rule"`, `"global"`, `"direct"`. Если в `state` (`experimental.cache_file`) сохранён ранее выбранный режим, при старте восстанавливается он; переключение в реальном времени выполняется через `PATCH /configs {"mode": "..."}`. |
| `cors_origins` | `access_control_allow_origin` | `Listable<string>` | `["*"]` | Разрешённые источники CORS (`Access-Control-Allow-Origin`). Можно указать одну строку или список URL. |
| `cors_private` | `access_control_allow_private_network` | `bool` | `false` | Добавляет заголовок `Access-Control-Allow-Private-Network: true` для CORS preflight-запросов из браузеров к локальным адресам. |
| `compat_clash` | - | `bool` | - | *(Только `tachyon/v1`)* Информационный флаг совместимости с Clash REST API. |

### Устаревшие поля `experimental.clash_api` (запрещены)

Следующие поля распознаются декодером только для диагностики: передача `true` для булевых флагов или непустой строки для строковых полей завершает `check` и `run` ошибкой `create clash-server: cache_file and related fields in Clash API is deprecated in tachyon-core, use experimental.cache_file instead.`:

- `store_mode`
- `store_selected`
- `store_fakeip`
- `cache_file`
- `cache_id`

Все функции сохранения состояния перенесены в `state` (`experimental.cache_file`).

### Поддерживаемые эндпоинты контроллера

При активном `listen` (`external_controller`) обслуживаются:
- `GET /version`: версия ядра (`tachyon-core`).
- `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}`, `GET /proxies/{name}/delay`: просмотр узлов/групп, переключение `select`/`selector` и измерение задержки.
- `GET /logs`, `GET /traffic`, `GET /connections` (HTTP chunked или WebSocket по `Upgrade: websocket`), `DELETE /connections/{id}`.
- `GET /rules`, `GET /configs`, `PATCH /configs` (включая переключение `mode` и `log-level`).
- `GET /ui/`: раздача статических файлов из `ui` / `external_ui` (максимальный размер одного файла 16 MiB, лимит одновременных API-соединений 128).

---

## Пример конфигурации `state` и `api` (`tachyon/v1` YAML)

```yaml
schema: tachyon/v1

state:
  enabled: true
  path: /tmp/tachyon-core/cache.db
  cache_id: router-main
  persist:
    - fakeip
    - rdrc
    - dns
    - selectors
  rdrc_timeout: 7d
  buffer_size: 64k
  flush_interval: 60s

api:
  listen: 127.0.0.1:9090
  ui: /var/lib/tachyon-core/ui
  ui_url: https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip
  ui_via: proxy-out
  secret: change-me-secret
  default_mode: rule
  cors_origins:
    - http://127.0.0.1:9090
    - https://yacd.metacubex.one
  cors_private: true
```
