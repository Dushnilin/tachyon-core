# Безопасность, сетевая прозрачность и самоаудит

С версии `v0.1.3` сетевое ядро `tachyon-core` распространяется в формате готовых сборок (Builds-Only) из приватного репозитория исходного кода. В инструментах маршрутизации трафика требовать слепого доверия к закрытому бинарнику некорректно, поэтому проект предоставляет проверяемые гарантии и воспроизводимые способы аудита на уровне сборки, операционной системы и сетевого стека.

---

## 1. Архитектурные гарантии и границы доверия

### Что ядро не делает никогда
- **Нет фоновой телеметрии и аналитики:** в бинарнике отсутствуют модули сбора статистики использования, отчётов о сбоях (crash reporting), проверки лицензий или скрытые домены разработчика.
- **Нет автоматического обновления в фоне:** `tachyon-core` не скачивает и не заменяет собственные бинарные файлы по сети.
- **Нет подмены или установки корневого сертификата (Root CA):** ядро не устанавливает и не требует установки пользовательских сертификатов в доверенное хранилище ОС. Сквозной TLS/HTTPS-трафик клиентских приложений остаётся зашифрованным до конечного узла; прокси-ядро не может расшифровать payload чужих HTTPS-соединений.

### Что видит и хранит процесс локально
- **Метаданные маршрутизации:** как и любое другое прокси-ядро, в рамках обработки входящего трафика процесс видит адреса назначения, порты, доменные имена (из DNS, HTTP `Host` и TLS SNI при включённом `sniff`), а также объёмы и тайминги потоков.
- **Локальные файлы:** ядро обращается только к файлам конфигурации (`-c`, `-C`, `--overlay`), файлу состояния `cache.db` (если явно включена секция `state` / `experimental.cache_file`) и файлу журнала (если задан `log.output`, например `/tmp/tachyon-core/tachyon-core.log`).
- **Локальный API и метрики:** эндпоинты Clash/Tachyon API и Prometheus (`/metrics`) работают только при включённой секции `api.listen` (`experimental.clash_api.external_controller` в Legacy JSON). Для защиты рекомендуется привязывать контроллер к `127.0.0.1` и всегда задавать `secret`.

---

## 2. Полный реестр возможных исходящих подключений

Любой пакет, выходящий за пределы локального хоста со стороны процесса `tachyon-core`, инициируется исключительно явным параметром конфигурации пользователя или ручным вызовом API управления:

| Источник / подсистема | Когда активируется | Куда подключается | Как отключить или переопределить |
|---|---|---|---|
| **Прокси-апстримы и туннели (`upstreams`, в JSON `outbounds`/`endpoints`)** | Постоянно при обработке клиентского трафика | Серверы, явно указанные в конфиге, либо прямые адреса (`direct`) по правилам `routing` (`route`) | Управляется секцией `routing` (`route`) и списком `upstreams` (`outbounds`) |
| **DNS-клиент (`dns.servers`)** | При разрешении имён через настроенные серверы | Только DNS-серверы из `dns.servers` (`udp`, `tcp`, `tls`, `https`, `quic`, `h3`) | Заменить на локальный резолвер (`local`) или внутренний DNS-сервер |
| **Проверка задержки (`auto`/`urltest`, `/proxies/*/delay`, `/tachyon/delay-batch`)** | Только при наличии авто-группы (`type: auto` / `urltest`) в конфиге или ручном запросе через API | Поле `probe.url` (`url`) из конфига; если не задано, по умолчанию `https://www.gstatic.com/generate_204` | Задать собственный `url` (в том числе локальный) или не использовать `auto`/`urltest` |
| **Удалённые наборы правил (`routing.rulesets` / `route.rule_set` `remote`)** | При наличии `remote`-списков (`trs://` / `srs://`) и срабатывании интервала обновления | Только URL из поля `url` конкретного набора правил | Использовать `type: local` (`.trs` / `.srs`) или `inline` |
| **Загрузка веб-интерфейса (`api.ui` / `experimental.clash_api.external_ui`)** | Однократно при старте, если указан каталог UI (`ui` / `external_ui`), а каталог пуст | `ui_url` (`external_ui_download_url`); если не задан, `https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip` | Не задавать `api.ui` или заранее распаковать файлы в каталог |
| **NTP-клиент (`system.ntp` / `ntp`)** | Только при `ntp.enabled: true` (по умолчанию выключен) | Обязательное поле `ntp.server` (дефолтного внешнего сервера нет) | Не включать секцию `ntp` или указать локальный NTP-сервер |
| **Апстрим Tailscale (`upstreams` / `endpoints` с `type: tailscale`)** | Только при наличии туннеля `tailscale` в конфиге | `control_url` (по умолчанию `https://controlplane.tailscale.com`) и узлы DERP | Не добавлять `tailscale` или указать свой `control_url` (Headscale) |
| **Ручные диагностические API (`/tachyon/*`)** | Только при включённом `api` (`clash_api`) и явном HTTP-запросе от пользователя/контроллера | `POST /tachyon/warp/register` обращается к `api.devices.cloudflare.com` / `api.cloudflareclient.com`; `POST /tachyon/dns-check` к `udp_server` (по умолчанию `1.1.1.1:53`); `POST /tachyon/connection-test` к переданному URL | Отключить `api`, ограничить к `127.0.0.1` + `secret` или не вызывать эти методы |

---

## 3. Проверка подлинности бинарника и сборки

### 3.1. Контрольные суммы `SHA256SUMS`

Каждый релиз сопровождается файлом `SHA256SUMS`, содержащим хэши архивов, пакетов OpenWrt (`.ipk`/`.apk`), библиотек и распакованных исполняемых файлов:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### 3.2. Криптографическая аттестация сборки (SLSA Build Provenance)

Релизные артефакты и исполняемые файлы подписываются GitHub Artifact Attestations непосредственно в публичном workflow [`Dushnilin/tachyon-core`](https://github.com/Dushnilin/tachyon-core/actions/workflows/release.yml) (доступно для новых релизов, собранных после обновления workflow; для `v0.7.7-beta.7` и более ранних версий используйте проверку по `SHA256SUMS` и изоляцию в `netns`). Вы можете проверить через GitHub CLI (`gh`), что конкретный файл был собран облачным раннером GitHub Actions без локальной подмены:

```bash
# Проверка скачанного архива или пакета OpenWrt
gh attestation verify tachyon-core-x86_64-vX.Y.Z.tar.gz --repo Dushnilin/tachyon-core

# Проверка уже распакованного бинарника на хосте или роутере
gh attestation verify /usr/bin/tachyon-core --repo Dushnilin/tachyon-core
```

### 3.3. Проверка зависимостей и линковки

Статические сборки `musl` не подгружают внешние системные библиотеки (`.so`) и не имеют зависимостей от `OpenSSL`/`ring`:

```bash
file /usr/bin/tachyon-core
# Ожидаемо: statically linked, stripped

readelf -d /usr/bin/tachyon-core 2>&1 || true
# Для статического musl-бинарника динамическая секция отсутствует
```

---

## 4. Практикум самоаудита «чёрного ящика» (Linux / OpenWrt / Docker)

Даже без доступа к исходному коду любой администратор может за несколько минут доказать на уровне ядра Linux, что процесс не открывает посторонних соединений и не отправляет трафик мимо заданного пользователем сервера.

### 4.1. Изолированный тест в `netns` с жёстким egress-whitelist (`nftables`)

Идея теста: поместить `tachyon-core` в отдельное сетевое пространство имён `tachyon_audit`, подключить к интернету через `veth`-пару и задать правило `nftables`, которое **разрешает исходящий трафик только до IP вашего прокси-сервера и DNS**, а любой другой пакет сбрасывает и пишет в журнал ядра.

Ниже приведён самодостаточный сценарий проверки для Linux:

```bash
#!/usr/bin/env bash
set -euo pipefail

# Укажите реальный IP вашего прокси-сервера и порт (для чистоты теста в конфиге
# лучше указать IP напрямую без домена, либо добавить правило для вашего DNS IP),
# а также внешний интерфейс хоста (например, eth0)
ALLOWED_PROXY_IP="203.0.113.10"
ALLOWED_PROXY_PORT="443"
HOST_IF="eth0"

NS="tachyon_audit"
VETH_HOST="veth-audit0"
VETH_NS="veth-audit1"

cleanup() {
  ip netns del "$NS" 2>/dev/null || true
  ip link del "$VETH_HOST" 2>/dev/null || true
  nft delete table inet tachyon_audit_guard 2>/dev/null || true
}
trap cleanup EXIT

# 1. Создаём изолированный netns и veth-линк
ip netns add "$NS"
ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
ip link set "$VETH_NS" netns "$NS"

ip addr add 10.200.99.1/24 dev "$VETH_HOST"
ip link set "$VETH_HOST" up

ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add 10.200.99.2/24 dev "$VETH_NS"
ip netns exec "$NS" ip link set "$VETH_NS" up
ip netns exec "$NS" ip route add default via 10.200.99.1

# 2. NAT на хосте только для трафика из тестового veth
sysctl -q -w net.ipv4.ip_forward=1
nft add table inet tachyon_audit_guard
nft add chain inet tachyon_audit_guard forward '{ type filter hook forward priority 0; policy accept; }'
nft add chain inet tachyon_audit_guard postrouting '{ type nat hook postrouting priority 100; policy accept; }'

# Разрешаем только ответы (established,related) и исходящие строго к ALLOWED_PROXY_IP:ALLOWED_PROXY_PORT
nft add rule inet tachyon_audit_guard forward iifname "$VETH_HOST" ct state established,related accept
nft add rule inet tachyon_audit_guard forward iifname "$VETH_HOST" ip daddr "$ALLOWED_PROXY_IP" tcp dport "$ALLOWED_PROXY_PORT" counter accept
nft add rule inet tachyon_audit_guard forward iifname "$VETH_HOST" ip daddr "$ALLOWED_PROXY_IP" udp dport "$ALLOWED_PROXY_PORT" counter accept

# Любая попытка соединиться с любым другим внешним адресом сбрасывается и логируется
nft add rule inet tachyon_audit_guard forward iifname "$VETH_HOST" counter log prefix '"TACHYON_AUDIT_BLOCKED: "' drop
nft add rule inet tachyon_audit_guard postrouting oifname "$HOST_IF" ip saddr 10.200.99.0/24 masquerade

echo "[1/3] Запустите в отдельном терминале захват пакетов:"
echo "      sudo tcpdump -ni ${VETH_HOST} -nn"
echo "[2/3] Запустите tachyon-core в изоляции:"
echo "      sudo ip netns exec ${NS} /usr/bin/tachyon-core run -c /tmp/audit-config.yaml"
echo "[3/3] Прогоните запрос через SOCKS5:"
echo "      sudo ip netns exec ${NS} curl -fsS --socks5-hostname 127.0.0.1:2080 https://example.com -o /dev/null && echo OK"
echo "      После теста проверьте счётчики: sudo nft list table inet tachyon_audit_guard"
read -r -p "Нажмите Enter после завершения проверки для очистки стенда..."
```

Если при работающем `curl` счётчик правила `TACHYON_AUDIT_BLOCKED` равен `0`, а `dmesg | grep TACHYON_AUDIT_BLOCKED` пуст, бинарник физически не пытался открыть ни одного стороннего соединения за всё время теста.

### 4.2. Трассировка системных вызовов (`strace`)

На Linux можно отследить каждый системный вызов открытия сокетов, запуска дочерних процессов и доступа к файлам:

```bash
# Только сетевые подключения, запуск процессов и открытие файлов конфигурации/состояния
strace -f -e trace=connect,sendto,sendmsg,execve,openat \
  /usr/bin/tachyon-core run -c /tmp/audit-config.yaml 2>&1 | tee /tmp/tachyon-strace.log
```

Проверьте в `/tmp/tachyon-strace.log`:
- `connect(` / `sendto(` содержат только `127.0.0.1`, локальные пути (`log.output`, `cache.db`) и IP/порты, заданные в вашем конфиге;
- `execve(` вызывается только один раз для самого `tachyon-core` (ядро не запускает дочерние шеллы или внешние утилиты);
- `openat(` не читает домашние каталоги пользователей, SSH-ключи или системные секреты.

### 4.3. Мониторинг живых соединений на роутере OpenWrt

На действующем маршрутизаторе OpenWrt активные сокеты процесса и записи таблицы трансляции проверяются стандартными утилитами:

```sh
# Открытые сокеты процесса tachyon-core
ss -tupna | grep tachyon-core

# Снятие дампа всех исходящих пакетов с WAN-интерфейса (исключая свой сервер)
tcpdump -ni "$(uci -q get network.wan.device || echo eth1)" -nn \
  "not host <YOUR_PROXY_IP> and not arp"
```

---

## 5. Рекомендации по минимизации привилегий

Запускайте `tachyon-core` с минимальными правами, необходимыми для вашей топологии:
- Для серверных инбаундов и `mixed` на портах `< 1024` достаточно `CAP_NET_BIND_SERVICE` (либо непривилегированного пользователя вообще без capabilities на портах `>= 1024`).
- Для режимов `tun` и `tproxy` требуются `CAP_NET_ADMIN` и `CAP_NET_RAW`, при этом права на файловую систему и запуск подпроцессов (`NoNewPrivileges=true`, `ProtectHome=true`, read-only конфиг) остаются заблокированными.
- Готовые профили `systemd` и Docker с урезанными capabilities приведены в руководстве [Интеграция на Linux-серверах и в Docker](../05-integration/linux-and-docker.md).

---

## 6. Право на некоммерческий аудит

Согласно **разделу 3.1** лицензии [TACHYON CORE BINARY LICENSE v1.1](../../LICENSE), пользователи и независимые исследователи безопасности имеют прямое разрешение выполнять некоммерческую статическую и динамическую проверку официальных неизменённых сборок (включая `netns`, `nftables`, `tcpdump`, `strace`, анализ символов и дизассемблирование) исключительно с целью проверки сетевой прозрачности, отсутствия скрытой телеметрии и поиска уязвимостей. Подробности и контакты для ответственного раскрытия уязвимостей приведены в [SECURITY.md](../../SECURITY.md).
