# Готовые примеры конфигураций

Каталог содержит девять полных YAML-конфигураций (`tachyon/v1` и прямой профиль Clash/Mihomo) для основных сценариев эксплуатации `tachyon-core` (`v0.7.7`): от маршрутизатора OpenWrt и настольного TUN-клиента до мультипротокольного сервера, туннельных эндпоинтов и компактного профиля под мобильные устройства. Все файлы проверены валидатором схемы `tachyon-core check -c`.

> [!NOTE]
> Все UUID, ключи REALITY, ключи WireGuard/AmneziaWG, ключи Shadowsocks 2022, пароли, токены `auth_key` и встроенные TLS-сертификаты в примерах являются тестовыми заглушками. Перед развёртыванием замените их собственными значениями с помощью подкоманд `tachyon-core generate`.

## Обзор примеров

| Файл | Сценарий | Основные компоненты |
|:---|:---|:---|
| [`01-openwrt-tproxy-router.yaml`](01-openwrt-tproxy-router.yaml) | Маршрутизатор OpenWrt с прозрачным перехватом | `listeners` (`tproxy` IPv4/IPv6), DNS (DoH + `local` + `fakeip`), удалённый набор правил `.trs` (`mmap`), `vless` REALITY (`chrome_pq` + `X25519MLKEM768`), резервный `desync` (`preset: adaptive`), `api`, `state` в `/tmp/tachyon-core/cache.db` |
| [`02-desktop-tun-client.yaml`](02-desktop-tun-client.yaml) | Настольный клиент (Linux / Windows / macOS) | `tun` (`stack: smoltcp`, `auto_route`, `gso`), `mixed` SOCKS/HTTP, `dns` с FakeIP, `vless` REALITY + транспорт `xhttp` с пулом `xmux`, балансировщик `auto`, раздельная маршрутизация |
| [`03-adaptive-desync-split.yaml`](03-adaptive-desync-split.yaml) | Локальная сетевая оптимизация без внешнего туннеля | `mixed` + `tun`, `desync` (`preset: adaptive`, `auto_tune`, `quic_desync`, `udp_out_range`), раздельная маршрутизация и расписание `time_window` |
| [`04-server-multiplex.yaml`](04-server-multiplex.yaml) | Мультипротокольный серверный узел | Серверные слушатели `vless` (REALITY + Vision), `hysteria2` (`salamander`), `tuic` v5 (`bbr`), `anytls` (`padding_scheme`), `shadowsocks` (2022 multi-user), `fptn`, inline-сертификаты TLS в `profiles.tls`, защита от доступа к частным сетям |
| [`05-wireguard-awg-tailscale.yaml`](05-wireguard-awg-tailscale.yaml) | Туннельные эндпоинты AmneziaWG и Tailscale | `upstreams`: `awg` с расширенными параметрами AmneziaWG (`jc`/`jmin`/`jmax`, `s1`-`s4`, `h1`-`h4`, `i1`-`i5`) и ротацией портов (`server_ports`, `hop_interval`), `tailscale` (Exit Node + MagicDNS) |
| [`06-chains-and-balancers.yaml`](06-chains-and-balancers.yaml) | Многоступенчатые цепочки и нативные балансировщики | Двухступенчатая связка через `via`, декларативная трёхступенчатая цепочка `chain`, балансировщики `auto` в режимах `sticky` (HRW-хеширование) и `priority` (иерархические `tiers`), `select` с `auto_failover` |
| [`07-mobile-embedded-tun.yaml`](07-mobile-embedded-tun.yaml) | Мобильный клиент (iOS 50 MiB Jetsam / Android `VpnService`) | Компактный `tun` (`mtu: 1400`, `udp_nat_max: 256`, `smoltcp`), `ipv4_only` DNS с FakeIP, одиночный `vless` REALITY (`ios`), минимальные настройки `state` и журналирования |
| [`08-tachyon-v1-router.yaml`](08-tachyon-v1-router.yaml) | Роутер в нативном формате `tachyon/v1` | `schema: tachyon/v1`, `profiles` (`tls`, `dial`), `sources`, `listeners` (`sniff: true`), `upstreams` (`auto`, `desync`, `select`), `dns` (`url`, `fakeip`), компактный DSL маршрутизации + `trs://` и секция Control Plane `x-notes` |
| [`09-clash-profile-direct.yaml`](09-clash-profile-direct.yaml) | Прямой запуск профиля Clash / Mihomo YAML | `mixed-port`, `dns` (`fake-ip`), `proxies` (`vless` Vision, `ss` 2022), `proxy-groups` (`url-test`, `select`), `rules` (`DOMAIN-SUFFIX`, `IP-CIDR`, `MATCH`) |

## Назначение и особенности каждого примера

### 1. Роутер OpenWrt (`01-openwrt-tproxy-router.yaml`)

- Слушатель `tproxy-in` (`type: tproxy`) слушает `[::]:7893` (dual-stack IPv4/IPv6) с режимом UDP NAT `udp_mapping: endpoint_independent`.
- Поле `routing.default_mark: 255` задаёт единый `fwmark` (`0xff`) для всех исходящих сокетов ядра на Linux/OpenWrt, исключая петли маршрутизации в правилах `nftables`/`ip rule`. Дополнительно в `profiles.dial.wan-mark` вынесен шаблон `dial` (или при необходимости отдельный `routing_mark` задаётся непосредственно в объекте апстрима).
- Удалённый набор правил `tunnel-domains` в `routing.rulesets` использует бинарный формат `trs` с отображением в память (`mmap: true`), что сокращает потребление ОЗУ на роутерах с 64-128 MiB RAM.
- Основной апстрим `proxy-vless-pq` использует VLESS + `vision` + REALITY с профилем `chrome_pq` и гибридным постквантовым обменом `support_x25519mlkem768: true`. В группе `egress-select` (`type: select`) настроен резервный `fallback-desync` (`type: desync`, `preset: adaptive`) с `auto_failover: true`.
- Журнал и `cache.db` (секция `state`) размещены в `/tmp/tachyon-core/` (tmpfs в ОЗУ) для защиты флеш-памяти роутера от износа. Подробнее см. [Интеграция с OpenWrt](../05-integration/openwrt.md).

### 2. Настольный клиент (`02-desktop-tun-client.yaml`)

- Одновременно поднимает системный `tun`-интерфейс `tun-in` на пользовательском стеке `smoltcp` (`auto_route: true`, `strict_route: true`, `gso: true`) и локальный `mixed`-прокси `mixed-in` на `127.0.0.1:1080` для приложений с ручной настройкой прокси.
- Переиспользует общие шаблоны `profiles.dial.local-dns` и `profiles.tls.reality-base`, а также демонстрирует `vless` REALITY (`vless-xhttp-eu`) поверх транспорта `xhttp` (`mode: stream-up`) с настроенным пулом мультиплексирования `xmux` (`max_concurrency`, `c_max_reuse_times`, `h_max_request_times`, `h_max_reusable_secs`).
- Балансировщик `auto-best` (`type: auto`) периодически проверяет узлы `vless-xhttp-eu` и `vless-vision-eu`, переключаясь на узел с наименьшей задержкой в пределах `probe.tolerance: 50`.

### 3. Локальная сетевая оптимизация (`03-adaptive-desync-split.yaml`)

- Не требует внешнего прокси-сервера: трафик, подпадающий под правила, уходит через апстрим `desync-adaptive` (`type: desync`, `preset: adaptive`, `auto_tune: true`, `quic_desync: true`, `udp_out_range: 1-2`).
- Показывает применение условия `time_window` (`"mon-fri 09:00-18:00 UTC+3"`): в рабочие часы указанные домены направляются через `direct`, в остальное время: через `desync-adaptive`.

### 4. Мультипротокольный сервер (`04-server-multiplex.yaml`)

- Объединяет в одном процессе шесть серверных слушателей (`listeners`):
  - `vless-reality-in` (`vless` + REALITY + `vision`, `[::]:443`);
  - `hy2-in` (`hysteria2` с обфускацией `salamander`, `[::]:8443`);
  - `tuic-v5-in` (`tuic` v5 с управлением перегрузкой `bbr`, `[::]:9443`);
  - `anytls-in` (`anytls` с настраиваемой `padding_scheme`, `[::]:10443`);
  - `ss2022-in` (`shadowsocks` с методом `2022-blake3-aes-128-gcm` и многопользовательским списком `users`, `[::]:11443`);
  - `fptn-in` (`fptn` с выделением подсети `10.10.0.0/16`, `[::]:12443`).
- Для прохождения автономной валидации `tachyon-core check -c` без файлов на диске сертификат и ключ TLS встроены в профиль `profiles.tls.server-cert` (списки PEM-строк `certificate` и `key`). В промышленной эксплуатации рекомендуется вынести их в файлы и указать пути к ним в полях `certificate` и `key` (или в `tls.certificate_path` / `tls.key_path` классического JSON).
- Маршрутизатор отклоняет обращения к частным сетям (`"ip_private -> reject"`), предотвращая использование сервера для сканирования внутренней инфраструктуры.

### 5. Туннельные эндпоинты AmneziaWG и Tailscale (`05-wireguard-awg-tailscale.yaml`)

- В схеме `tachyon/v1` туннельные эндпоинты объявляются в списке `upstreams`: эндпоинт `ep-awg` (`type: awg`) задаёт полный набор параметров AmneziaWG 2.0/3.x (`jc`, `jmin`, `jmax`, `s1`-`s4`, диапазоны заголовков `h1`-`h4`, шаблоны инициализации `i1`-`i5`), а также ротацию портов на пире (`server_ports`, `hop_interval: 30s`).
- Эндпоинт `ep-tailscale` (`type: tailscale`) подключается к сети Tailscale в режиме Exit Node (`exit_node: 100.64.0.1`, `exit_node_allow_lan_access: true`) и интегрирован с DNS-сервером `dns-magic` (`type: tailscale`) для разрешения имён `.ts.net` через MagicDNS.

### 6. Многоступенчатые цепочки и балансировщики (`06-chains-and-balancers.yaml`)

- Показывает два способа построения каскадных маршрутов:
  - двухступенчатый туннель через поле `via` (`hop-detour-exit` поверх `hop-entry`);
  - декларативная трёхступенчатая цепочка `type: chain` (`hop-entry` -> `hop-mid` -> `hop-final`).
- Демонстрирует расширенные режимы балансировки:
  - `lb-sticky` (`type: auto`, `mode: sticky`) с консистентным хешированием потоков по `["source_ip", "domain"]` и окном пула `balancer.pool: 2`, `pool_tolerance: 80`;
  - `lb-priority-tiers` (`type: priority`) с разбиением узлов на эшелоны `balancer.tiers` (переход на резервный эшелон только при недоступности основного).
- Группа `egress-main` (`type: select`) объединяет балансировщики и цепочки с включённым `auto_failover: true`.

### 7. Мобильный и встраиваемый TUN-клиент (`07-mobile-embedded-tun.yaml`)

- Ориентирован на жёсткие лимиты памяти (`50 MiB` Jetsam в iOS `NEPacketTunnelProvider` и фоновые процессы Android `VpnService`).
- Ограничивает MTU до `1400`, таблицу UDP NAT до `udp_nat_max: 256` с `udp_timeout: 1m`, отключает отдельный кэш DNS-серверов (`independent_cache: false`), сохраняет в `state.persist` только `fakeip` (без RDRC) и снижает уровень журналирования до `warn`. Подробнее см. [Интеграция с iOS и Android](../05-integration/mobile-ios-android.md).

### 8. Роутер в нативном формате YAML (`08-tachyon-v1-router.yaml`)

- Демонстрирует возможности `schema: tachyon/v1`: разделение Data Plane и Control Plane (`x-notes`), переиспользуемые шаблоны `profiles.tls` и `profiles.dial`, подписки `sources`, автоматический sniffing (`sniff: true` на слушателях), компактные адреса `dns.servers[].url` и строковый DSL правил маршрутизации (`"ruleset:tunnel-domains -> egress"`).
- Набор правил `tunnel-domains: trs://geosite-geolocation-!cn` автоматически раскрывается в удалённый бинарный `.trs`. Подробнее см. [Нативный формат YAML (`tachyon/v1`)](../02-config/tachyon-v1-yaml.md).

### 9. Прямой профиль Clash / Mihomo YAML (`09-clash-profile-direct.yaml`)

- Запускается напрямую в ядре без ручной конвертации (`tachyon-core run -c 09-clash-profile-direct.yaml` и `tachyon-core check -c 09-clash-profile-direct.yaml`).
- Автоматически создаёт слушатель `mixed` на порту `7890`, FakeIP-конвейер DNS, прокси-группы `Auto`/`Proxy` и транслирует правила `DOMAIN-SUFFIX`, `IP-CIDR` и `MATCH`.

## Проверка конфигураций

Проверьте любой пример локальным бинарником `tachyon-core`:

```bash
tachyon-core check -c docs/06-examples/01-openwrt-tproxy-router.yaml
```

Пакетная проверка всех примеров в Linux / macOS:

```bash
for f in docs/06-examples/*.yaml; do
  tachyon-core check -c "$f" && echo "OK: $f"
done
```

Пакетная проверка всех примеров в PowerShell (Windows):

```powershell
Get-ChildItem docs/06-examples/*.yaml | ForEach-Object {
  tachyon-core check -c $_.FullName
  if ($LASTEXITCODE -eq 0) { "OK: $($_.Name)" }
}
```

При успешной валидации команда завершается с кодом возврата `0` без вывода ошибок.

## Генерация рабочих ключей перед запуском

```bash
tachyon-core generate reality-keypair                         # пара ключей X25519 для REALITY
tachyon-core generate wg-keypair                              # пара ключей WireGuard / AmneziaWG
tachyon-core generate tls-keypair server.example.com -m 12    # самоподписанный сертификат ECDSA P-256
uuidgen                                                       # генерация UUID для VLESS / TUIC (системная утилита)
openssl rand -base64 16                                       # 16-байтный ключ для Shadowsocks 2022 AES-128-GCM
```

## Связанные разделы

- [Обзор схемы конфигурации](../02-config/schema-overview.md)
- [Нативный формат YAML (`tachyon/v1`)](../02-config/tachyon-v1-yaml.md)
- [Входящие подключения (Listeners / Inbounds)](../02-config/inbounds/README.md)
- [Исходящие подключения (Upstreams / Outbounds)](../02-config/outbounds/README.md)
- [Туннельные эндпоинты (Endpoints)](../02-config/endpoints.md)
- [Справочник CLI и параметров рантайма](../04-api-and-cli/cli-and-runtime.md)
