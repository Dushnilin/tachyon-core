# Исходящие подключения (`upstreams` / `outbounds`)

> **Язык:** **Русский** · [English](../../en/02-config/outbounds/README.md)

В нативном формате [`tachyon/v1` YAML](../tachyon-v1-yaml.md) (`tachyon-core` `v0.7.7`) все исходящие транспорты, прокси-клиенты, группы балансировки, цепочки, механизм пакетной десинхронизации и туннельные эндпоинты (`wireguard` / `awg`, `openvpn-client`, `tailscale`) описываются в едином корневом списке `upstreams:` с уникальным строковым идентификатором `id:` (в Legacy JSON этому соответствуют секции `outbounds` / `endpoints` и поле `tag:`).

На `id` элемента `upstreams` ссылаются правила маршрутизации (`routing.rules` / `route.rules`), группы (`select` / `selector`, `auto` / `urltest`, `chain`), параметр каскадирования `via` (`detour` в Legacy JSON) и контроллер REST API (`api` / `experimental.clash_api`). Если правило маршрутизации не задаёт цель явно, используется `routing.default` (`route.final`), а при его отсутствии - первый элемент `upstreams` (`outbounds`).

Общие переиспользуемые профили и блоки, встраиваемые во многие типы апстримов (`dial`, `tls`, `transport`, `mux` / `multiplex`, `udp_over_tcp`), описаны отдельно в [Общих объектах конфигурации](../common-objects.md) и в разделе [Переиспользуемые профили (`profiles`)](../tachyon-v1-yaml.md#переиспользуемые-профили-profiles-и-use).

## Разделы справочника

- [Базовые апстримы и группы балансировки](core-and-groups.md): `direct`, `block`, `dns` (удалён), `socks`, `http`, `select` (`selector`), `auto` (`urltest`, 12 режимов балансировки), `chain`, `bridge`.
- [Прокси-протоколы](proxy-protocols.md): `vless`, `vmess`, `trojan`, `shadowsocks`, `anytls`, `shadowtls`, `naive`, `snell`, `ssh`, `tor`, `sudoku`.
- [QUIC и туннельные протоколы](quic-and-tunnels.md): `hysteria2`, `hysteria`, `tuic`, `masque`, `mieru`, `tewfai`, `fptn`, `mtproto`, `openconnect`, `trusttunnel`, `wdtt`, а также L3-туннели `wireguard` (`awg`), `openvpn-client` и `tailscale`.
- [Нативная десинхронизация (`desync`)](desync.md): спецификация полей, пресетов, режимов, сегментации TCP/UDP и адаптивного механизма.

## Сводная таблица всех типов `upstreams` (`outbounds`)

Обозначения в таблице:
- **Да**: поддерживается и активно в runtime;
- **Обяз.**: требуется (`tls:` в `tachyon/v1` включает `enabled: true` по умолчанию);
- **Нет**: не поддерживается данным типом;
- **Схема**: принимается командой `tachyon-core check` для совместимости конфигурации, но не реализован в runtime;
- **Удалён**: тип зарезервирован в валидаторе и отклоняется с рекомендацией актуальной замены.

| Тип (`type`) | Статус | TCP | UDP | TLS | Transport | Mux | UoT | Раздел |
|---|---|---|---|---|---|---|---|---|
| `direct` | Активен | Да | Да | Нет | Нет | Нет | Нет | [Базовые и группы](core-and-groups.md#direct) |
| `block` | Активен | Да (отказ) | Да (отказ) | Нет | Нет | Нет | Нет | [Базовые и группы](core-and-groups.md#block) |
| `dns` | Удалён | - | - | - | - | - | - | [Базовые и группы](core-and-groups.md#dns) |
| `socks` | Активен | Да | Да (SOCKS5 / UoT) | Нет | Нет | Нет | Да | [Базовые и группы](core-and-groups.md#socks) |
| `http` | Активен | Да | Нет | Опц. | Нет | Нет | Нет | [Базовые и группы](core-and-groups.md#http) |
| `select` (`selector`) | Активен | По участнику | По участнику | - | - | - | - | [Базовые и группы](core-and-groups.md#selector) |
| `auto` (`urltest`) | Активен | По участнику | По участнику | - | - | - | - | [Базовые и группы](core-and-groups.md#urltest) |
| `chain` | Активен | По цепочке | По цепочке | - | - | - | - | [Базовые и группы](core-and-groups.md#chain) |
| `bridge` | Схема | - | - | Нет | Нет | Нет | Нет | [Базовые и группы](core-and-groups.md#bridge) |
| `vless` | Активен | Да | Да (`xudp` / `packetaddr` / raw) | Опц. (вкл. REALITY/uTLS) | Да (вкл. `xhttp`) | Да | Нет | [Прокси-протоколы](proxy-protocols.md#vless) |
| `vmess` | Активен | Да | Да (chunk / `xudp` / `packetaddr`) | Опц. | Да (вкл. `xhttp`) | Да | Нет | [Прокси-протоколы](proxy-protocols.md#vmess) |
| `trojan` | Активен | Да | Да | Опц. | Да (вкл. `xhttp`) | Да | Нет | [Прокси-протоколы](proxy-protocols.md#trojan) |
| `shadowsocks` | Активен | Да | Да (нативный / UoT) | Опц. | Нет | Да | Да | [Прокси-протоколы](proxy-protocols.md#shadowsocks) |
| `anytls` | Активен | Да | Да (через встроенный UoT) | Обяз. | Нет | Встроенный пул | Встроенный | [Прокси-протоколы](proxy-protocols.md#anytls) |
| `shadowtls` | Активен (v2/v3) | Да | Да (туннель поверх TCP) | Обяз. | Нет | Нет | Нет | [Прокси-протоколы](proxy-protocols.md#shadowtls) |
| `naive` | Активен (H2/H3) | Да | Да (только при UoT) | Обяз. | Нет | Встроенный (H2/H3) | Да | [Прокси-протоколы](proxy-protocols.md#naive) |
| `snell` | Активен (v4/v5/v6) | Да | Да | Нет (свой слой) | Нет | Пул (`reuse`) | Схема (v4/v5) | [Прокси-протоколы](proxy-protocols.md#snell) |
| `ssh` | Схема | - | - | Нет | Нет | Нет | Нет | [Прокси-протоколы](proxy-protocols.md#ssh) |
| `tor` | Схема | - | - | Нет | Нет | Нет | Нет | [Прокси-протоколы](proxy-protocols.md#tor) |
| `sudoku` | Схема | - | - | - | - | - | - | [Прокси-протоколы](proxy-protocols.md#sudoku) |
| `hysteria2` | Активен | Да | Да (QUIC datagram) | Обяз. | Нет (QUIC/H3) | Встроенный (QUIC) | Нет | [QUIC и туннели](quic-and-tunnels.md#hysteria2) |
| `hysteria` | Удалён (ошибка `check`) | - | - | Обяз. | Нет (QUIC) | - | Нет | [QUIC и туннели](quic-and-tunnels.md#hysteria) |
| `tuic` | Активен (v5) | Да | Да (`native` / `quic` / `udp_over_stream`) | Обяз. | Нет (QUIC) | Встроенный (QUIC) | Через `udp_over_stream` | [QUIC и туннели](quic-and-tunnels.md#tuic) |
| `masque` | Активен | Да | Да (IP-туннель) | Опц. / профиль | Нет (H3/H2) | Встроенный | Нет | [QUIC и туннели](quic-and-tunnels.md#masque) |
| `mieru` | Активен (v3) | Да | Да | Нет (свой шифр) | TCP / UDP | Схема | Нет | [QUIC и туннели](quic-and-tunnels.md#mieru) |
| `tewfai` | Активен | Да | Да | Опц. (вкл. REALITY) | TCP / HTTP (`xhttp`/`ws`/`grpc`/`httpupgrade`) / QUIC | Встроенный | Нет | [QUIC и туннели](quic-and-tunnels.md#tewfai) |
| `fptn` | Активен | Да | Да (IP-туннель) | Встроенный | WebSocket | Встроенный | Нет | [QUIC и туннели](quic-and-tunnels.md#fptn) |
| `mtproto` | Активен | Да | Нет | Опц. (авто для `telegram-ws`) | Свой фрейминг / WS | Нет | Нет | [QUIC и туннели](quic-and-tunnels.md#mtproto) |
| `openconnect` | Активен | Да | Да (при `ip: true` / `esp` / `dtls`) | Обяз. | CSTP / DTLS / ESP | Встроенный | Нет | [QUIC и туннели](quic-and-tunnels.md#openconnect) |
| `trusttunnel` | Активен | Да | Да (плюс ICMP) | Обяз. | Нет (H2/H3) | Встроенный (H2/H3) | Нет | [QUIC и туннели](quic-and-tunnels.md#trusttunnel) |
| `wdtt` | Активен | Да | Да (IP-туннель) | DTLS/SRTP/TURN | TURN / WebRTC | Встроенный | Нет | [QUIC и туннели](quic-and-tunnels.md#wdtt) |
| `wireguard` | Удалён (в Legacy `outbounds`; используйте `upstreams` / `endpoints`) | - | - | - | - | - | - | [QUIC и туннели](quic-and-tunnels.md#wireguard-endpoints) |
| `desync` | Активен | Да | Да | Нет | Нет | Нет | Нет | [Десинхронизация (`desync`)](desync.md) |

## Туннельные эндпоинты в `upstreams` (Legacy `endpoints`)

В `tachyon/v1` YAML следующие L3-туннели объявляются непосредственно в общем списке `upstreams` (при компиляции конфига движок автоматически выделяет их во внутренние конечные точки `endpoints`; в Legacy JSON они задаются в корневом массиве `endpoints`). Они регистрируются в таблице маршрутизации по своему `id` (`tag`), поддерживают TCP и UDP и могут указываться в `routing.rules`, `select` (`selector`), `auto` (`urltest`), `chain` и `via` (`detour`):

| Тип (`upstreams[].type` / `endpoints[].type`) | Статус в runtime | TCP | UDP | Подробное описание |
|---|---|---|---|---|
| `wireguard` (алиас `awg`) | Активен (включая AmneziaWG 2.0/3.x) | Да | Да | [Конечные точки (`endpoints`)](../endpoints.md), [заметка о миграции](quic-and-tunnels.md#wireguard-endpoints) |
| `openvpn-client` | Активен (`mode: static_key`) | Да | Да | [Конечные точки (`endpoints`)](../endpoints.md), [сводка OpenVPN](quic-and-tunnels.md#openvpn-client) |
| `tailscale` | Активен (userspace mesh + DERP + exit node) | Да | Да | [Конечные точки (`endpoints`)](../endpoints.md), [сводка Tailscale](quic-and-tunnels.md#tailscale) |
| `openconnect` (режим системного туннеля / `endpoints`) | Схема (в `endpoints`); для работы используйте клиентский `upstreams[].type: openconnect` | - | - | [OpenConnect](quic-and-tunnels.md#openconnect) |

## Общие поля и строгая валидация

1. **Строгая проверка ключей.** Любое неизвестное поле в объекте апстрима приводит к ошибке проверки конфигурации (`tachyon-core check`).
2. **Параметры подключения (`dialer` / `dial`).** Все сетевые апстримы (кроме `block`, `select`/`selector`, `auto`/`urltest`, `chain`, `bridge`) принимают плоские поля диалера: `via` (`detour`), `bind_interface`, `inet4_bind_address`, `inet6_bind_address`, `bind_address_no_port`, `protect_path`, `routing_mark`, `reuse_addr`, `netns`, `connect_timeout`, `tcp_fast_open`, `tcp_multi_path`, `disable_tcp_keep_alive`, `tcp_keep_alive`, `tcp_keep_alive_interval`, `udp_fragment`, `domain_resolver`, `network_strategy`, `network_type`, `fallback_network_type`, `fallback_delay`, `domain_strategy`, `tcp_profile`, `ip_ttl`, `tcp_mss`, `tcp_rcvbuf`, `preconnect`, `warm_pool`, `fragment`, `tcp_fragment`, `finalmask`, а также ссылку на профиль `dial: <name>`. Полный справочник этих полей приведён в [Общих объектах конфигурации](../common-objects.md).
3. **Общие поля QUIC.** Апстримы `hysteria2`, `hysteria`, `tuic`, `trusttunnel` дополнительно принимают плоские параметры QUIC: `idle_timeout`, `keep_alive_period`, `stream_receive_window`, `connection_receive_window`, `max_concurrent_streams`, `initial_packet_size`, `disable_path_mtu_discovery`, `quic_migration`, `quic_rebind_interval`.
4. **Наследование `routing.default_mark` и `routing.default_interface`.** Если у апстрима не заданы собственные `routing_mark` или `bind_interface`, они автоматически наследуются из глобальных настроек секции `routing` (`route` в Legacy JSON).
