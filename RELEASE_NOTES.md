# N-OSI v0.1.0 — первый релиз

## Русский

**Первый публичный релиз пятиуровневого стека N‑OSI** (Network‑Object / NeWS OSI): полная
реализация всех пяти уровней, два носителя и работающий HTTP‑мост.

### Что внутри
- **L1** кадр с CRC32 и GuardedLink (oversize, jabber, zero‑trust) + **raw‑Ethernet**
  носитель (EtherType 0x88B5, AF_PACKET).
- **L2** крипто‑адресация: Ed25519 (`id = sha256(pub)[0..8]`), X25519‑сессии,
  ChaCha20‑Poly1305, подписанный хэндшейк v2, pin‑каталог/TOFU, **кредитный flow‑control**.
- **L3** капсула 125 Б с **Capability**, подписанной владельцем ресурса, replay‑защитой
  и строгими схемами (`SCHEMA_TUN_PKT`, `SCHEMA_HTTP`).
- **L4** детерминированный вычислитель: бюджет тактов, fail‑closed интерлоки.
- **L5** микро‑ВМ сцены: SoA‑граф, дельты событий, песочница.
- **Демон `nosi-tund`**: TUN‑оверлей, HTTP‑мост (`--serve`/`--bridge`), мультипир,
  ретрансмиссии ≤3, пакетный ACK с возвратом кредитов, адаптивный RTT, TTL‑гигиена,
  **веб‑панель** (`--ui`), режим `--eth` (LAN **без IP**).
- **67 тестов**, 5 задач CI (ubuntu/windows, root‑TUN, root‑AF_PACKET, два e2e).

### Доказательства
- `ping` через оверлей: 0% потерь на двух реальных TUN (CI).
- Сайт из браузера через оверлей: `curl` получает страницу и 404 (CI).
- Канал с 30% потерь: 27/30 доставлено, 3 честно посчитаны.
- Ответ 200 КБ собирается из чанков бит‑в‑бит.
- LAN без IP: veth‑пара, ни одного `inet`, сайт отдаётся (CI).

### Ограничения (честно)
- TUN и raw‑Ethernet — только Linux (root/CAP_NET_ADMIN/CAP_NET_RAW).
- Маршрутизация mesh/DHT, релеи и нормализация трафика — следующая веха (M5 ч.3).
- NeWS‑клиент (окно рендера сцены) — M6.

Лицензия: **AGPL‑3.0‑or‑later**.

## English

**First public release of the five-layer N‑OSI stack** (Network‑Object / NeWS OSI): a full
implementation of all five layers, two media and a working HTTP bridge.

### Included
- **L1** CRC32 frame + GuardedLink (oversize, jabber, zero‑trust) and a **raw‑Ethernet**
  medium (EtherType 0x88B5, AF_PACKET).
- **L2** cryptographic addressing: Ed25519 (`id = sha256(pub)[0..8]`), X25519 sessions,
  ChaCha20‑Poly1305, signed handshake v2, pin catalog/TOFU, **credit-based flow control**.
- **L3** 125‑byte capsule with an **owner‑signed Capability**, replay protection and strict
  schemas (`SCHEMA_TUN_PKT`, `SCHEMA_HTTP`).
- **L4** deterministic compute: instruction budget, fail‑closed interlocks.
- **L5** scene micro‑VM: SoA graph, event deltas, sandbox.
- **`nosi-tund` daemon**: TUN overlay, HTTP bridge (`--serve`/`--bridge`), multi-peer,
  ≤3 retransmissions, batched ACK with credit refund, adaptive RTT, TTL hygiene,
  **web dashboard** (`--ui`), `--eth` mode (IP‑less LAN).
- **67 tests**, 5 CI jobs (ubuntu/windows, root TUN, root AF_PACKET, two e2e).

### Proof
- Overlay `ping`: 0% loss across two real TUNs (CI).
- A website from a normal browser through the overlay (CI, `curl`).
- 30%‑loss channel: 27/30 delivered, 3 honestly accounted.
- A 200 KB response reassembled bit‑exact from chunks.
- IP‑less LAN: veth pair, zero `inet` addresses, site served (CI).

### Limitations (honest)
- TUN and raw‑Ethernet are Linux‑only (root/CAP_NET_ADMIN/CAP_NET_RAW).
- Mesh/DHT routing, relays and traffic normalization — next milestone (M5 p.3).
- NeWS client (scene renderer window) — M6.

License: **AGPL‑3.0‑or‑later**.
