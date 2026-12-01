# Changelog

Все заметные изменения N-OSI. Формат — по мотивам Keep a Changelog, версии — SemVer.

## [0.2.0] — в работе

### Добавлено
- **Транзитная маршрутизация (M5 ч.3)**: капсулы, хэндшейк и HTTP-мост идут через
  промежуточные узлы: `[MSG_RELAY][ttl u8][dst u64][вложенная датаграмма]`, следующий
  хоп — XOR-ближайший среди сессий, TTL=8 от петель, релей видит только непрозрачные
  конверты. Тест: цепь A—B—C без прямого канала, HTTP в обе стороны через B.

## [0.1.0] — первый релиз

### Добавлено
- **L1**: кадр `magic|flags|link_id|seq|len|payload|crc32`, GuardedLink (oversize,
  jabber, zero-trust), raw-Ethernet носитель (EtherType 0x88B5, AF_PACKET) — LAN без IP.
- **L2**: Ed25519-идентичность (`id = sha256(pub)[0..8]`), X25519-сессии,
  ChaCha20-Poly1305, подписанный хэндшейк v2 (пин-каталог, TOFU), кредитный flow-control,
  ретрансмиссии ≤3, пакетный ACK с возвратом кредитов, адаптивный RTT.
- **L3**: капсула 125 Б, Capability подписана владельцем ресурса (resource/op/uses/ttl),
  ReplayGuard, строгие схемы `SCHEMA_TUN_PKT` и `SCHEMA_HTTP` (чанкинг 60 КБ).
- **L4**: декларативные правила, fail-closed интерлоки, бюджет вычислений, журнал.
- **L5**: микро-ВМ сцены (8 опкодов, топливо), SoA-граф, дельты событий, песочница.
- **Демон `nosi-tund`**: TUN-оверлей; HTTP-мост `--serve`/`--bridge`; мультипир
  (per-peer туннели/replay/ACK); TTL-гигиена частичных сообщений; `--eth` (LAN без IP);
  **веб-панель** `--ui` (localhost, тёмный дашборд, обновление 800 мс).
- **`EthMedium` + `PeerAddr`**: один код демона поверх UDP и raw-Ethernet.
- Демо `bridge-demo` (без root и TUN, любая ОС): сайт 127.0.0.1:8098 + панель :8099.
- **67 тестов**; CI: ubuntu+windows, root-TUN, root-AF_PACKET, tun-e2e, eth-e2e.
- Документация: `docs/ARCHITECTURE.md` (полная спецификация), `README.md` + `README.en.md`.

### Известные ограничения
- TUN и raw-Ethernet — Linux (root/CAP_NET_ADMIN/CAP_NET_RAW); Windows — демо и панель.
- Mesh/DHT-маршрутизация, релеи, нормализация трафика — в работе (M5 ч.3).
- NeWS-клиент (окно рендера сцены) — M6.
