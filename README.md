<div align="center">

# 🌐 N‑OSI

**Network‑Object / NeWS OSI — пятиуровневый стек вместо TCP/IP**

Cryptographic identity · owner‑signed capabilities · credit flow control · deterministic compute · sandboxed UI

[![CI](https://github.com/kostyk348/n-osi/actions/workflows/ci.yml/badge.svg)](https://github.com/kostyk348/n-osi/actions/workflows/ci.yml)
![tests](https://img.shields.io/badge/tests-73%20passed-37e0b0)
![ci jobs](https://img.shields.io/badge/CI%20jobs-9-2f81f7)
[![pages](https://img.shields.io/badge/site-kostyk348.github.io%2Fn--osi-0093a5)](https://kostyk348.github.io/n-osi/)
![layers](https://img.shields.io/badge/layers-L1…L5-6aa9ff)
![transport](https://img.shields.io/badge/transport-UDP%20%C2%B7%20raw--Ethernet-ffb454)
![license](https://img.shields.io/badge/license-AGPL--3.0-ff5d6c)

[Спецификация](docs/ARCHITECTURE.md) · [Запуск на Linux](docs/LINUX.md) · [Решения (SOLUTION)](SOLUTION.md) · [English](README.en.md)

</div>

---

Сайт: [kostyk348.github.io/n-osi](https://kostyk348.github.io/n-osi/)

## Запуск за одну команду

```bash
# Linux: узел + панель 127.0.0.1:8099 (TUN под root, без root — UDP)
git clone https://github.com/kostyk348/n-osi && cd n-osi && cargo build --release -p nosi-daemon
./scripts/nosi-start.sh
```

```bat
:: Windows: узел по UDP + панель (TUN не нужен)
nosi.cmd
```

Ключ узла создаётся сам, `nosi-tund --version` покажет версию, `--config nosi.toml` берёт настройки из файла, `--doctor` проверит
окружение, `--help` покажет флаги. `./scripts/install.sh` ставит бинарь в PATH и systemd-юнит.
Подробнее — [`docs/QUICKSTART.md`](docs/QUICKSTART.md).

> **Идея в одном абзаце.** В TCP/IP безопасность навешивают сверху: адрес верят на слово,
> поток регулируют догадками, приложение тащит крипту и авторизацию. В N‑OSI всё наоборот —
> **идентичность и целостность идут снизу вверх**: адрес узла *является* криптоключом,
> действие без подписанного права физически не проходит, переполнить приёмник нельзя
> по конструкции, а код интерфейса живёт в песочнице и не трогает сеть.

```
      ┌──────────────────────────────────────────────┐
  L5  │ NeWS Spatial & Reactive Surface              │  сцена, дельты событий, песочница
      ├──────────────────────────────────────────────┤
  L4  │ Deterministic Compute & Policy               │  бюджет тактов, fail-closed интерлоки
      ├──────────────────────────────────────────────┤
  L3  │ Capability & Causal State Bus                │  капсула 125 Б: право + seq + подпись
      ├──────────────────────────────────────────────┤
  L2  │ Crypto-Identity & Credit Mesh                │  адрес=ключ · ChaCha20 · кредиты
      ├──────────────────────────────────────────────┤
  L1  │ Physical & Guarded Link                      │  кадр + CRC32 · UDP · raw-Ethernet
      └──────────────────────────────────────────────┘
```

## 🧱 Инварианты уровней

| Уровень | Название | Чего **не может** случиться |
|:--:|---|---|
| **L1** | Physical & Guarded Link | кадр с битым CRC, сверхлимитный или «jabbering» не попадает в память узла |
| **L2** | Crypto‑Identity & Credit Mesh | нельзя отправить анонимно, подменить адрес или залить приёмник сверх кредитов |
| **L3** | Capability & Causal State Bus | нельзя действовать без подписанного владельцем права; старый пакет отбрасывается |
| **L4** | Deterministic Compute & Policy | вычисление не выходит за бюджет тактов/памяти и не нарушает интерлоки |
| **L5** | NeWS Spatial & Reactive Surface | код интерфейса не трогает сеть, диск или чужой контекст |

**Каждый инвариант закреплён тестом.** Их 71 — от битого CRC до e2e‑сайта через шифрованный
оверлей и кабеля без IP между узлами.

## ✨ Что уже работает (проверено в CI, не «план»)

| Возможность | Пруф |
|---|---|
| 🔐 Крипто‑адресация Ed25519/X25519 + ChaCha20‑Poly1305, молчащий хэндшейк (anti‑probing) | 15 тестов L2 |
| 🎫 **Capability**: действие несёт подписанное владельцем право (ресурс/op/uses/ttl) | тесты L3 |
| 🔁 Ретрансмиссии + пакетный ACK + **возврат кредитов** + адаптивный RTT | 30% потерь пережиты: 27/30, 3 честно посчитаны |
| 🌍 **UDP‑карриер**: N‑OSI поверх обычного интернета, dual‑stack | bench 535 Мбит/с loopback |
| 🛠 **TUN‑оверлей**: `ping` и сайты через капсулы, IP‑стек не тронут | CI: два TUN, ping 0% потерь |
| 🖥 **Сайт из обычного браузера**: `--serve` + `--bridge` | CI: `curl` получает страницу через оверлей |
| 👥 **Многопользовательский демон**: несколько пиров, адресные ответы, раздельные req_id | тест: B и C с одинаковым req_id получают каждый своё |
| 📦 **Чанкинг**: ответы >64 КБ | 200 КБ бит‑в‑бит |
| 🧹 Гигиена: TTL недособранных сообщений, адаптивный таймаут | тесты |
| 📏 **Нормализация длин**: капсулы паддятся до бакетов (128…1400, далее ×1024) — размеры не выдают содержимое | тест: конверты из бакетов, payload бит‑в‑бит |
| 🔌 **raw‑Ethernet**: LAN **без IP вообще** (EtherType 0x88B5, AF_PACKET) | CI: veth‑пара, `inet` на кабеле = 0 |
| 🧩 Носитель‑агностицизм: `PeerAddr = udp://… | eth://…` | один демон поверх обоих |
| 📊 **Веб‑панель** (`--ui`): живое состояние узла | скриншоты ниже |

## 🖥 Панель состояния

<div align="center">

![Панель N-OSI](docs/screenshot-ui-top.png)
![Панель N-OSI — пиры](docs/screenshot-ui-peers.png)

</div>

Панель поднимается одной строкой: `nosi-tund ... --ui 127.0.0.1:8099` — тёмный дашборд
с адресом узла, носителем, туннелями, счётчиками потерь и кредитов, обновление 800 мс,
слушает только localhost.

## 🚀 Быстрый старт

```bash
git clone https://github.com/kostyk348/n-osi && cd n-osi

cargo test --workspace        # 71 тест — инварианты всех уровней
cargo run -p nosi-node        # трасса L5→L3→L2→L1→L3→L4→L5 с числами

# демо «сайт через оверлей + панель», без root и без TUN (любая ОС):
cargo run -p nosi-daemon --example bridge-demo
#  → сайт:   http://127.0.0.1:8098/
#  → панель: http://127.0.0.1:8099/
```

### Туннель между двумя машинами (Linux, root)

```bash
cargo build --release -p nosi-daemon
# узел A:
sudo target/release/nosi-tund --bind 0.0.0.0:40817 --tun nosi0 \
     --key-hex <64hex> --peer <B_IP>:40817 --tofu --ui 127.0.0.1:8099
sudo ip addr add 10.66.0.1/30 dev nosi0 && sudo ip link set nosi0 mtu 1400 up
# узел B — зеркально: 10.66.0.2, --peer <A_IP>:40817
ping 10.66.0.2     # каждый пакет: капсула + право + ChaCha20 → UDP → обратно
```

### Сайт через оверлей (браузер)

```bash
# на сервере B:            --serve /var/www/site
# на клиенте A:            --bridge 127.0.0.1:8080
curl http://127.0.0.1:8080/    # GET-капсула → туннель → сервер → ответ
```

### Один шаг: демо в network namespaces (кабель без единого IP)

```bash
sudo scripts/netns-demo.sh target/release/nosi-tund
# IPv4-адресов на кабеле: сторона A = 0, сторона B = 0
# 2 packets transmitted, 2 received; сайт "the cable has no IP"
```

Подробная инструкция (ноутбук, интернет через UDP, три машины с транзитом):
**[docs/LINUX.md](docs/LINUX.md)**.

### LAN без IP (кабель / общий коммутатор)

```bash
# на обоих узлах, root/CAP_NET_RAW; адресация — криптоключами, IP не нужен:
sudo nosi-tund --eth eth0 --no-tun --key-hex <hex64> --tofu \
     --serve /srv/site   # на одном
sudo nosi-tund --eth eth0 --no-tun --key-hex <hex64> --tofu \
     --bridge 127.0.0.1:8080 --ui 127.0.0.1:8099   # на другом
```

## 🗂 Состав (10 крейтов, чистый Rust)

| Крейт | Уровень | Что внутри |
|---|---|---|
| `nosi-l1-link` | L1 | кадр (magic/CRC32/лимиты), GuardedLink: oversize, jabber, zero‑trust |
| `nosi-l2-mesh` | L2 | Ed25519‑идентичность (`id = sha256(pub)`), X25519, ChaCha20‑Poly1305, кредиты, хэндшейк v2 |
| `nosi-l3-capsule` | L3 | капсула 125 Б, **подписанные Capability**, ReplayGuard, схемы TUN/HTTP |
| `nosi-l4-compute` | L4 | правила, fail‑closed интерлоки, watchdog, журнал + state_hash |
| `nosi-l5-surface` | L5 | микро‑ВМ (топливо), SoA‑сцена, дельты событий |
| `nosi-carrier` | носитель | UDP‑карриер, LossyCarrier (тесты потерь), EthMedium |
| `nosi-eth` | носитель | raw‑Ethernet AF_PACKET (EtherType 0x88B5), queue‑носитель для тестов |
| `nosi-tun` | адаптер | TUN Linux (TUNSETIFF), dup‑fd для reader/writer |
| `nosi-daemon` | склейка | демон, туннели, ретрансмиссии, HTTP‑мост, GUI‑панель, бинарник `nosi-tund` |
| `nosi-node` | демо | путь «кнопка Пуск» сквозь все уровни |

## 🧪 CI (5 задач, все зелёные)

| Задача | Что доказывает |
|---|---|
| `test` (ubuntu + windows) | 71 тест на двух ОС |
| `tun-root` | реальный TUN `nosi0` создаётся ioctl‑ом |
| `tun-e2e` | два демона, `ping` через оверлей + `curl` сайта |
| `eth-root` | настоящий AF_PACKET на veth‑паре |
| `eth-e2e` | сайт через raw‑Ethernet: `inet` на кабеле = 0 |

```bash
cargo test --release -p nosi-l3-capsule -- --ignored --nocapture   # bench: 68 нс/капсула
cargo test --release -p nosi-carrier -- --ignored --nocapture      # bench: 535 Мбит/с loopback
```

## 🗺 Дорожная карта

- ✅ **M0–M4** — все пять уровней, UDP‑носитель, TUN, надёжность, HTTP‑мост, мультипир, гигиена
- ✅ **M5 ч.1–2** — raw‑Ethernet, LAN без IP, носитель‑агностичный демон, GUI‑панель
- ✅ **M5 ч.3** — **транзит через relay**: капсулы A→B→C, обёртка [ttl|dst|inner], XOR-ближайший хоп, релей не видит содержимого
- ✅ **M5 ч.4** — **gossip-обнаружение**: узел узнаёт пиров дальше соседей (id+адрес) и сам инициирует хэндшейк через транзит; mesh собирается сам
- ✅ **M5 ч.5** — **нормализация длин** (паддинг до бакетов, флаг PADDED, обратно прозрачно)
- 🔧 **M5 ч.6** — DHT-бакеты по XOR-префиксам (таблица O(log N))
- 🔧 **M6** — NeWS‑клиент/DE: вынесен в отдельный репозиторий **[nosi-news](https://github.com/kostyk348/nosi-news)** — рендер сцены, шелл, каркас WM

Полные байтовые форматы и модель угроз: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## ⚖️ Лицензия

**AGPL‑3.0‑or‑later.** Любой, кто берёт код — включая сетевые/SaaS‑развёртывания — обязан
опубликовать свои изменения. Честная оговорка: лицензия защищает код, но не идею;
защита приоритета — публичная история коммитов этого репозитория.
