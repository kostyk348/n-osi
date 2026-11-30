# N-OSI — Network-Object / NeWS OSI

[![CI](https://github.com/kostyk348/n-osi/actions/workflows/ci.yml/badge.svg)](https://github.com/kostyk348/n-osi/actions/workflows/ci.yml)

Пятиуровневый стек, спроектированный как альтернатива эталонной модели OSI и
текущему IP-стеку: идентичность и целостность идут **снизу вверх**, мобильный
интерфейс (NeWS) живёт наверху в жёсткой песочнице. Не «доработка 7 уровней»,
а строгая модель с проверяемым инвариантом на каждом уровне.

| Уровень | Название | Инвариант (чего не может случиться) |
|---|---|---|
| L1 | Physical & Guarded Link | битый кадр не попадает в память узла |
| L2 | Crypto-Identity & Credit Mesh | нельзя отправить анонимно, подменить адрес или залить сверх кредитов |
| L3 | Capability & Causal State Bus | нельзя действовать без Capability и нельзя проиграть старую капсулу |
| L4 | Deterministic Compute & Policy | вычисление не выходит за бюджет и не нарушает интерлоки |
| L5 | NeWS Spatial & Reactive Surface | код интерфейса не трогает сеть/диск — только сцена и типизированные события |

## Состав репозитория (8 крейтов, ноль внешних зависимостей в ядре)

| Крейт | Уровень | Что внутри |
|---|---|---|
| `nosi-l1-link` | L1 | Frame (CRC32, magic, flags), GuardedLink: oversize/jabber/zero-trust |
| `nosi-l2-mesh` | L2 | Ed25519-идентичность (`id = sha256(pub)`), X25519-сессии, ChaCha20-Poly1305, кредиты, хэндшейк v2 с pin-каталогом |
| `nosi-l3-capsule` | L3 | State Capsule v2 (124-байтный заголовок), **подписанные Capability** (владелец ресурса), ReplayGuard |
| `nosi-l4-compute` | L4 | декларативные правила, интерлоки fail-closed, watchdog, журнал + state_hash |
| `nosi-l5-surface` | L5 | микро-ВМ (8 опкодов, топливо, стек ≤16), SoA-сцена, дельты по 10 байт |
| `nosi-carrier` | транспорт | **UDP-карриер**: N-OSI поверх обычного интернета (одна датаграмма = один L2-конверт) |
| `nosi-daemon` | склейка | **демон M3**: цикл TUN ↔ капсулы ↔ карриер, CAP-обмен правами по защищённому каналу, TOFU-закрепление пиров (флаг `--tofu`), кредиты, replay на приёме; бинарник `nosi-tund` |
| `nosi-tun` | адаптер | **TUN Linux**: виртуальный интерфейс `nosi0` (ioctl TUNSETIFF), IP-стек не трогается |
| `nosi-node` | демо | полный путь «кнопка Пуск» + интеграционные тесты |

## Поднятие туннеля на Linux (два узла)

```bash
cargo build --release -p nosi-daemon
# узел A (root/CAP_NET_ADMIN):
sudo target/release/nosi-tund --bind 0.0.0.0:40817 --tun nosi0 --key-hex <64hex> --peer <B_IP>:40817 --tofu &
sudo ip addr add 10.66.0.1/30 dev nosi0 && sudo ip link set nosi0 mtu 1400 up
# узел B — зеркально (10.66.0.2, --peer <A_IP>:40817)
# проверка: ping 10.66.0.2   → капсула 125 Б + подписанное право → ChaCha20-Poly1305 → UDP → обратно
```

## Быстрый старт

```bash
cargo test --workspace        # 57 тестов — все инварианты уровней
cargo run -p nosi-node        # трасса L5→L3→L2→L1→L3→L4→L5 с числами
cargo test --release -p nosi-l3-capsule -- --ignored --nocapture   # бенч: 68 нс/капсула
cargo test --release -p nosi-carrier -- --ignored --nocapture      # бенч: 535 Мбит/с наивного карриера (loopback, 1200 Б)
```

CI гоняет тесты на ubuntu и windows, плюс отдельная задача под root создаёт
реальный TUN-интерфейс `nosi0` на ubuntu-раннере (ioctl TUNSETIFF — проверено
живьём, не заглушка).

## Статус вех

| Веха | Состояние |
|---|---|
| M0 скелет, инварианты | ✅ |
| M1 bootstrap: каталог пиров, хэндшейк, кредиты | ✅ |
| M2 крипта: Ed25519 + X25519 + ChaCha20-Poly1305, подписанные Capability | ✅ |
| M3 ч.1 UDP-карриер + TUN-адаптер + CI | ✅ |
| M3 ч.2 демон-склейка: ядро цикла TUN ↔ капсулы ↔ карриер (roundtrip через UDP, fake-TUN) | ✅ |
| M3 ч.3 бинарник `nosi-tund` + e2e в CI: два реальных TUN, ping через оверлей — **0% потерь, ~0.03 мс** | ✅ |
| M3 ч.4 надёжность: ретрансмиты ≤3 на явных часах, пакетный ACK, **возврат кредитов по ACK**, дубликаты гасятся replay'ем | ✅ (детерминированные тесты; симуляция потерь 30% — M4) |
| M4 HTTP-мост: сайты из обычного браузера | план |
| M5 raw-Ethernet L1 (LAN без IP), нормализация трафика | план |

## Приватный транспорт между своими узлами

Демон-склейка (M3) переносит IP-трафик своих устройств через шифрованный
оверлей: TUN → капсулы → UDP-карриер. Ядро проверено живым roundtrip'ом
через реальные UDP-сокеты (fake-TUN, обе стороны). E2E-шифрование по
построению, управление потоком кредитами (без bufferbloat, без SYN-флуда),
узел отвечает только подписанному пиру из каталога (zero-trust по конструкции,
устойчивость к активному зондированию). Устойчивость к классификации трафика —
отдельный трек в M5: нормализация размеров пакетов, shaping, cover-трафик,
multi-path релеи — инженерный разбор в `SOLUTION.md`, §10.

**LAN без IP-слоя (M5):** в пределах одного физического L2-домена (общий
коммутатор, VLAN дата-центра, арендованный оператором L2-канал, своё
волокно/радио) стек работает поверх сырых Ethernet-кадров — ни IP, ни ARP,
ни DNS не существуют, адресация по ключам. Через чужой транзит такой режим
физически невозможен — там носителем и является чужая IP-сеть; возможна только
инкапсуляция (UDP-карриер).

## Ответ на главный вопрос ТЗ

Какой слой проектировать первым: **L2/L3** — без крипто-адресации и Capability
верхние уровни нечем проверять. L5 (сцена) зависит от капсул, а не наоборот.

## Лицензия

AGPL-3.0-or-later. Код открыт, включая сетевые/SaaS-развёртывания: любой, кто
берёт этот код и что-то на нём зарабатывает, обязан опубликовать свои изменения.

Честная оговорка: лицензия защищает код и производные работы, но не идею как
таковую — идею независимо реализовать нельзя запретить ничем. Защита приоритета
здесь — публичная история коммитов этого репозитория.

## English (short)

N-OSI is a 5-layer stack designed as a strict replacement for the classic OSI
model and the IP stack: Ed25519 cryptographic identity and credit-based flow
control at L2, owner-signed capabilities with replay protection at L3,
deterministic compute with hard interlocks at L4, and a sandboxed NeWS-style
reactive surface at L5. M3 ships a UDP carrier (N-OSI over the plain internet)
and a Linux TUN adapter. Every layer invariant is enforced by a test (47 tests,
CI on ubuntu/windows + root TUN bring-up). License: AGPL-3.0-or-later.
