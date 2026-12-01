# Запуск N-OSI на своём Linux-ноутбуке

Здесь — «попробовать по-настоящему», не ломая обычный интернет: всё, что делает
демон, происходит в отдельном netns или на oверлее поверх UDP; системный стек
и физические интерфейсы не трогаются.

## 0. Сборка

```bash
git clone https://github.com/kostyk348/n-osi && cd n-osi
cargo build --release -p nosi-daemon
cargo test --workspace            # 71 тест, ~15 c
```

Бинарник: `target/release/nosi-tund`. Нужен только Linux (TUN/AF_PACKET);
для демо без root — `cargo run -p nosi-daemon --example bridge-demo` (сайт :8098, панель :8099).

## 1. Два узла «по проводу» без единого IP (демо)

```bash
sudo scripts/netns-demo.sh target/release/nosi-tund
```

Что делает: создаёт veth-«кабель» между двумя netns, **не присваивает кабелю ни одного
IPv4-адреса** (проверяется `grep -c inet` = 0), поднимает по демону на каждом конце
(EtherType 0x88B5), внутри namespace даёт приложениям привычный IP-стек на TUN-оверлее
и гоняет `ping` + сайт через HTTP-мост.

Ожидаемый вывод: `IPv4-адресов на кабеле: сторона A = 0, сторона B = 0`, `2 packets
transmitted, 2 received`, строка сайта `the cable has no IP`.

## 2. Два узла через обычный интернет (UDP-карриер, dual-stack)

Машина A (сервер) и машина B (клиент), у обеих есть IP до интернета — N-OSI едет
внутри UDP, стандартный стек не тронут:

```bash
# на A:
sudo target/release/nosi-tund --bind 0.0.0.0:40817 --tun nosi0 \
     --key-hex $(openssl rand -hex 32) --tofu --serve /srv/site --ui 127.0.0.1:8099
sudo ip addr add 10.66.0.1/30 dev nosi0 && sudo ip link set nosi0 mtu 1400 up

# на B (адрес A подставить):
sudo target/release/nosi-tund --bind 0.0.0.0:40818 --tun nosi1 \
     --key-hex $(openssl rand -hex 32) --tofu --peer A_IP:40817 \
     --bridge 127.0.0.1:8080 --ui 127.0.0.1:8099
sudo ip addr add 10.66.0.2/30 dev nosi1 && sudo ip link set nosi1 mtu 1400 up

ping 10.66.0.1
curl http://127.0.0.1:8080/         # сайт с A через шифрованный оверлей
```

## 3. Три машины: транзит и самосборка mesh

A ← B → C: если A и C не видят друг друга напрямую, B пробрасывает капсулы
(relay TTL=8), а gossip-обнаружение само находит пиров дальше соседей.

```bash
# B — общий узел (стабильный ключ!), слушает всех:
sudo target/release/nosi-tund --bind 0.0.0.0:40817 --key-hex <K_B> --tofu --serve /srv/site
# A и C: --peer B_IP:40817 --bridge ... (свои ключи)
```

Демон сам обменивается gossip-списками соседей, сам инициирует хэндшейк с
обнаруженными узлами и маршрутизирует через себя — ничего настраивать не нужно.

## 4. LAN/дата-центр без IP на проводе

```bash
# на каждом узле в одном L2-домене (root/CAP_NET_RAW):
sudo target/release/nosi-tund --eth eth1 --no-tun --key-hex <hex32> --tofu \
     --serve /srv/site          # на серверном
sudo target/release/nosi-tund --eth eth1 --no-tun --key-hex <hex32> --tofu \
     --bridge 127.0.0.1:8080 --ui 127.0.0.1:8099   # на клиенте
```

Адресация — криптоключи (id = sha256(pub)[0..8]), на проводе только EtherType 0x88B5.

## 5. «Весь TCP/IP на N-OSI» — что это значит сегодня

- **Провод**: IP не участвует — сырые ethernet-кадры N-OSI (или UDP-инкапсуляция как
  транспорт через чужую сеть).
- **Приложения**: свой IP-стек поверх TUN-оверлея остаётся (так же, как у WireGuard:
  приложения не переписываются), а HTTP-путь (`--bridge`/`--serve`) вообще идёт
  капсулами без IP.
- Полный отказ от TCP/IP внутри машины (POSIX-сокеты на L3-капсулы) — отдельный трек
  M6+: см. `docs/ARCHITECTURE.md` §12; сегодняшний уровень — «IP только внутри
  оверлея, наружу — N-OSI».

## Диагностика

| Симптом | Причина/что делать |
|---|---|
| `AF_PACKET: нужен root/CAP_NET_RAW` | запуск без root; `sudo` или `setcap cap_net_raw+ep` |
| `TUN: нужен root / CAP_NET_ADMIN` | то же + `/dev/net/tun` (`modprobe tun`) |
| демон молчит на --peer | addрec/порт; узел молчит для незнакомых — нужен `--tofu` на обеих сторонах |
| панель не открывается | `--ui` слушает только localhost, порт занят? |
