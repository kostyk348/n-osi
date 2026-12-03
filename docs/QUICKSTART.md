# Быстрый старт N-OSI

Три шага, без чтения спецификации. Полная версия — [`LINUX.md`](LINUX.md).

## Windows

```bat
git clone https://github.com/kostyk348/n-osi && cd n-osi
cargo build --release -p nosi-daemon
nosi.cmd
```

`nosi.cmd` сам создаёт ключ узла (`nosi.key`), поднимает узел по UDP и открывает панель
на <http://127.0.0.1:8099>. TUN на Windows нет — узел работает как сервер/мост/панель.

Проверить окружение: `nosi.cmd --doctor`.

## Linux

```bash
git clone https://github.com/kostyk348/n-osi && cd n-osi
cargo build --release -p nosi-daemon
./scripts/nosi-start.sh            # узел + панель 127.0.0.1:8099
sudo ./scripts/nosi-start.sh       # то же + TUN-интерфейс nosi0
```

Ключ узла — `~/.config/nosi/key` (chmod 600), создаётся один раз.

## Конфиг и служба

Вместо длинной строки флагов — один файл:

```bash
nosi-tund --init            # создаст nosi.toml со свежим ключом (права 600)
nosi-tund --config nosi.toml
nosi-tund --doctor --config nosi.toml
```

Флаги важнее файла: `--config nosi.toml --bind 127.0.0.1:40900` перекроет `bind` из файла.
Лаунчеры (`nosi.cmd`, `scripts/nosi-start.sh`) автоматически берут `./nosi.toml`,
если он рядом.

Поставить как обычную программу (бинарь в PATH + systemd-юнит):

```bash
./scripts/install.sh          # ~/.local/bin + пользовательская служба, без root
sudo ./scripts/install.sh     # /usr/local/bin + системная служба, TUN через CAP_NET_ADMIN
```

Юниты лежат в `packaging/`: `nosi.service` (системный, с TUN) и `nosi-user.service`
(пользовательский, UDP). Конфиг у системной службы — `/etc/nosi/nosi.toml`.

## Две машины

```bash
# узел A: отдаёт каталог по N-OSI (--tofu нужен и здесь — первый контакт)
./scripts/nosi-start.sh --serve ./site --ui 0.0.0.0:8099 --tofu

# узел B: подключается и отдаёт 8080 локально
./scripts/nosi-start.sh --peer A_IP:40817 --bridge 127.0.0.1:8080
curl http://127.0.0.1:8080/            # страница пришла по N-OSI
```

`--tofu` — доверие при первом контакте, **на обеих сторонах**; лаунчеры добавляют его сами,
когда видят `--peer`. Дальше узел помнит ключ пира и работает без флага.

Проверено на Windows: два узла на одной машине (разные ключи через `set NOSI_KEY_FILE=`),
`curl 127.0.0.1:8080` → **HTTP 200, 2693 байта**, в панели `tunnels: 1`.

## Удалённый экран NeWS по N-OSI

Сцена ходит капсулами: галерея NeWS шлёт байты в локальный UDP-мост узла, узел
заворачивает их в подписанные капсулы, второй узел разворачивает обратно.

```bash
# хост: сцена NeWS → мост узла A (NeWS не слушает тот же порт!)
nosi-news --push-scene 127.0.0.1:7201

# узел A: мост сцены
nosi-tund --config nosi.toml --scene 127.0.0.1:7201

# узел B: мост сцены + подключение к A
nosi-tund --config nosi-b.toml --scene 127.0.0.1:7202 --peer A_IP:40817

# зритель на машине B: смотрит мир A
nosi-news --view 127.0.0.1:7202 --seconds 30
```

### Право read на конкретное окно

Сцена и пиксели окна — разные каналы. Окно (`кадр PNG`) фильтруется отдельно:

```bash
nosi-tund --scene 127.0.0.1:7201 --window-allow 42
```

Пусто — все окна проходят; `42` — только окно 42; чужому окну мост отвечает отказом
в лог и не отправляет ни байта (проверено в CI: deny → allow).

### Кому отдавать сцену

По умолчанию мост отдаёт сцену всем поднятым туннелям. Чтобы ограничить — перечислите
узлы (hex-id из панели) в `--scene-allow` или `scene_allow` в конфиге:

```bash
nosi-tund --scene 127.0.0.1:7201 --scene-allow b14705888f4a6839
```

Это fail-closed: не перечислен — не получает ничего, даже с поднятым туннелем.

Проверено: 11 объектов, 240 дельт за 6 секунд, состояние совпадает. В CI это
`scene-bridge-e2e`: 2 КБ payload проходят из одного UDP-моста в другой только через капсулы.

## LAN без IP-слоя (Linux, raw-Ethernet)

```bash
sudo ./scripts/nosi-start.sh --eth eth0 --no-tun --ui 127.0.0.1:8099
```

EtherType `0x88B5`, широковещательный HELLO, остальное — как по UDP.

## Флаги

| Флаг | Смысл |
|---|---|
| `--key-hex <64 hex>` | идентичность узла (обязательно; лаунчеры создают сами) |
| `--bind <ip:port>` | UDP-адрес, по умолчанию `0.0.0.0:40817` |
| `--peer <ip:port>` | с кем соединяться; `--tofu` — принять ключ при первом контакте |
| `--tun <имя>` / `--no-tun` | TUN-интерфейс (Linux, root) или работа без него |
| `--serve <каталог>` | отдавать файлы по HTTP **через** N-OSI |
| `--bridge <ip:port>` | локальный порт, который ходит к серверу пира |
| `--ui <ip:port>` | панель состояния (только localhost по умолчанию) |
| `--eth <iface>` | raw-Ethernet вместо UDP (Linux) |
| `--doctor` / `--help` | проверка окружения / справка |

## Что дальше

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — уровни, форматы кадров, шина сцены.
- [`LINUX.md`](LINUX.md) — TUN, маршруты, systemd.
- [`../README.md`](../README.md) — общая картина.
