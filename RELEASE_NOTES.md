# N-OSI v0.2.1 — конфиг-файл и служба

## Новое

- **`nosi.toml`.** `nosi-tund --init` создаёт конфиг со свежим ключом (права 600),
  `--config nosi.toml` запускает узел из него. Флаги важнее файла — удобно временно менять
  порт или адрес панели, не редактируя конфиг.
- **`--key-file`** — идентичность из файла, без ключа в аргументах процесса.
- **Лаунчеры берут конфиг сами:** `./nosi.toml` рядом, иначе `~/.config/nosi/nosi.toml`;
  `nosi.cmd --init` создаёт файл в Windows.
- **`scripts/install.sh`** — ставит бинарь в PATH, создаёт конфиг и systemd-юнит:
  `sudo ./scripts/install.sh` — системная служба с TUN через `CAP_NET_ADMIN`,
  без root — пользовательская служба в UDP-режиме.
- **Юниты:** `packaging/nosi.service`, `packaging/nosi-user.service`.

## Проверено

- CI-шаг: `--init` → `grep key_hex` → `--doctor --config` (ubuntu + windows).
- Локально на Windows: конфиг из `--init`, запуск `--config` с перекрытием `--bind/--ui`,
  панель отдаёт `status.json`, `--doctor` подтверждает ключ и порт.
- `nosi.cmd` с `nosi.toml` в каталоге запускает узел из файла.

## Артефакты

- `nosi-v0.2.1-linux-x86_64.tar.gz` — `nosi-tund`, `bridge-demo`, `install.sh`, `packaging/`, `QUICKSTART.md`
- `nosi-v0.2.1-win64.zip` — `nosi-tund.exe`, `bridge-demo.exe`, `nosi.cmd`, `QUICKSTART.md`
