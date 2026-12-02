#!/usr/bin/env bash
# install.sh — поставить узел N-OSI как обычную программу.
#
#   ./scripts/install.sh            в ~/.local/bin + пользовательская служба
#   sudo ./scripts/install.sh       в /usr/local/bin + системная служба (TUN)
#
# Что делает: собирает релиз, кладёт бинарь в PATH, создаёт конфиг (если нет),
# ставит systemd-юнит и запускает его.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

say() { printf '[nosi] %s\n' "$*"; }

if [ "$(id -u)" -eq 0 ]; then
  BIN_DIR=/usr/local/bin
  CONF_DIR=/etc/nosi
  UNIT_SRC="$ROOT/packaging/nosi.service"
  UNIT_DST=/etc/systemd/system/nosi.service
  SYSTEM=1
else
  BIN_DIR="$HOME/.local/bin"
  CONF_DIR="$HOME/.config/nosi"
  UNIT_SRC="$ROOT/packaging/nosi-user.service"
  UNIT_DST="$HOME/.config/systemd/user/nosi.service"
  SYSTEM=0
fi

say "сборка (release)…"
cargo build --release -p nosi-daemon

say "установка бинаря в $BIN_DIR"
mkdir -p "$BIN_DIR"
install -m 0755 "$ROOT/target/release/nosi-tund" "$BIN_DIR/nosi-tund"

mkdir -p "$CONF_DIR"
CONF="$CONF_DIR/nosi.toml"
if [ ! -f "$CONF" ]; then
  say "создаю конфиг $CONF"
  "$BIN_DIR/nosi-tund" --init "$CONF"
  if [ "$SYSTEM" -eq 1 ]; then
    # системный узел живёт без TUN по умолчанию, чтобы не требовать прав
    sed -i 's/^# serve = .*/serve = "\/var\/lib\/nosi\/site"/' "$CONF" || true
  fi
else
  say "конфиг уже есть: $CONF"
fi

if command -v systemctl >/dev/null 2>&1; then
  say "ставлю службу: $UNIT_DST"
  mkdir -p "$(dirname "$UNIT_DST")"
  install -m 0644 "$UNIT_SRC" "$UNIT_DST"
  if [ "$SYSTEM" -eq 1 ]; then
    systemctl daemon-reload
    systemctl enable --now nosi.service
    say "готово: systemctl status nosi"
  else
    systemctl --user daemon-reload
    systemctl --user enable --now nosi.service
    say "готово: systemctl --user status nosi  (loginctl enable-linger для работы без входа)"
  fi
else
  say "systemd нет — запускай вручную: $BIN_DIR/nosi-tund --config $CONF"
fi

say "проверка окружения:"
"$BIN_DIR/nosi-tund" --doctor --config "$CONF" || true

say "панель: http://127.0.0.1:8099/   (если узел уже стартовал)"
