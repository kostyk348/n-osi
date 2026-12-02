#!/usr/bin/env bash
# nosi-start.sh — запуск узла N-OSI на Linux одной командой.
#
#   ./scripts/nosi-start.sh                  узел + панель (TUN, если есть права)
#   ./scripts/nosi-start.sh --doctor         проверить окружение
#   ./scripts/nosi-start.sh --serve ./site    отдать каталог по N-OSI
#   ./scripts/nosi-start.sh --peer 1.2.3.4:40817 --tofu
#
# Ключ узла: $NOSI_KEY_FILE или ~/.config/nosi/key (chmod 600).
# TUN поднимается только под root; без root узел работает по UDP (сервер/UI/мост).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXE="${ROOT}/target/release/nosi-tund"
[ -x "$EXE" ] || EXE="${ROOT}/target/debug/nosi-tund"
if [ ! -x "$EXE" ]; then
  echo "сборка…" >&2
  (cd "$ROOT" && cargo build --release -p nosi-daemon) || {
    echo "не собралось; поставь Rust: https://rustup.rs" >&2
    exit 1
  }
  EXE="${ROOT}/target/release/nosi-tund"
fi

# Конфиг-файл: ./nosi.toml, $NOSI_CONFIG или ~/.config/nosi/nosi.toml
CONF="${NOSI_CONFIG:-$ROOT/nosi.toml}"
[ -f "$CONF" ] || CONF="${XDG_CONFIG_HOME:-$HOME/.config}/nosi/nosi.toml"
if [ -f "$CONF" ] && [ "$#" -eq 0 ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo "узел из $CONF (без root: --no-tun)" >&2
    exec "$EXE" --config "$CONF" --no-tun
  fi
  echo "узел из $CONF (root: TUN)" >&2
  trap 'ip link set nosi0 down 2>/dev/null || true' EXIT
  ip addr add 10.66.0.1/30 dev nosi0 2>/dev/null || true
  ip link set nosi0 mtu 1400 up 2>/dev/null || true
  exec "$EXE" --config "$CONF"
fi

CONF_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/nosi"
mkdir -p "$CONF_DIR"
KEYFILE="${NOSI_KEY_FILE:-$CONF_DIR/key}"
if [ ! -s "$KEYFILE" ]; then
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32 > "$KEYFILE"
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$KEYFILE"
  fi
  chmod 600 "$KEYFILE"
  echo "ключ узла: $KEYFILE" >&2
fi
KEY="$(tr -d ' \n\r' < "$KEYFILE")"

ARGS=("$@")
if [ ${#ARGS[@]} -eq 0 ]; then
  ARGS=(--serve "${ROOT}/site-demo" --ui 127.0.0.1:8099)
fi

# --peer без --tofu: первый контакт иначе не пройдёт — добавляем явно и говорим об этом
if printf '%s
' "${ARGS[@]}" | grep -qx -- '--peer' && ! printf '%s
' "${ARGS[@]}" | grep -qx -- '--tofu'; then
  echo "TOFU: доверяю ключу пира при первом контакте (--tofu добавлен)" >&2
  ARGS+=(--tofu)
fi

# Права на TUN?
TUN_ARGS=()
if [ "$(id -u)" -eq 0 ]; then
  TUN_ARGS=(--tun nosi0)
  trap 'ip link set nosi0 down 2>/dev/null || true' EXIT
  ip addr add 10.66.0.1/30 dev nosi0 2>/dev/null || true
  ip link set nosi0 mtu 1400 up 2>/dev/null || true
else
  echo "не root: TUN не поднимаю, работаю по UDP (--no-tun)" >&2
  TUN_ARGS=(--no-tun)
fi

exec "$EXE" --key-hex "$KEY" "${TUN_ARGS[@]}" "${ARGS[@]}"
