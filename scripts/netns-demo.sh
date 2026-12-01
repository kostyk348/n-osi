#!/usr/bin/env bash
# N-OSI: демо в двух сетевых namespace.
#
# Два узла соединены veth-«кабелем», на котором НЕТ НИ ОДНОГО IP-адреса:
# единственный протокол на проводе — raw-Ethernet N-OSI (EtherType 0x88B5).
# Приложения внутри namespace работают так, как привыкли (IP-стек на TUN-оверлее
# и HTTP-мост), но «провод» между узлами — не IP.
#
# Запуск (нужен root: netns + CAP_NET_RAW + TUN):
#   sudo scripts/netns-demo.sh [path/to/nosi-tund]
set -euo pipefail

BIN=${1:-target/release/nosi-tund}
SITE=${SITE:-/tmp/nosi-netns-site}
KA=1111111111111111111111111111111111111111111111111111111111111111
KB=2222222222222222222222222222222222222222222222222222222222222222
PUB_A=10.66.0.1
PUB_B=10.66.0.2

cleanup() {
  set +e
  for ns in nosi-a nosi-b; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
  done
  ip netns del nosi-a 2>/dev/null
  ip netns del nosi-b 2>/dev/null
  ip link del va 2>/dev/null
}
trap cleanup EXIT

[ -x "$BIN" ] || { echo "нет бинарника $BIN (cargo build --release -p nosi-daemon)"; exit 1; }

mkdir -p "$SITE"
printf 'N-OSI netns site: the cable has no IP' > "$SITE/index.html"

echo "== namespace и «кабель» без IP =="
ip netns add nosi-a
ip netns add nosi-b
ip link add va type veth peer name vb
ip link set va netns nosi-a
ip link set vb netns nosi-b
ip netns exec nosi-a ip link set lo up
ip netns exec nosi-a ip link set va up
ip netns exec nosi-b ip link set lo up
ip netns exec nosi-b ip link set vb up

A4=$(ip netns exec nosi-a ip -4 addr show va | grep -c inet || true)
B4=$(ip netns exec nosi-b ip -4 addr show vb | grep -c inet || true)
echo "IPv4-адресов на кабеле: сторона A = $A4, сторона B = $B4"
test "$A4" -eq 0
test "$B4" -eq 0

echo "== демоны: только N-OSI на проводе =="
ip netns exec nosi-a "$BIN" --eth va --tun nosi0 --key-hex "$KA" --tofu \
  --bridge 127.0.0.1:18090 --ui 127.0.0.1:18091 > /tmp/nosi-ns-a.log 2>&1 &
ip netns exec nosi-b "$BIN" --eth vb --tun nosi1 --key-hex "$KB" --tofu \
  --serve "$SITE" > /tmp/nosi-ns-b.log 2>&1 &
sleep 5
echo "--- лог A ---"; cat /tmp/nosi-ns-a.log
echo "--- лог B ---"; cat /tmp/nosi-ns-b.log

echo "== IP-стек внутри namespace (TUN-оверлей поверх N-OSI) =="
ip netns exec nosi-a ip addr add "$PUB_A"/30 dev nosi0
ip netns exec nosi-a ip link set nosi0 mtu 1400 up
ip netns exec nosi-b ip addr add "$PUB_B"/30 dev nosi1
ip netns exec nosi-b ip link set nosi1 mtu 1400 up
ip netns exec nosi-a ping -c 2 -W 2 "$PUB_B"

echo "== сайт из namespace A через HTTP-мост (GET → капсула → кабель → сервер) =="
RESP=$(ip netns exec nosi-a curl -s --max-time 10 http://127.0.0.1:18090/)
echo "$RESP"
echo "$RESP" | grep -q 'the cable has no IP'

echo "== панель состояния (namespace A) =="
curl -s --max-time 5 http://[::1]:18091/status >/dev/null 2>&1 || true
ip netns exec nosi-a sh -c 'exec 3<>/dev/tcp/127.0.0.1/18091; printf "GET /status HTTP/1.0\r\n\r\n" >&3; head -c 400 <&3' 2>/dev/null | tail -1 || true

echo "OK: кабель без IP, ping и сайт поверх N-OSI"
