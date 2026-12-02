<div align="center">

# 🌐 N‑OSI

**Network‑Object / NeWS OSI — a five-layer stack instead of TCP/IP**

Cryptographic identity · owner‑signed capabilities · credit flow control · deterministic compute · sandboxed UI

[![CI](https://github.com/kostyk348/n-osi/actions/workflows/ci.yml/badge.svg)](https://github.com/kostyk348/n-osi/actions/workflows/ci.yml)
![tests](https://img.shields.io/badge/tests-71%20passed-37e0b0)
![layers](https://img.shields.io/badge/layers-L1…L5-6aa9ff)
![transport](https://img.shields.io/badge/transport-UDP%20%C2%B7%20raw--Ethernet-ffb454)
![license](https://img.shields.io/badge/license-AGPL--3.0-ff5d6c)

[Specification](docs/ARCHITECTURE.md) · [Design log (SOLUTION)](SOLUTION.md) · [Русский](README.md)

</div>

---

> **The idea in one paragraph.** TCP/IP bolts security on top: addresses are believed,
> flow is regulated by guesses, applications drag crypto and auth along. N‑OSI inverts it:
> **identity and integrity flow bottom‑up** — a node address *is* its cryptographic key,
> an action without an owner‑signed capability simply does not pass, a receiver cannot be
> overflowed by construction, and UI code lives in a sandbox with no syscalls.

```
      ┌──────────────────────────────────────────────┐
  L5  │ NeWS Spatial & Reactive Surface              │  scene graph, event deltas, sandbox
      ├──────────────────────────────────────────────┤
  L4  │ Deterministic Compute & Policy               │  instruction budget, fail-closed interlocks
      ├──────────────────────────────────────────────┤
  L3  │ Capability & Causal State Bus                │  125-byte capsule: capability + seq + sig
      ├──────────────────────────────────────────────┤
  L2  │ Crypto-Identity & Credit Mesh                │  address=key · ChaCha20 · credits
      ├──────────────────────────────────────────────┤
  L1  │ Physical & Guarded Link                      │  frame + CRC32 · UDP · raw-Ethernet
      └──────────────────────────────────────────────┘
```

## 🧱 Layer invariants

| Layer | Name | What **cannot** happen |
|:--:|---|---|
| **L1** | Physical & Guarded Link | a frame with a bad CRC, oversize or jabbering never reaches node memory |
| **L2** | Crypto‑Identity & Credit Mesh | no anonymous send, no address spoofing, no flooding beyond granted credits |
| **L3** | Capability & Causal State Bus | no action without an owner‑signed capability; replayed capsules are dropped |
| **L4** | Deterministic Compute & Policy | a computation cannot exceed its fuel/memory budget or bypass interlocks |
| **L5** | NeWS Spatial & Reactive Surface | UI code never touches network, disk or foreign context |

**Every invariant is enforced by a test.** There are 71 — from bit-flipped CRC to an e2e site
served through the encrypted overlay and a cable with zero IP addresses.

## ✨ What already works (CI-proven, not “planned”)

| Capability | Proof |
|---|---|
| 🔐 Ed25519/X25519 crypto addressing + ChaCha20‑Poly1305, silent handshake (anti‑probing) | 15 L2 tests |
| 🎫 **Capabilities**: each action carries an owner‑signed right (resource/op/uses/ttl) | L3 tests |
| 🔁 Retransmissions + batched ACK + **credit refund** + adaptive RTT | 30% loss survived: 27/30, 3 honestly counted |
| 🌍 **UDP carrier**: N‑OSI inside plain internet traffic, dual‑stack | 535 Mbit/s loopback bench |
| 🛠 **TUN overlay**: `ping` and sites through capsules, IP stack untouched | CI: two TUNs, ping 0% loss |
| 🖥 **Site from a normal browser**: `--serve` + `--bridge` | CI: `curl` gets the page through the overlay |
| 👥 **Multi-peer daemon**: many peers, addressed replies, per-peer request ids | test: B and C with the same req_id receive their own content |
| 📦 **Chunking**: responses >64 KB | 200 KB reassembled bit-exact |
| 🧹 Hygiene: partial-HTTP TTL, adaptive timeout | tests |
| 📏 **Length normalization**: capsules padded to buckets (128…1400, then ×1024) — sizes do not reveal content | test: envelopes from buckets, payload bit-exact |
| 🔌 **raw‑Ethernet**: a LAN **with no IP at all** (EtherType 0x88B5, AF_PACKET) | CI: veth pair, `inet` on the cable = 0 |
| 🧩 Medium agnosticism: `PeerAddr = udp://… | eth://…` | one daemon over both |
| 📊 **Web dashboard** (`--ui`): live node state | screenshots below |

## 🖥 Status dashboard

<div align="center">

![N-OSI dashboard](docs/screenshot-ui-top.png)
![N-OSI dashboard — peers](docs/screenshot-ui-peers.png)

</div>

One flag brings it up: `nosi-tund ... --ui 127.0.0.1:8099` — a dark dashboard with the node
address, medium, tunnels, loss and credit counters; refreshed every 800 ms, localhost-only.

## 🚀 Quick start

```bash
git clone https://github.com/kostyk348/n-osi && cd n-osi

cargo test --workspace        # 71 test — every layer invariant
cargo run -p nosi-node        # trace L5→L3→L2→L1→L3→L4→L5 with numbers

# overlay site + dashboard demo, no root, no TUN (any OS):
cargo run -p nosi-daemon --example bridge-demo
#  → site:      http://127.0.0.1:8098/
#  → dashboard: http://127.0.0.1:8099/
```

### Tunnel between two machines (Linux, root)

```bash
cargo build --release -p nosi-daemon
# node A:
sudo target/release/nosi-tund --bind 0.0.0.0:40817 --tun nosi0 \
     --key-hex <64hex> --peer <B_IP>:40817 --tofu --ui 127.0.0.1:8099
sudo ip addr add 10.66.0.1/30 dev nosi0 && sudo ip link set nosi0 mtu 1400 up
# node B — mirrored: 10.66.0.2, --peer <A_IP>:40817
ping 10.66.0.2     # every packet: capsule + capability + ChaCha20 → UDP → back
```

### Site through the overlay (browser)

```bash
# on server B:      --serve /var/www/site
# on client A:      --bridge 127.0.0.1:8080
curl http://127.0.0.1:8080/    # GET capsule → tunnel → server → response
```

### LAN without IP (cable / shared switch)

```bash
# on both nodes, root/CAP_NET_RAW; addressing is cryptographic, no IP needed:
sudo nosi-tund --eth eth0 --no-tun --key-hex <hex64> --tofu \
     --serve /srv/site   # on one
sudo nosi-tund --eth eth0 --no-tun --key-hex <hex64> --tofu \
     --bridge 127.0.0.1:8080 --ui 127.0.0.1:8099   # on the other
```

## 🗂 Layout (10 crates, pure Rust)

| Crate | Layer | Contents |
|---|---|---|
| `nosi-l1-link` | L1 | frame (magic/CRC32/limits), GuardedLink: oversize, jabber, zero‑trust |
| `nosi-l2-mesh` | L2 | Ed25519 identity (`id = sha256(pub)`), X25519, ChaCha20‑Poly1305, credits, handshake v2 |
| `nosi-l3-capsule` | L3 | 125-byte capsule, **owner‑signed capabilities**, ReplayGuard, TUN/HTTP schemas |
| `nosi-l4-compute` | L4 | rules, fail‑closed interlocks, watchdog, journal + state_hash |
| `nosi-l5-surface` | L5 | micro‑VM (fuel), SoA scene, event deltas |
| `nosi-carrier` | medium | UDP carrier, LossyCarrier (loss tests), EthMedium |
| `nosi-eth` | medium | raw‑Ethernet AF_PACKET (EtherType 0x88B5), queue medium for tests |
| `nosi-tun` | adapter | Linux TUN (TUNSETIFF), dup‑fd reader/writer |
| `nosi-daemon` | glue | daemon, tunnels, retransmissions, HTTP bridge, GUI dashboard, `nosi-tund` binary |
| `nosi-node` | demo | the “Start button” path across all layers |

## 🧪 CI (5 jobs, all green)

| Job | What it proves |
|---|---|
| `test` (ubuntu + windows) | 71 tests on two OSes |
| `tun-root` | a real `nosi0` TUN is created via ioctl |
| `tun-e2e` | two daemons, `ping` through the overlay + `curl` of a site |
| `eth-root` | real AF_PACKET on a veth pair |
| `eth-e2e` | a site over raw‑Ethernet: `inet` on the cable = 0 |

```bash
cargo test --release -p nosi-l3-capsule -- --ignored --nocapture   # bench: 68 ns/capsule
cargo test --release -p nosi-carrier -- --ignored --nocapture      # bench: 535 Mbit/s loopback
```

## 🗺 Roadmap

- ✅ **M0–M4** — all five layers, UDP medium, TUN, reliability, HTTP bridge, multi-peer, hygiene
- ✅ **M5 p.1–2** — raw‑Ethernet, IP‑less LAN, medium‑agnostic daemon, GUI dashboard
- ✅ **M5 p.3** — **relay transit**: capsules A→B→C, [ttl|dst|inner] envelope, XOR-closest hop, relay sees no content
- ✅ **M5 p.4** — **gossip discovery**: a node learns peers beyond its neighbors (id+addr) and initiates handshakes through relays; the mesh self-assembles
- ✅ **M5 p.5** — **length normalization** (bucket padding, PADDED flag, transparent on receive)
- 🔧 **M5 p.6** — DHT buckets (O(log N) table)
- 🔧 **M6** — NeWS client: rendering the N‑OSI scene in a real window

Full byte layouts and threat model: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## ⚖️ License

**AGPL‑3.0‑or‑later.** Anyone who takes this code — including network/SaaS deployments —
must publish their changes. Honest caveat: a license protects code, not an idea;
priority here is protected by this repository’s public commit history.
