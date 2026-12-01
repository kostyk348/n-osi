//! Носитель (carrier) — L2-пакеты N-OSI поверх UDP-датаграмм или raw-Ethernet.
//!
//! Принцип dual-stack: N-OSI едет **внутри** обычного UDP — стандартный интернет
//! и IP-стек не трогаются вообще. Одна датаграмма = один L2-конверт
//! (`src_id | dst_id | nonce | ct||tag`). Хэндшейк и защищённые пакеты идут
//! через один и тот же сокет.
//!
//! Носитель-агностицизм (M5): адрес пира — `PeerAddr` (UDP `SocketAddr` или
//! ethernet MAC). Демон работает поверх любого носителя одинаково.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::net::UdpSocket;

/// MAC-адрес ethernet-носителя.
pub type MacAddr = [u8; 6];

/// Адрес пира в терминах носителя.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerAddr {
    /// UDP-карриер поверх IP (обычный интернет).
    Udp(SocketAddr),
    /// raw-Ethernet (LAN без IP-слоя).
    Eth(MacAddr),
}

impl std::fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerAddr::Udp(a) => write!(f, "udp://{a}"),
            PeerAddr::Eth(m) => write!(
                f,
                "eth://{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            ),
        }
    }
}

/// Hex-вид адреса узла для логов/JSON (16 символов, big-endian).
pub fn hex_id(id: [u8; 8]) -> String {
    format!("{:016x}", u64::from_be_bytes(id))
}

/// Порт носителя: то, чем пользуется демон (UDP, ethernet или обёртка с потерями).
pub trait CarrierPort: Send {
    fn send_to(&mut self, pkt: &[u8], to: PeerAddr) -> std::io::Result<usize>;
    fn try_recv(&mut self) -> Option<(Vec<u8>, PeerAddr)>;
    fn local_addr(&self) -> std::io::Result<PeerAddr>;
}

impl CarrierPort for UdpCarrier {
    fn send_to(&mut self, pkt: &[u8], to: PeerAddr) -> std::io::Result<usize> {
        match to {
            PeerAddr::Udp(addr) => UdpCarrier::send_to(self, pkt, addr),
            PeerAddr::Eth(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDP-карриеру передан MAC-адрес",
            )),
        }
    }
    fn try_recv(&mut self) -> Option<(Vec<u8>, PeerAddr)> {
        UdpCarrier::try_recv(self).map(|(p, a)| (p, PeerAddr::Udp(a)))
    }
    fn local_addr(&self) -> std::io::Result<PeerAddr> {
        UdpCarrier::local_addr(self).map(PeerAddr::Udp)
    }
}

/// Обёртка с детерминированными потерями (LCG) — для симуляции плохого канала.
pub struct LossyCarrier {
    pub inner: UdpCarrier,
    rate_num: u32,
    rate_den: u32,
    state: u64,
}

impl LossyCarrier {
    /// percent = процент отброшенных отправок (0..=100), seed — фиксированный для повторяемости.
    pub fn new(inner: UdpCarrier, percent: u32, seed: u64) -> Self {
        Self { inner, rate_num: percent, rate_den: 100, state: seed | 1 }
    }

    fn drop_roll(&mut self) -> bool {
        self.state = self
            .state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.state >> 33) % (self.rate_den as u64) < (self.rate_num as u64)
    }
}

impl CarrierPort for LossyCarrier {
    fn send_to(&mut self, pkt: &[u8], to: PeerAddr) -> std::io::Result<usize> {
        if self.drop_roll() {
            Ok(pkt.len()) // потеряно «успешно» для отправителя
        } else {
            CarrierPort::send_to(&mut self.inner, pkt, to)
        }
    }
    fn try_recv(&mut self) -> Option<(Vec<u8>, PeerAddr)> {
        CarrierPort::try_recv(&mut self.inner)
    }
    fn local_addr(&self) -> std::io::Result<PeerAddr> {
        CarrierPort::local_addr(&self.inner)
    }
}

/// Адаптер ethernet-носителя в общий порт демона (M5: LAN без IP).
pub struct EthMedium {
    inner: Box<dyn nosi_eth::EthPort>,
}

impl EthMedium {
    pub fn new(port: Box<dyn nosi_eth::EthPort>) -> Self {
        Self { inner: port }
    }
}

impl CarrierPort for EthMedium {
    fn send_to(&mut self, pkt: &[u8], to: PeerAddr) -> std::io::Result<usize> {
        match to {
            PeerAddr::Eth(mac) => {
                self.inner.send_to(pkt, mac)?;
                Ok(pkt.len())
            }
            PeerAddr::Udp(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ethernet-носителю передан UDP-адрес",
            )),
        }
    }
    fn try_recv(&mut self) -> Option<(Vec<u8>, PeerAddr)> {
        self.inner.try_recv().map(|(p, m)| (p, PeerAddr::Eth(m)))
    }
    fn local_addr(&self) -> std::io::Result<PeerAddr> {
        Ok(PeerAddr::Eth(self.inner.local_mac()))
    }
}

pub struct UdpCarrier {
    socket: UdpSocket,
    /// id пира → адрес (ручная таблица; discovery — M3.5)
    peers: HashMap<[u8; 8], SocketAddr>,
}

impl UdpCarrier {
    /// Привязка к адресу; сокет неблокирующий — poll-модель без потоков.
    /// Буферы сокета увеличены: крупные датаграммы (~60 КБ чанки) не должны
    /// переполнять дефолтный rcvbuf и молча теряться.
    pub fn bind(addr: &str) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        // Буферы сокета увеличены: крупные датаграммы (~60 КБ чанки) не должны
        // переполнять дефолтный rcvbuf (~64 КБ) и молча теряться.
        let s2 = socket2::SockRef::from(&socket);
        let _ = s2.set_recv_buffer_size(4 << 20);
        let _ = s2.set_send_buffer_size(4 << 20);
        Ok(Self { socket, peers: HashMap::new() })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn add_peer(&mut self, id: [u8; 8], addr: SocketAddr) {
        self.peers.insert(id, addr);
    }

    pub fn peer_addr(&self, id: &[u8; 8]) -> Option<SocketAddr> {
        self.peers.get(id).copied()
    }

    /// Отправка сырого L2-пакета по адресу. Верхний слой сам решает, чей это пир.
    pub fn send_to(&self, pkt: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(pkt, to)
    }

    /// Неблокирующее чтение: (пакет, адрес отправителя) или None.
    pub fn try_recv(&self) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buf = vec![0u8; 65535];
        match self.socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                buf.truncate(n);
                Some((buf, from))
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosi_l2_mesh::handshake2;
    use nosi_l2_mesh::{Identity, MeshNode, RealCatalog};
    use std::time::{Duration, Instant};

    fn wait_recv(c: &UdpCarrier, deadline: Instant) -> Option<(Vec<u8>, SocketAddr)> {
        loop {
            if let Some(x) = c.try_recv() {
                return Some(x);
            }
            if Instant::now() > deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Реальные сокеты на loopback: хэндшейк v2 и защищённый пакет через UDP.
    #[test]
    fn handshake_and_secured_packet_over_udp_loopback() -> std::io::Result<()> {
        let ca = UdpCarrier::bind("127.0.0.1:0")?;
        let cb = UdpCarrier::bind("127.0.0.1:0")?;
        let addr_a = ca.local_addr()?;
        let addr_b = cb.local_addr()?;

        let ia = Identity::generate();
        let ib = Identity::generate();
        let mut na = MeshNode::from_identity(ia.clone());
        let mut nb = MeshNode::from_identity(ib.clone());
        let mut book_a = RealCatalog::new();
        let id_b = book_a.register(ib.ed_pub_bytes(), ib.x_pub.to_bytes(), "b");
        let mut book_b = RealCatalog::new();
        let id_a = book_b.register(ia.ed_pub_bytes(), ia.x_pub.to_bytes(), "a");

        // HELLO по UDP: A → B
        ca.send_to(&handshake2::hello2(&ia), addr_b)?;
        let (hello, _) = wait_recv(&cb, Instant::now() + Duration::from_secs(2)).expect("hello не дошёл");
        let (seen, accept) = handshake2::on_hello2(&mut nb, &ib, &book_b, &hello).unwrap();
        assert_eq!(seen, id_a);

        // ACCEPT по UDP: B → A
        cb.send_to(&accept, addr_a)?;
        let (acc, _) = wait_recv(&ca, Instant::now() + Duration::from_secs(2)).expect("accept не дошёл");
        handshake2::on_accept2(&mut na, &ia, &book_a, id_b, &acc).unwrap();

        // защищённый пакет по UDP: A → B
        let pkt = na.send_secured(nb.id, b"payload-over-udp").unwrap();
        ca.send_to(&pkt, addr_b)?;
        let (got, _) = wait_recv(&cb, Instant::now() + Duration::from_secs(2)).expect("пакет не дошёл");
        let (src, inner) = nb.receive_secured(&got).unwrap();
        assert_eq!(src, id_a);
        assert_eq!(inner, b"payload-over-udp");

        // и обратно: B → A
        let back = nb.send_secured(id_a, b"reply-over-udp").unwrap();
        cb.send_to(&back, addr_a)?;
        let (got2, _) = wait_recv(&ca, Instant::now() + Duration::from_secs(2)).expect("ответ не дошёл");
        let (_, r) = na.receive_secured(&got2).unwrap();
        assert_eq!(r, b"reply-over-udp");
        Ok(())
    }

    #[test]
    fn bind_and_addr_roundtrip() -> std::io::Result<()> {
        let c = UdpCarrier::bind("127.0.0.1:0")?;
        let a = c.local_addr()?;
        assert!(a.port() > 0);
        Ok(())
    }

    /// Бенч: пропускная способность UDP-карриера на loopback (пакет 1200 Б).
    /// Запуск: cargo test --release -p nosi-carrier -- --ignored --nocapture
    #[test]
    #[ignore]
    fn bench_udp_throughput_loopback() -> std::io::Result<()> {
        use std::io::ErrorKind;
        let ca = UdpCarrier::bind("127.0.0.1:0")?;
        let cb = UdpCarrier::bind("127.0.0.1:0")?;
        let addr_b = cb.local_addr()?;

        const PKT: usize = 1200;
        let pkt = vec![0u8; PKT];
        let dur = Duration::from_secs(2);
        let t0 = Instant::now();

        let mut sent = 0usize;
        let mut recvd_bytes = 0usize;
        let mut recvd_pkts = 0usize;
        while t0.elapsed() < dur {
            // одна попытка отправки + дренаж до 64 пакетов приёма
            match ca.send_to(&pkt, addr_b) {
                Ok(n) if n == PKT => sent += 1,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
                _ => {}
            }
            for _ in 0..64 {
                match cb.try_recv() {
                    Some((buf, _)) => {
                        recvd_pkts += 1;
                        recvd_bytes += buf.len();
                    }
                    None => break,
                }
            }
        }
        // добираем остаток из буферов
        let deadline = t0 + dur + Duration::from_millis(300);
        while Instant::now() < deadline {
            match cb.try_recv() {
                Some((buf, _)) => {
                    recvd_pkts += 1;
                    recvd_bytes += buf.len();
                }
                None => std::thread::sleep(Duration::from_millis(2)),
            }
        }
        let secs = 2.0;
        let mbps_rx = recvd_bytes as f64 * 8.0 / secs / 1e6;
        let mbps_tx = sent as f64 * PKT as f64 * 8.0 / secs / 1e6;
        let loss = if sent > 0 {
            (1.0 - recvd_pkts as f64 / sent as f64) * 100.0
        } else {
            0.0
        };
        println!(
            "UDP loopback ({} Б/пакет, 2 c): отправлено {} ({:.0} Мбит/с), принято {} пакетов = {:.0} Мбит/с, потери {:.1}%",
            PKT, sent, mbps_tx, recvd_pkts, mbps_rx, loss
        );
        Ok(())
    }
}
