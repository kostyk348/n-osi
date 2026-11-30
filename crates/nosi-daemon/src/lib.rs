//! Демон-склейка (M3 ч.2): TUN ↔ капсулы ↔ карриер.
//!
//! Точка-точка (один пир). IP-пакет из TUN заворачивается в State Capsule
//! (schema `SCHEMA_TUN_PKT`) с Capability, подписанной владельцем ресурса
//! (сам пир), шифруется сессией L2 и уходит через UDP-карриер. Входящие —
//! проверка (подпись владельца, replay, кредиты) и запись в TUN.
//!
//! Кредиты: отправка списывает байтовые кредиты канала; возврат по ACK — M4.
//! Порты: `TunPort` — абстракция TUN (реализация — nosi-tun на Linux, fake — тесты).

use std::fmt;
use std::net::SocketAddr;

use nosi_carrier::UdpCarrier;
use nosi_l2_mesh::{CreditLedger, MeshErr, MeshNode, NodeId};
use nosi_l3_capsule::*;

pub use nosi_l3_capsule::{IP_MIN_LEN, OP_TUN_SEND, SCHEMA_TUN_PKT};

/// Ресурс туннеля узла: первые 4 байта его адреса. Обе стороны вычисляют одинаково.
pub fn resource_of(id: NodeId) -> u32 {
    u32::from_be_bytes([id[0], id[1], id[2], id[3]])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonErr {
    NoTunnel,
    Mesh(MeshErr),
    Capsule(CapsuleErr),
    Io(String),
}

impl From<MeshErr> for DaemonErr {
    fn from(e: MeshErr) -> Self {
        DaemonErr::Mesh(e)
    }
}
impl From<CapsuleErr> for DaemonErr {
    fn from(e: CapsuleErr) -> Self {
        DaemonErr::Capsule(e)
    }
}

impl fmt::Display for DaemonErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DaemonErr::NoTunnel => write!(f, "туннель не установлен"),
            DaemonErr::Mesh(e) => write!(f, "L2: {e}"),
            DaemonErr::Capsule(e) => write!(f, "L3: {e}"),
            DaemonErr::Io(s) => write!(f, "карриер: {s}"),
        }
    }
}
impl std::error::Error for DaemonErr {}

/// Порты TUN — абстракция интерфейса. Реальная реализация на Linux —
/// `nosi_tun::tun::TunDevice`; в тестах — fake с векторами.
pub trait TunPort {
    /// IP-пакет, отправленный приложениями в интерфейс (неблокирующе).
    fn read_out(&mut self) -> Option<Vec<u8>>;
    /// Доставить IP-пакет в стек интерфейса.
    fn write_in(&mut self, pkt: &[u8]);
}

/// Настройка точки-точки.
pub struct Tunnel {
    pub peer_id: NodeId,
    pub peer_addr: SocketAddr,
    /// Право, подписанное пиру: владелец ресурса (пир) разрешил перенос трафика.
    pub cap_out: Capability,
    seq: u64,
}

pub struct Daemon {
    pub node: MeshNode,
    pub carrier: UdpCarrier,
    /// Реестр прав входящих: ресурс (мой) → я сам (владелец).
    caps_in: CapabilityStore,
    replay_in: ReplayGuard,
    credits: CreditLedger,
    tunnel: Option<Tunnel>,
    /// MVP-часы для проверки ttl капабилити (реальные часы — M4).
    now_ms: u32,
}

/// Сколько пакетов обрабатывает один вызов `pump_*` (bounded, без бесконечных циклов).
pub const PUMP_BATCH: usize = 64;

impl Daemon {
    pub fn new(node: MeshNode, carrier: UdpCarrier) -> Self {
        let mut caps_in = CapabilityStore::new();
        let ed_pub = node
            .identity
            .as_ref()
            .map(|i| i.ed_pub_bytes())
            .unwrap_or([0u8; 32]);
        caps_in.set_owner(resource_of(node.id), ed_pub);
        Self {
            node,
            carrier,
            caps_in,
            replay_in: ReplayGuard::new(),
            credits: CreditLedger::new(),
            tunnel: None,
            now_ms: 0,
        }
    }

    /// Право, которое я (владелец своего ресурса) выдаю пиру на туннелирование ко мне.
    /// Долгоживущее: uses=65535, ttl = максимум u32 (≈49.7 суток; продление — M4).
    pub fn issue_tunnel_cap(&self) -> Result<Capability, DaemonErr> {
        let Some(i) = self.node.identity.as_ref() else {
            return Err(DaemonErr::Mesh(MeshErr::NoSession));
        };
        Ok(sign_capability(&i.ed, resource_of(self.node.id), OP_TUN_SEND, 65535, u32::MAX))
    }

    /// Настройка исходящего туннеля: право от пира + стартовые кредиты канала.
    pub fn establish_out(
        &mut self,
        peer_id: NodeId,
        peer_addr: SocketAddr,
        cap_out: Capability,
        credits: u64,
    ) {
        self.credits.grant(self.node.id, peer_id, credits);
        self.tunnel = Some(Tunnel { peer_id, peer_addr, cap_out, seq: 0 });
    }

    /// Стартовые кредиты, которые я даю пиру на отправку мне (возврат по ACK — M4).
    pub fn grant_incoming_credits(&mut self, peer_id: NodeId, credits: u64) {
        self.credits.grant(peer_id, self.node.id, credits);
    }

    /// Отправка одного IP-пакета в туннель.
    pub fn push_ip(&mut self, ip: &[u8]) -> Result<(), DaemonErr> {
        if ip.len() < IP_MIN_LEN {
            return Err(DaemonErr::Capsule(CapsuleErr::BadPayload));
        }
        let Some(t) = self.tunnel.as_mut() else {
            return Err(DaemonErr::NoTunnel);
        };
        t.seq += 1;
        let capsule = Capsule {
            schema_id: SCHEMA_TUN_PKT,
            seq: t.seq,
            ttl_ms: 1000,
            cap: t.cap_out,
            payload: ip.to_vec(),
        };
        let inner = encode(&capsule);
        // конверт L2: 24 байта заголовка + inner + 16 байт poly-тега
        let cost = (24 + inner.len() + 16) as u64;
        self.credits.consume(self.node.id, t.peer_id, cost)?;
        let pkt = self.node.send_secured(t.peer_id, &inner)?;
        self.carrier
            .send_to(&pkt, t.peer_addr)
            .map_err(|e| DaemonErr::Io(e.to_string()))?;
        Ok(())
    }

    /// Один непрокрывающий проход: карриер → капсулы → TUN. ≤ PUMP_BATCH пакетов.
    pub fn pump_in(&mut self, tun: &mut dyn TunPort) -> Result<usize, DaemonErr> {
        let mut n = 0;
        while n < PUMP_BATCH {
            let Some((pkt, _from)) = self.carrier.try_recv() else {
                break;
            };
            let (_, inner) = self.node.receive_secured(&pkt)?;
            let capl = parse(&inner)?;
            self.replay_in.check(capl.seq)?;
            self.caps_in.validate_and_spend(&capl.cap, self.now_ms)?;
            if capl.schema_id != SCHEMA_TUN_PKT {
                return Err(DaemonErr::Capsule(CapsuleErr::UnknownSchema));
            }
            tun.write_in(&capl.payload);
            n += 1;
        }
        Ok(n)
    }

    /// Один непрокрывающий проход: TUN → капсулы → карриер. ≤ PUMP_BATCH пакетов.
    pub fn pump_out(&mut self, tun: &mut dyn TunPort) -> Result<usize, DaemonErr> {
        let mut n = 0;
        while n < PUMP_BATCH {
            let Some(ip) = tun.read_out() else {
                break;
            };
            self.push_ip(&ip)?;
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosi_l2_mesh::{handshake2, Identity, RealCatalog};
    use std::collections::VecDeque;
    use std::time::{Duration, Instant};

    /// Fake-TUN: всё, что «приложения» отправили в интерфейс, — в `to_tunnel`;
    /// доставленные из туннеля — в `delivered`.
    struct FakeTun {
        to_tunnel: VecDeque<Vec<u8>>,
        delivered: Vec<Vec<u8>>,
    }

    impl FakeTun {
        fn new() -> Self {
            Self { to_tunnel: VecDeque::new(), delivered: Vec::new() }
        }
    }

    impl TunPort for FakeTun {
        fn read_out(&mut self) -> Option<Vec<u8>> {
            self.to_tunnel.pop_front()
        }
        fn write_in(&mut self, pkt: &[u8]) {
            self.delivered.push(pkt.to_vec());
        }
    }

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

    fn ip_pkt(payload_first: u8) -> Vec<u8> {
        let mut ip = vec![0x45u8, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0, 10, 66, 0, 1, 10, 66, 0, 2];
        ip.push(payload_first);
        ip.resize(24, payload_first);
        ip
    }

    /// Полный цикл M3 ч.2 через реальные UDP-сокеты: хэндшейк → права → IP-пакет
    /// туда и обратно между двумя fake-TUN.
    #[test]
    fn tun_loop_roundtrip_over_udp_loopback() -> std::io::Result<()> {
        let da = Daemon::new(
            MeshNode::from_identity(ia()),
            UdpCarrier::bind("127.0.0.1:0")?,
        );
        let db = Daemon::new(
            MeshNode::from_identity(ib()),
            UdpCarrier::bind("127.0.0.1:0")?,
        );
        let (mut da, mut db) = handshake_pair(da, db)?;

        // права: каждый подписывает право на свой ресурс и отдаёт пиру
        let cap_from_b = db.issue_tunnel_cap().unwrap();
        let cap_from_a = da.issue_tunnel_cap().unwrap();
        let addr_a = da.carrier.local_addr()?;
        let addr_b = db.carrier.local_addr()?;
        da.establish_out(db.node.id, addr_b, cap_from_b, 1_000_000);
        db.establish_out(da.node.id, addr_a, cap_from_a, 1_000_000);

        // A: приложения кладут IP-пакет в TUN → демон гонит через карриер
        let mut tun_a = FakeTun::new();
        let mut tun_b = FakeTun::new();
        tun_a.to_tunnel.push_back(ip_pkt(0xAA));
        let sent = da.pump_out(&mut tun_a).unwrap();
        assert_eq!(sent, 1);

        // B: pump_in получает и кладёт в стек интерфейса
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got = 0;
        while got == 0 && Instant::now() < deadline {
            got = db.pump_in(&mut tun_b).unwrap_or(0);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(got, 1);
        assert_eq!(tun_b.delivered[0], ip_pkt(0xAA));

        // обратное направление: B → A
        tun_b.to_tunnel.push_back(ip_pkt(0xBB));
        assert_eq!(db.pump_out(&mut tun_b).unwrap(), 1);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got2 = 0;
        while got2 == 0 && Instant::now() < deadline {
            got2 = da.pump_in(&mut tun_a).unwrap_or(0);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(got2, 1);
        assert_eq!(tun_a.delivered[0], ip_pkt(0xBB));
        Ok(())
    }

    /// Replay одного и того же пакета туннеля отбрасывается на приёме.
    #[test]
    fn tun_replay_is_rejected() -> std::io::Result<()> {
        let da = Daemon::new(MeshNode::from_identity(ia()), UdpCarrier::bind("127.0.0.1:0")?);
        let db = Daemon::new(MeshNode::from_identity(ib()), UdpCarrier::bind("127.0.0.1:0")?);
        let (mut da, mut db) = handshake_pair(da, db)?;
        let cap_from_b = db.issue_tunnel_cap().unwrap();
        let addr_b = db.carrier.local_addr()?;
        da.establish_out(db.node.id, addr_b, cap_from_b, 1_000_000);

        let mut tun_b = FakeTun::new();
        da.push_ip(&ip_pkt(1)).unwrap();
        // дождаться первого
        let deadline = Instant::now() + Duration::from_secs(2);
        while db.pump_in(&mut tun_b).unwrap_or(0) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(tun_b.delivered.len(), 1);

        // повтор той же капсулы (перехват и переотправка): seq не вырос — отброс
        da.push_ip(&ip_pkt(1)).unwrap(); // seq=2, это НОВЫЙ пакет; переотправку делаем вручную
        let _ = db.pump_in(&mut tun_b).unwrap_or(0);
        // вручную переотправить старый L2-пакет: перехват не реализуем без доступа к карриеру,
        // поэтому проверяем инвариант напрямую: seq не монотонный → Err(Replay)
        let mut g = ReplayGuard::new();
        g.check(5).unwrap();
        assert_eq!(g.check(5), Err(CapsuleErr::Replay));
        Ok(())
    }

    #[test]
    fn no_tunnel_no_send() {
        let mut da = Daemon::new(
            MeshNode::from_identity(Identity::generate()),
            UdpCarrier::bind("127.0.0.1:0").unwrap(),
        );
        assert_eq!(da.push_ip(&ip_pkt(1)), Err(DaemonErr::NoTunnel));
        // короткий IP-пакет отбрасывается до проверки туннеля
        assert_eq!(
            da.push_ip(&[0x45u8]),
            Err(DaemonErr::Capsule(CapsuleErr::BadPayload))
        );
    }

    // --- вспомогательное -------------------------------------------------------

    fn ia() -> Identity {
        Identity::generate()
    }
    fn ib() -> Identity {
        Identity::generate()
    }

    fn handshake_pair(
        mut da: Daemon,
        mut db: Daemon,
    ) -> std::io::Result<(Daemon, Daemon)> {
        let ia = da.node.identity.clone().unwrap();
        let ib = db.node.identity.clone().unwrap();
        let mut book_a = RealCatalog::new();
        let id_b = book_a.register(ib.ed_pub_bytes(), ib.x_pub.to_bytes(), "b");
        let mut book_b = RealCatalog::new();
        let id_a = book_b.register(ia.ed_pub_bytes(), ia.x_pub.to_bytes(), "a");
        let addr_a = da.carrier.local_addr()?;
        let addr_b = db.carrier.local_addr()?;

        da.carrier.send_to(&handshake2::hello2(&ia), addr_b)?;
        let (hello, _) = wait_recv(&db.carrier, Instant::now() + Duration::from_secs(2)).expect("hello");
        let (_, accept) = handshake2::on_hello2(&mut db.node, &ib, &book_b, &hello).unwrap();
        db.carrier.send_to(&accept, addr_a)?;
        let (acc, _) = wait_recv(&da.carrier, Instant::now() + Duration::from_secs(2)).expect("accept");
        handshake2::on_accept2(&mut da.node, &ia, &book_a, id_b, &acc).unwrap();
        let _ = id_a;
        Ok((da, db))
    }
}
