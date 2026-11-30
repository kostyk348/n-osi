//! N-OSI L1 Medium: raw-Ethernet носитель — **LAN без IP-слоя** (M5).
//!
//! Два узла в одном физическом L2-домене (коммутатор/шнур) обмениваются
//! кадрами EtherType `0x88B5` (локальный экспериментальный диапазон IEEE):
//! никто не поднимает IP-стек, адрес узла — MAC, а поверх несётся
//! **L1-кадр N-OSI** (`nosi_l1_link::frame`: magic + CRC32 + лимиты GuardedLink).
//! Целостность/проверка получателя — та же, что у классического L1/L2 N-OSI.
//!
//! Транспорт:
//! * `PacketEthCarrier` — AF_PACKET raw-socket (Linux; CAP_NET_RAW);
//! * `QueueEthPair` — детерминированный in-process носитель для тестов.
//!
//! Никаких бесконечных циклов: recv — неблокирующий, сложность O(1) на кадр.

use std::fmt;

/// Локальный экспериментальный EtherType (не маршрутизируется коммутаторами наружу).
pub const ETHERTYPE_NOSI: u16 = 0x88B5;
/// Длина ethernet-заголовка: dst(6) + src(6) + ethertype(2).
pub const ETH_HDR_LEN: usize = 14;
/// Адрес носителя — MAC.
pub type EthAddr = [u8; 6];
/// Широковещательный MAC (hello/discovery).
pub const BROADCAST: EthAddr = [0xFF; 6];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthErr {
    TooShort,
    BadType,
}

impl fmt::Display for EthErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EthErr::TooShort => write!(f, "кадр короче ethernet-заголовка"),
            EthErr::BadType => write!(f, "чужой EtherType"),
        }
    }
}
impl std::error::Error for EthErr {}

/// Собрать ethernet-кадр (dst, src, ethertype, payload).
pub fn encode_eth(dst: EthAddr, src: EthAddr, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(ETH_HDR_LEN + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Разбор ethernet-кадра → (dst, src, ethertype, payload).
pub fn decode_eth(buf: &[u8]) -> Result<(EthAddr, EthAddr, u16, &[u8]), EthErr> {
    if buf.len() < ETH_HDR_LEN {
        return Err(EthErr::TooShort);
    }
    let dst: EthAddr = buf[0..6].try_into().unwrap();
    let src: EthAddr = buf[6..12].try_into().unwrap();
    let ty = u16::from_be_bytes(buf[12..14].try_into().unwrap());
    Ok((dst, src, ty, &buf[ETH_HDR_LEN..]))
}

/// Порт ethernet-носителя: payload N-OSI + адрес получателя.
pub trait EthPort: Send {
    /// Отправить payload по адресу (кадр соберёт носитель).
    fn send_to(&mut self, payload: &[u8], dst: EthAddr) -> std::io::Result<()>;
    /// Неблокирующий приём: (payload, MAC отправителя) или None.
    fn try_recv(&mut self) -> Option<(Vec<u8>, EthAddr)>;
    /// Наш MAC (src-адрес кадров).
    fn local_mac(&self) -> EthAddr;
}

// ---------------------------------------------------------------------------
// in-process детерминированный носитель (тесты на любой платформе)
// ---------------------------------------------------------------------------

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct QueueEthInner {
    rx: VecDeque<(Vec<u8>, EthAddr)>,
    dropped: u64,
}

/// Конец очереди-носителя: send кладёт пиру, recv читает своё.
pub struct QueueEthEnd {
    inner: Arc<Mutex<QueueEthInner>>,
    peer: Arc<Mutex<QueueEthInner>>,
    mac: EthAddr,
    /// Детерминированные потери (LCG) для тестов надёжности.
    loss_num: u32,
    loss_den: u32,
    state: u64,
}

impl QueueEthEnd {
    fn new(mac: EthAddr) -> (Self, Self) {
        let a = Arc::new(Mutex::new(QueueEthInner::default()));
        let b = Arc::new(Mutex::new(QueueEthInner::default()));
        (
            Self { inner: a.clone(), peer: b.clone(), mac, loss_num: 0, loss_den: 1, state: 1 },
            Self { inner: b, peer: a, mac, loss_num: 0, loss_den: 1, state: 2 },
        )
    }
}

impl EthPort for QueueEthEnd {
    fn send_to(&mut self, payload: &[u8], _dst: EthAddr) -> std::io::Result<()> {
        // очередь — прямой канал к пиру: dst игнорируется (как будто два конца шнура);
        // детерминированный LCG-дроп: (state >> 33) % den < num
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        if self.loss_den > 1 && (self.state >> 33) % (self.loss_den as u64) < (self.loss_num as u64) {
            self.peer.lock().unwrap().dropped += 1;
            return Ok(());
        }
        self.peer.lock().unwrap().rx.push_back((payload.to_vec(), self.mac));
        Ok(())
    }

    fn try_recv(&mut self) -> Option<(Vec<u8>, EthAddr)> {
        self.inner.lock().unwrap().rx.pop_front()
    }

    fn local_mac(&self) -> EthAddr {
        self.mac
    }
}

/// Пара связанных концов ethernet-носителя (детерминированные тесты, любой ОС).
pub fn queue_pair() -> (QueueEthEnd, QueueEthEnd) {
    QueueEthEnd::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
}

/// Задать детерминированные потери носителя (num/den, как 30/100).
pub fn set_queue_loss(e: &mut QueueEthEnd, num: u32, den: u32) {
    e.loss_num = num;
    e.loss_den = den.max(1);
}

// ---------------------------------------------------------------------------
// реальный носитель: AF_PACKET raw-socket (Linux, CAP_NET_RAW)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod packet {
    use super::*;
    use std::io;
    use std::os::unix::io::RawFd;

    /// AF_PACKET носитель: EtherType `ETHERTYPE_NOSI` на указанном интерфейсе.
    /// Outgoing-копии и свои кадры фильтруются (иначе узел ловит сам себя).
    pub struct PacketEthCarrier {
        fd: RawFd,
        mac: EthAddr,
        ifindex: i32,
        buf: Vec<u8>,
    }

    impl PacketEthCarrier {
        /// Открыть носитель на интерфейсе (например, "eth0"); нужен CAP_NET_RAW.
        /// src-MAC кадров = MAC устройства.
        pub fn open(iface: &str) -> io::Result<Self> {
            let mac = Self::iface_mac(iface)?;
            Self::open_with_src(iface, mac)
        }

        /// Открыть носитель с ВИРТУАЛЬНЫМ src-MAC (два узла на одном интерфейсе
        /// должны различаться, иначе приёмник считает кадры «своими» и отбрасывает).
        pub fn open_with_src(iface: &str, src: EthAddr) -> io::Result<Self> {
            unsafe {
                // protocol=ANY: EtherType фильтруем сами (устойчивее, чем фильтр
                // на конкретный протокол); привязка к интерфейсу по ifindex
                let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // неблокирующий режим: try_recv без потоков и блокировок
                if libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) < 0 {
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(e);
                }
                let ifindex = if_index(fd, iface).map_err(|e| {
                    libc::close(fd);
                    e
                })?;
                let mut sa: libc::sockaddr_ll = std::mem::zeroed();
                sa.sll_family = libc::AF_PACKET as u16;
                sa.sll_protocol = (ETHERTYPE_NOSI).to_be();
                sa.sll_ifindex = ifindex;
                if libc::bind(
                    fd,
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_ll>() as u32,
                ) < 0
                {
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(e);
                }
                // promiscuous: без него сокет получает только кадры, адресованные
                // MAC устройства, а у нас dst — виртуальный MAC узла
                let mut mreq: libc::packet_mreq = std::mem::zeroed();
                mreq.mr_ifindex = ifindex;
                mreq.mr_type = libc::PACKET_MR_PROMISC as u16;
                if libc::setsockopt(
                    fd,
                    libc::SOL_PACKET,
                    libc::PACKET_ADD_MEMBERSHIP,
                    &mreq as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::packet_mreq>() as u32,
                ) < 0
                {
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(e);
                }
                Ok(Self { fd, mac: src, ifindex, buf: vec![0u8; 1518] })
            }
        }

        /// MAC устройства (по умолчанию src-MAC кадров).
        pub fn iface_mac(iface: &str) -> io::Result<EthAddr> {
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mac = unsafe { hw_addr(fd, iface) };
            unsafe { libc::close(fd) };
            mac
        }
    }

    impl Drop for PacketEthCarrier {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }

    unsafe fn if_index(fd: RawFd, iface: &str) -> io::Result<i32> {
        let mut req: libc::ifreq = std::mem::zeroed();
        let name = iface.as_bytes();
        if name.len() >= libc::IFNAMSIZ {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "имя интерфейса длинное"));
        }
        for (i, &b) in name.iter().enumerate() {
            req.ifr_name[i] = b as libc::c_char;
        }
        if libc::ioctl(fd, libc::SIOCGIFINDEX, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(req.ifr_ifru.ifru_ifindex)
    }

    unsafe fn hw_addr(fd: RawFd, iface: &str) -> io::Result<EthAddr> {
        let mut req: libc::ifreq = std::mem::zeroed();
        let name = iface.as_bytes();
        for (i, &b) in name.iter().enumerate() {
            req.ifr_name[i] = b as libc::c_char;
        }
        if libc::ioctl(fd, libc::SIOCGIFHWADDR, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        // ARPHRD_ETHER = 1: MAC в ifru_hwaddr.sa_data (байты там i8)
        let sa_data = &req.ifr_ifru.ifru_hwaddr.sa_data;
        let mut mac = [0u8; 6];
        for (m, &b) in mac.iter_mut().zip(sa_data[..6].iter()) {
            *m = b as u8;
        }
        Ok(mac)
    }

    impl EthPort for PacketEthCarrier {
        fn send_to(&mut self, payload: &[u8], dst: EthAddr) -> io::Result<()> {
            unsafe {
                // ПОЛНЫЙ eth-кадр со своим src-MAC: SOCK_RAW не перезаписывает
                // заголовок, а приёмник на том же интерфейсе получает outgoing-
                // копию (egress-tap ядро раздаёт всем AF_PACKET-сокетам девайса)
                let frame = encode_eth(dst, self.mac, ETHERTYPE_NOSI, payload);
                let n = libc::send(
                    self.fd,
                    frame.as_ptr() as *const libc::c_void,
                    frame.len(),
                    0,
                );
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        }

        fn try_recv(&mut self) -> Option<(Vec<u8>, EthAddr)> {
            unsafe {
                let mut sa: libc::sockaddr_ll = std::mem::zeroed();
                let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                let n = libc::recvfrom(
                    self.fd,
                    self.buf.as_mut_ptr() as *mut libc::c_void,
                    self.buf.len(),
                    0,
                    &mut sa as *mut _ as *mut libc::sockaddr,
                    &mut slen,
                );
                if n <= 0 {
                    return None; // EAGAIN/ошибка — вызывающий тикнет и повторит
                }
                let frame = &self.buf[..n as usize];
                let Ok((_, src, ty, payload)) = decode_eth(frame) else {
                    return None;
                };
                // свой кадр (виртуальный MAC совпадает) — не чужие данные;
                // outgoing-копии (pkttype=4) принимаем: на общем интерфейсе это
                // единственный путь кадра к соседнему сокету
                if src == self.mac || ty != ETHERTYPE_NOSI {
                    return None;
                }
                Some((payload.to_vec(), src))
            }
        }

        fn local_mac(&self) -> EthAddr {
            self.mac
        }
    }
}

#[cfg(target_os = "linux")]
pub use packet::PacketEthCarrier;

/// Не-loopback интерфейсы (для CI-теста на реальном носителе).
#[cfg(target_os = "linux")]
pub fn real_ifaces() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(dir) = std::fs::read_dir("/sys/class/net") {
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name != "lo" {
                out.push(name);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosi_l1_link::{frame as l1_frame, GuardedLink};

    #[test]
    fn eth_header_roundtrip() {
        let src: EthAddr = [2, 0, 0, 0, 0, 1];
        let dst: EthAddr = [2, 0, 0, 0, 0, 2];
        let f = encode_eth(dst, src, ETHERTYPE_NOSI, b"nosi");
        let (d, s, ty, p) = decode_eth(&f).unwrap();
        assert_eq!((d, s, ty), (dst, src, ETHERTYPE_NOSI));
        assert_eq!(p, b"nosi");
        assert_eq!(f.len(), ETH_HDR_LEN + 4);
        assert_eq!(decode_eth(&f[..10]), Err(EthErr::TooShort));
    }

    /// Полная трасса уровня L1 поверх ethernet-носителя:
    /// payload → L1-кадр (magic/CRC) → eth → приёмник → GuardedLink.accept.
    #[test]
    fn guarded_l1_frame_over_queue_medium() {
        let (mut a, mut b) = queue_pair();
        let l1 = l1_frame(0, 7, 1, b"nosi-l1-payload");
        a.send_to(&l1, BROADCAST).unwrap();
        let (payload, src) = b.try_recv().unwrap();
        assert_eq!(src, a.local_mac());
        let mut link = GuardedLink::new(256, 100);
        assert_eq!(link.accept(&payload).unwrap(), b"nosi-l1-payload");
        // битый кадр не проходит GuardedLink
        let mut bad = l1_frame(0, 7, 2, b"corrupt");
        let n = bad.len();
        bad[n - 6] ^= 0xFF;
        a.send_to(&bad, BROADCAST).unwrap();
        let (payload, _) = b.try_recv().unwrap();
        assert!(link.accept(&payload).is_err());
    }

    /// Детерминированные потери носителя: LCG режет ровно по правилу num/den.
    #[test]
    fn queue_medium_loss_is_deterministic() {
        let (mut a, mut b) = queue_pair();
        set_queue_loss(&mut a, 50, 100);
        let n = 200;
        for i in 0..n {
            a.send_to(format!("p{i}").as_bytes(), BROADCAST).unwrap();
        }
        let mut got = 0;
        while b.try_recv().is_some() {
            got += 1;
        }
        // 50% потерь на 200 кадрах — допуск на LCG-отклонение
        assert!((80..=120).contains(&got), "got {got}");
    }

    /// E2E сеанса L2 поверх ethernet-носителя (без IP): подписанный хэндшейк
    /// hello2/accept2 и защищённый обмен — AES-модель замены TCP/IP в LAN.
    #[test]
    fn l2_session_over_queue_eth_medium() {
        use nosi_l2_mesh::{handshake2, id_from_ed, MeshNode, RealCatalog};
        let ia = nosi_l2_mesh::Identity::from_seed([11u8; 32]);
        let ib = nosi_l2_mesh::Identity::from_seed([12u8; 32]);
        let mut na = MeshNode::from_identity(ia.clone());
        let mut nb = MeshNode::from_identity(ib.clone());
        let (mut ea, mut eb) = queue_pair();
        let mac_a = ea.local_mac();
        let mac_b = eb.local_mac();

        let mut book_a = RealCatalog::new();
        let id_b = book_a.register(ib.ed_pub_bytes(), ib.x_pub.to_bytes(), "b");
        let mut book_b = RealCatalog::new();
        let id_a = book_b.register(ia.ed_pub_bytes(), ia.x_pub.to_bytes(), "a");

        // hello/accept поверх носителя (кадры — через L1-обёртку)
        let hello = handshake2::hello2(&ia);
        ea.send_to(&l1_frame(0, 1, 1, &hello), mac_b).unwrap();
        let (p, _) = eb.try_recv().unwrap();
        let mut link_b = GuardedLink::new(256, 100);
        let hello = link_b.accept(&p).unwrap();
        let (_, accept) = handshake2::on_hello2(&mut nb, &ib, &book_b, &hello).unwrap();
        eb.send_to(&l1_frame(0, 1, 1, &accept), mac_a).unwrap();
        let (p, _) = ea.try_recv().unwrap();
        let mut link_a = GuardedLink::new(256, 100);
        let accept = link_a.accept(&p).unwrap();
        handshake2::on_accept2(&mut na, &ia, &book_a, id_b, &accept).unwrap();
        assert_eq!(id_from_ed(&ib.ed_pub_bytes()), id_b);

        // защищённый обмен: A → B капсула L2
        let pkt = na.send_secured(id_b, b"eth-no-ip").unwrap();
        ea.send_to(&l1_frame(0, 1, 2, &pkt), mac_b).unwrap();
        let (p, _) = eb.try_recv().unwrap();
        let pkt = link_b.accept(&p).unwrap();
        let (src, inner) = nb.receive_secured(&pkt).unwrap();
        assert_eq!(src, id_a);
        assert_eq!(inner, b"eth-no-ip");
    }

    /// Реальный AF_PACKET-носитель в CI (root, ubuntu): два raw-socket на одном
    /// интерфейсе обмениваются кадрами EtherType 0x88B5 — LAN без IP на живом железе.
    #[test]
    #[ignore] // запускается под root: sudo cargo test -p nosi-eth -- --ignored
    #[cfg(target_os = "linux")]
    fn packet_eth_real_iface_loopback() {
        // veth-пара = «кабель» внутри ядра: кадр с nosiA появляется как ВХОДЯЩИЙ
        // на nosiB (не зависит от поведения vSwitch и outgoing-tap)
        let sh = |args: &[&str]| {
            let out = std::process::Command::new("ip").args(args).output();
            out.map(|o| o.status.success()).unwrap_or(false)
        };
        if !sh(&["link", "add", "nosiA", "type", "veth", "peer", "name", "nosiB"]) {
            eprintln!("skip: не удалось создать veth-пару (нужен root/CAP_NET_ADMIN)");
            return;
        }
        let _ = sh(&["link", "set", "nosiA", "up"]);
        let _ = sh(&["link", "set", "nosiB", "up"]);
        let mut a = match PacketEthCarrier::open("nosiA") {
            Ok(c) => c,
            Err(e) => {
                eprintln!("skip: носитель nosiA: {e}");
                let _ = sh(&["link", "del", "nosiA"]);
                return;
            }
        };
        let mut b = match PacketEthCarrier::open("nosiB") {
            Ok(c) => c,
            Err(e) => {
                eprintln!("skip: носитель nosiB: {e}");
                let _ = sh(&["link", "del", "nosiA"]);
                return;
            }
        };
        let mac_a = a.local_mac();
        let mac_b = b.local_mac();
        let l1 = l1_frame(0, 7, 42, b"nosi-eth-real");
        a.send_to(&l1, mac_b).unwrap();
        // опрос до 5 с без блокирующих циклов
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut got = None;
        while std::time::Instant::now() < deadline {
            if let Some((payload, src)) = b.try_recv() {
                if src == mac_a {
                    got = Some(payload);
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = sh(&["link", "del", "nosiA"]);
        let payload = got.expect("кадр от A не дошёл до B через veth");
        let mut link = GuardedLink::new(256, 100);
        assert_eq!(link.accept(&payload).unwrap(), b"nosi-eth-real");
    }
}
