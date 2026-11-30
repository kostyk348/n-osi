//!nosi-tund — демон N-OSI: TUN ↔ капсулы ↔ UDP-карриер (Linux, нужен CAP_NET_ADMIN).
//!
//! Точка-точка MVP:
//!   nosi-tund --bind 0.0.0.0:40817 --tun nosi0 --key-hex <64hex> [--peer <ip:port>] [--tofu]
//!
//! Поднятие интерфейса (снаружи, под root):
//!   ip addr add 10.66.0.1/30 dev nosi0 && ip link set nosi0 mtu 1400 up

fn main() {
    #[cfg(target_os = "linux")]
    linux::run();
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("nosi-tund: требуется Linux (TUN-интерфейс)");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use std::sync::atomic::{AtomicU64, Ordering};

    use nosi_carrier::UdpCarrier;
    use nosi_daemon::{Daemon, Handle, TunPort};
    use nosi_l2_mesh::{handshake2, Identity, MeshNode, RealCatalog};
    use nosi_tun::tun::TunDevice;

    /// Адаптер TUN под порт демона.
    struct TunWrap {
        t: TunDevice,
    }

    impl TunPort for TunWrap {
        fn read_out(&mut self) -> Option<Vec<u8>> {
            let mut buf = vec![0u8; 65535];
            match self.t.read(&mut buf) {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    Some(buf)
                }
                Err(_) => None,
            }
        }
        fn write_in(&mut self, pkt: &[u8]) {
            let _ = self.t.write(pkt);
        }
    }

    fn hex32(s: &str) -> Option<[u8; 32]> {
        let b: Vec<u8> = (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
            .collect::<Option<_>>()?;
        b.try_into().ok()
    }

    struct NullTun;

    impl TunPort for NullTun {
        fn read_out(&mut self) -> Option<Vec<u8>> {
            None
        }
        fn write_in(&mut self, _pkt: &[u8]) {}
    }

    pub fn run() {
        let mut bind = "0.0.0.0:40817".to_string();
        let mut tun_name = "nosi0".to_string();
        let mut key_hex: Option<String> = None;
        let mut peer: Option<SocketAddr> = None;
        let mut tofu = false;
        let mut serve: Option<std::path::PathBuf> = None;
        let mut bridge: Option<String> = None;
        let mut no_tun = false;
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            match a.as_str() {
                "--bind" => bind = it.next().expect("--bind требует адрес"),
                "--tun" => tun_name = it.next().expect("--tun требует имя"),
                "--key-hex" => key_hex = it.next(),
                "--peer" => peer = Some(it.next().expect("--peer требует адрес").parse().expect("--peer ip:port")),
                "--tofu" => tofu = true,
                "--serve" => serve = Some(it.next().expect("--serve требует каталог").into()),
                "--bridge" => bridge = it.next(),
                "--no-tun" => no_tun = true,
                other => {
                    eprintln!("неизвестный аргумент {other}; см. шапку файла");
                    std::process::exit(2);
                }
            }
        }
        let seed = hex32(&key_hex.expect("--key-hex обязателен (64 hex-символа)"))
            .expect("--key-hex: 64 hex-символа = 32 байта");
        let identity = Identity::from_seed(seed);
        let node = MeshNode::from_identity(identity.clone());
        let carrier = UdpCarrier::bind(&bind).expect("bind");
        let tun = if no_tun { None } else {
            Some(TunDevice::open(&tun_name).expect("TUN: нужен root / CAP_NET_ADMIN"))
        };
        println!(
            "nosi-tund: id={:016x} tun={} bind={}",
            u64::from_be_bytes(node.id),
            tun.as_ref().map(|t| t.name()).unwrap_or("(нет, --no-tun)"),
            bind
        );

        let mut daemon_inner = Daemon::new(node, Box::new(carrier));
        daemon_inner.adaptive_retx = true; // таймаут ретрансмита подстраивается под RTT
        let daemon = Arc::new(Mutex::new(daemon_inner));

        // Поток TUN → капсулы: ЧИТАЮЩИЙ хэндл (dup fd) владеется потоком —
        // блокирующий read не держит общий мьютекс (иначе main↔TUN дедлок).
        if let Some(t) = &tun {
            let d_tun = daemon.clone();
            let mut reader = TunWrap { t: t.dup_for_read().expect("dup TUN fd") };
            std::thread::spawn(move || loop {
                match TunPort::read_out(&mut reader) {
                    Some(pkt) => {
                        if let Err(e) = d_tun.lock().unwrap().push_ip(&pkt) {
                            // нет туннеля/сессии/кредитов — пакет теряется (MVP)
                            eprintln!("push_ip: {e}");
                        }
                    }
                    None => std::thread::sleep(Duration::from_millis(10)),
                }
            });
        }

        // Сервер HTTP (--serve): запросы из туннеля → файлы каталога → ответ
        if let Some(root) = serve {
            nosi_daemon::spawn_server(daemon.clone(), root);
            println!("http-сервер: запущен");
        }

        // Мост HTTP (--bridge): браузер → локальный TCP → туннель → сервер.
        // Цель моста — настроенный --peer; его id узнаётся в хэндшейке, поэтому
        // мост поднимается лениво, при первом ACCEPT.
        let mut bridge_started = false;

        // Главный цикл: карриер → диспетчер; периодический HELLO, пока нет туннеля.
        // ПИШУЩИЙ хэндл TUN владеется этим циклом; порядок захвата один:
        // сначала TUN-запись, потом daemon — дедлок исключён.
        let mut writer: Box<dyn TunPort> = match &tun {
            Some(t) => Box::new(TunWrap { t: t.dup_for_read().expect("dup TUN fd") }),
            None => Box::new(NullTun),
        };
        let mut catalog = RealCatalog::new();
        let mut sent_cap = false;
        let started = Instant::now();
        loop {
            let mut d = daemon.lock().unwrap();
            // часы демона: реальное время с запуска (мс)
            d.clock_ms = started.elapsed().as_millis() as u64;
            let _ = d.tick(); // ретрансмиты + пакетный ACK
            if peer.is_some() && !sent_cap {
                if d.tunnel_ready() {
                    sent_cap = true;
                } else {
                    let hello = handshake2::hello2(&identity);
                    let _ = d.carrier.send_to(&hello, peer.unwrap());
                }
            }
            let datagram = d.carrier.try_recv();
            drop(d);
            let Some((pkt, from)) = datagram else {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            };
            let mut d = daemon.lock().unwrap();
            let res = d.handle_datagram(&pkt, from, &mut *writer, &mut catalog, &identity, tofu);
            match res {
                Ok(Handle::Hello { reply, peer }) => {
                    println!("handshake: HELLO от {:016x}", u64::from_be_bytes(peer));
                    let _ = d.carrier.send_to(&reply, from);
                }
                Ok(Handle::Accept { peer }) => {
                    println!("handshake: ACCEPT от {:016x}, отправляю свою Capability", u64::from_be_bytes(peer));
                    let _ = d.send_my_cap(peer);
                    if let Some(addr) = bridge.take() {
                        if !bridge_started {
                            bridge_started = true;
                            let bd = daemon.clone();
                            nosi_daemon::spawn_bridge(bd, &addr, peer).expect("bridge bind");
                            println!("http-мост: слушаю {addr}");
                        }
                    }
                }
                Ok(Handle::CapReceived { peer }) => {
                    sent_cap = true;
                    println!("туннель готов: Capability от {:016x} подтверждена", u64::from_be_bytes(peer));
                    let _ = d.send_my_cap(peer);
                }
                Ok(_) => {}
                Err(e) => eprintln!("обработка: {e}"),
            }
        }
    }
}
