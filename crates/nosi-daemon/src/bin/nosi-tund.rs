//!nosi-tund — демон N-OSI: TUN ↔ капсулы ↔ UDP-карриер (Linux, нужен CAP_NET_ADMIN).
//!
//! Два носителя на выбор:
//!   UDP:  nosi-tund --bind 0.0.0.0:40817 --tun nosi0 --key-hex <64hex> [--peer <ip:port>] [--tofu]
//!   ETH:  nosi-tund --eth eth0 --no-tun --key-hex <64hex>   (LAN без IP-слоя, M5)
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

    use nosi_carrier::{EthMedium, PeerAddr, UdpCarrier};
    use nosi_daemon::{Daemon, Handle, TunPort};
    use nosi_l2_mesh::{handshake2, Identity, MeshNode, RealCatalog};
    use nosi_tun::tun::TunDevice;

    /// Виртуальный MAC узла из его адреса: локально-администрируемый (0x02).
    fn mac_from_id(id: [u8; 8]) -> [u8; 6] {
        [id[0] | 0x02, id[1], id[2], id[3], id[4], id[5]]
    }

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
        let mut eth_iface: Option<String> = None;
        let mut ui: Option<String> = None;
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
                "--eth" => eth_iface = Some(it.next().expect("--eth требует имя интерфейса")),
                "--ui" => ui = it.next(),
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
        // носитель: raw-Ethernet (LAN без IP) или UDP поверх обычного IP
        let mut carrier: Box<dyn nosi_carrier::CarrierPort> = match &eth_iface {
            Some(iface) => {
                println!("носитель: raw-Ethernet {iface} (EtherType 0x88B5)");
                Box::new(EthMedium::new(Box::new(
                    nosi_eth::PacketEthCarrier::open_with_src(iface, mac_from_id(node.id))
                        .expect("AF_PACKET: нужен root/CAP_NET_RAW и существующий интерфейс"),
                )))
            }
            None => Box::new(UdpCarrier::bind(&bind).expect("bind")),
        };
        let tun = if no_tun { None } else {
            Some(TunDevice::open(&tun_name).expect("TUN: нужен root / CAP_NET_ADMIN"))
        };
        println!(
            "nosi-tund: id={:016x} tun={} bind={}",
            u64::from_be_bytes(node.id),
            tun.as_ref().map(|t| t.name()).unwrap_or("(нет, --no-tun)"),
            bind
        );

        let mut daemon_inner = Daemon::new(node, carrier);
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

        // Панель состояния (GUI): живой дашборд на localhost
        if let Some(addr) = ui {
            nosi_daemon::spawn_ui(daemon.clone(), &addr).expect("ui bind");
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
        // кому уже отправили свою Capability (по пиру — не глобальный флаг:
        // иначе мультипир ломается, а безусловная отправка в ответ на CAP
        // даёт бесконечный пинг-понг CAP↔CAP)
        let mut caps_sent: std::collections::HashSet<[u8; 8]> = std::collections::HashSet::new();
        // цель HELLO: в eth-режиме — широковещательный MAC (все узлы N-OSI в домене)
        let hello_target: Option<PeerAddr> = match &eth_iface {
            Some(_) => Some(PeerAddr::Eth(nosi_eth::BROADCAST)),
            None => peer.map(PeerAddr::Udp),
        };
        let started = Instant::now();
        loop {
            let mut d = daemon.lock().unwrap();
            // часы демона: реальное время с запуска (мс)
            d.clock_ms = started.elapsed().as_millis() as u64;
            let _ = d.tick(); // ретрансмиты + пакетный ACK
            let _ = d.hello_candidates(); // discovery: hello обнаруженным через gossip
            if hello_target.is_some() && !sent_cap {
                if d.tunnel_ready() {
                    sent_cap = true;
                } else {
                    let hello = handshake2::hello2(&identity);
                    let _ = d.carrier.send_to(&hello, hello_target.unwrap());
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
                Ok(Handle::Hello { peer, .. }) => {
                    println!("handshake: HELLO от {:016x} (ответ отправлен)", u64::from_be_bytes(peer));
                }
                Ok(Handle::Accept { peer }) => {
                    println!("handshake: ACCEPT от {:016x}, отправляю свою Capability", u64::from_be_bytes(peer));
                    if caps_sent.insert(peer) {
                        let _ = d.send_my_cap(peer);
                    }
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
                    // отвечаем своей Capability ровно один раз на пира (анти-петля)
                    if caps_sent.insert(peer) {
                        let _ = d.send_my_cap(peer);
                    }
                }
                Ok(_) => {}
                Err(e) => eprintln!("обработка: {e}"),
            }
        }
    }
}
