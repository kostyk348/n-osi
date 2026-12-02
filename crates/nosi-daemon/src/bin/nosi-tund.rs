//!nosi-tund — демон N-OSI: TUN ↔ капсулы ↔ UDP-карриер (Linux, нужен CAP_NET_ADMIN).
//!
//! Два носителя на выбор:
//!   UDP:  nosi-tund --bind 0.0.0.0:40817 --tun nosi0 --key-hex <64hex> [--peer <ip:port>] [--tofu]
//!   ETH:  nosi-tund --eth eth0 --no-tun --key-hex <64hex>   (LAN без IP-слоя, M5)
//!
//! Поднятие интерфейса (снаружи, под root):
//!   ip addr add 10.66.0.1/30 dev nosi0 && ip link set nosi0 mtu 1400 up

fn main() {
    node::run();
}

mod node {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[cfg(target_os = "linux")]
    use std::sync::atomic::{AtomicU64, Ordering};

    use nosi_carrier::{PeerAddr, UdpCarrier};
    #[cfg(target_os = "linux")]
    use nosi_carrier::EthMedium;
    use nosi_daemon::{Daemon, Handle, TunPort};
    use nosi_l2_mesh::{handshake2, Identity, MeshNode, RealCatalog};
    #[cfg(target_os = "linux")]
    use nosi_tun::tun::TunDevice;

    /// Виртуальный MAC узла из его адреса: локально-администрируемый (0x02).
    fn mac_from_id(id: [u8; 8]) -> [u8; 6] {
        [id[0] | 0x02, id[1], id[2], id[3], id[4], id[5]]
    }

    /// Адаптер TUN под порт демона (только Linux).
    #[cfg(target_os = "linux")]
    struct TunWrap {
        t: TunDevice,
    }

    #[cfg(target_os = "linux")]
    unsafe impl Send for TunWrap {}

    #[cfg(target_os = "linux")]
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

    /// TUN-хэндл: на Linux настоящий, на прочих ОС — заглушка (режим UDP).
    struct TunHandle {
        #[cfg(target_os = "linux")]
        t: TunDevice,
    }

    impl TunHandle {
        #[cfg(target_os = "linux")]
        fn name(&self) -> &str {
            self.t.name()
        }
        #[cfg(not(target_os = "linux"))]
        fn name(&self) -> &str {
            "(нет)"
        }
        /// Новый читатель/писатель TUN (dup fd).
        fn reader(&self) -> Box<dyn TunPort + Send> {
            #[cfg(target_os = "linux")]
            {
                Box::new(TunWrap {
                    t: self.t.dup_for_read().expect("dup TUN fd"),
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                Box::new(NullTun)
            }
        }
    }

    struct NullTun;
    // Порты TUN живут в своих потоках: Send обязателен для Box<dyn TunPort>.
    unsafe impl Send for NullTun {}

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
        let mut doctor_mode = false;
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
                "--help" | "-h" => {
                    help();
                    return;
                }
                "--doctor" => doctor_mode = true,
                other => {
                    eprintln!("неизвестный аргумент {other}; см. шапку файла");
                    std::process::exit(2);
                }
            }
        }
        if doctor_mode {
            std::process::exit(doctor(&bind, &tun_name, key_hex.as_deref(), eth_iface.as_deref()));
        }
        let seed = hex32(&key_hex.expect("--key-hex обязателен (64 hex-символа) — см. --help"))
            .expect("--key-hex: 64 hex-символа = 32 байта");
        let identity = Identity::from_seed(seed);
        let node = MeshNode::from_identity(identity.clone());
        // носитель: raw-Ethernet (LAN без IP) или UDP поверх обычного IP
        let carrier: Box<dyn nosi_carrier::CarrierPort> = if let Some(iface) = &eth_iface {
            #[cfg(target_os = "linux")]
            {
                println!("носитель: raw-Ethernet {iface} (EtherType 0x88B5)");
                Box::new(EthMedium::new(Box::new(
                    nosi_eth::PacketEthCarrier::open_with_src(iface, mac_from_id(node.id))
                        .expect("AF_PACKET: нужен root/CAP_NET_RAW и существующий интерфейс"),
                )))
            }
            #[cfg(not(target_os = "linux"))]
            {
                eprintln!("--eth (raw-Ethernet) доступен только на Linux; здесь — UDP без TUN");
                let _ = iface;
                std::process::exit(2);
            }
        } else {
            match UdpCarrier::bind(&bind) {
                Ok(c) => Box::new(c),
                Err(e) => {
                    eprintln!(
                        "не удалось занять {bind}: {e}
  подсказка: порт занят? запусти --doctor или укажи другой порт: --bind 127.0.0.1:40818"
                    );
                    std::process::exit(2);
                }
            }
        };
        let tun: Option<TunHandle> = if no_tun || !nosi_tun::supported() {
            if !no_tun && !nosi_tun::supported() {
                println!("TUN на этой ОС недоступен — работаю в режиме UDP (как --no-tun)");
            }
            None
        } else {
            #[cfg(target_os = "linux")]
            {
                Some(TunHandle {
                    t: TunDevice::open(&tun_name).expect("TUN: нужен root / CAP_NET_ADMIN"),
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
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
            let mut reader = t.reader();
            std::thread::spawn(move || loop {
                match reader.read_out() {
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
            if let Err(e) = nosi_daemon::spawn_ui(daemon.clone(), &addr) {
                eprintln!("панель на {addr} не поднялась: {e} — узел продолжает работу");
            }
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
        let mut writer: Box<dyn TunPort + Send> = match &tun {
            Some(t) => t.reader(),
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
        let mut seen_errors: std::collections::HashSet<String> = std::collections::HashSet::new();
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
                Err(e) => {
                    // одна и та же ошибка не должна заливать консоль: печатаем первый раз
                    let msg = format!("{e}");
                    if seen_errors.insert(msg.clone()) {
                        eprintln!("обработка: {msg}");
                        if msg.contains("пир не в каталоге") {
                            eprintln!(
                                "  подсказка: при первом контакте нужен --tofu на ОБЕИХ сторонах                                  (или заранее прописанный каталог пиров)"
                            );
                        }
                    }
                }
            }
        }
    }

    /// `--help`: одна страница, без чтения исходников.
    fn help() {
        println!(
"nosi-tund — демон N-OSI (TUN ↔ капсулы ↔ UDP/Ethernet)

  nosi-tund --key-hex <64 hex>                  поднять узел на UDP :40817
  nosi-tund --key-hex <64 hex> --peer 1.2.3.4:40817 --tofu
                                                соединиться с пиром
  nosi-tund --key-hex <64 hex> --eth eth0 --no-tun
                                                LAN без IP-слоя (EtherType 0x88B5)
  nosi-tund --key-hex <64 hex> --serve ./site --ui 127.0.0.1:8099
                                                отдать каталог по N-OSI + панель
  nosi-tund --key-hex <64 hex> --bridge 127.0.0.1:8080
                                                браузер → N-OSI-сервер пира
  nosi-tund --doctor                            проверить окружение
  nosi-tund --help                              эта страница

Флаги: --bind, --tun, --key-hex, --peer, --tofu, --serve, --bridge, --no-tun,
       --eth, --ui, --doctor, --help
Сгенерировать ключ:  openssl rand -hex 32
Интерфейс:           ip addr add 10.66.0.1/30 dev nosi0 && ip link set nosi0 mtu 1400 up
"
        );
    }

    /// `--doctor`: что не так с окружением — до запуска, а не в панике.
    /// Возвращает код выхода: 0 — всё готово, 1 — есть блокеры, 2 — предупреждения.
    fn doctor(bind: &str, tun_name: &str, key: Option<&str>, eth: Option<&str>) -> i32 {
        let mut blockers = 0;
        let mut warnings = 0;
        let ok = |s: &str| println!("  ✓ {s}");
        let warn = |s: &str, warnings: &mut i32| {
            println!("  ! {s}");
            *warnings += 1;
        };
        let fail = |s: &str, blockers: &mut i32| {
            println!("  ✗ {s}");
            *blockers += 1;
        };

        println!("nosi-tund --doctor");
        println!("система:");
        let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "неизвестно".into());
        println!("  ядро {rel}");

        println!("TUN:");
        #[cfg(target_os = "linux")]
        match std::fs::OpenOptions::new().read(true).write(true).open("/dev/net/tun") {
            Ok(_) => ok("/dev/net/tun открывается"),
            Err(e) => fail(
                &format!("/dev/net/tun: {e} — нужен root/CAP_NET_ADMIN (sudo setcap cap_net_admin+ep <бинарь>)"),
                &mut blockers,
            ),
        }
        #[cfg(not(target_os = "linux"))]
        {
            println!("  — не Linux: TUN нет, узел работает по UDP (сервер/UI/мост доступны)");
        }
        if tun_name.len() > 15 {
            fail(&format!("имя интерфейса {tun_name} длиннее 15 символов"), &mut blockers);
        } else {
            ok(&format!("имя интерфейса «{tun_name}» допустимо"));
        }

        println!("сеть:");
        match std::net::UdpSocket::bind(bind) {
            Ok(_) => ok(&format!("UDP {bind} свободен")),
            Err(e) => warn(&format!("UDP {bind}: {e} — порт занят или адрес недоступен"), &mut warnings),
        }
        if let Some(iface) = eth {
            let path = format!("/sys/class/net/{iface}");
            if std::path::Path::new(&path).exists() {
                ok(&format!("интерфейс {iface} существует"));
            } else {
                fail(&format!("интерфейса {iface} нет (ip link show)"), &mut blockers);
            }
        }

        println!("ключ:");
        match key {
            Some(k) => {
                let good = k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit());
                if good {
                    ok("ключ: 32 байта hex");
                } else {
                    fail("ключ должен быть 64 hex-символа (openssl rand -hex 32)", &mut blockers);
                }
            }
            None => warn("--key-hex не задан: без него узел не поднимется", &mut warnings),
        }

        println!("готовность:");
        if blockers == 0 {
            println!("  можно запускать");
            if warnings > 0 {
                println!("  предупреждений: {warnings}");
                2
            } else {
                0
            }
        } else {
            println!("  блокеров: {blockers}, предупреждений: {warnings}");
            1
        }
    }
}
