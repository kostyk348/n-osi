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

    /// Конфиг-файл `nosi.toml`: то же, что флаги, но один раз и по-человечески.
    #[derive(Debug, Default, serde::Deserialize)]
    struct FileCfg {
        bind: Option<String>,
        tun: Option<String>,
        key_hex: Option<String>,
        key_file: Option<String>,
        peer: Option<String>,
        tofu: Option<bool>,
        serve: Option<String>,
        bridge: Option<String>,
        no_tun: Option<bool>,
        eth: Option<String>,
        ui: Option<String>,
        scene: Option<String>,
        /// Кому разрешено получать сцену (hex-id узлов). Пусто — всем туннелям.
        scene_allow: Option<Vec<String>>,
        /// Какие окна (id узлов) разрешено отдавать через мост. Пусто — все.
        window_allow: Option<Vec<u32>>,
    }

    fn die(msg: &str) -> ! {
        eprintln!("{msg}");
        std::process::exit(2);
    }

    fn load_cfg(path: &str) -> FileCfg {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| die(&format!("конфиг {path}: {e}\n  подсказка: создай его через --init")));
        toml::from_str(&text).unwrap_or_else(|e| die(&format!("конфиг {path}: {e}")))
    }

    fn init_cfg(path: &str) {
        if std::path::Path::new(path).exists() {
            die(&format!("{path} уже существует — не перезаписываю"));
        }
        use rand::Rng;
        let key: String = rand::thread_rng()
            .gen::<[u8; 32]>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let text = r#"# Конфиг узла N-OSI. Флаги командной строки важнее файла.
# порт, на котором слушаем другие узлы
bind = "0.0.0.0:40817"
# имя TUN-интерфейса (Linux, root); на Windows поле игнорируется
tun = "nosi0"
# идентичность узла: id = f(ключ). НИКОМУ не показывай этот файл.
key_hex = "KEYHEX"
# отдавать каталог по N-OSI (/): раскомментируй, если нужно
# serve = "./site"
# локальный порт-мост к серверу пира
# bridge = "127.0.0.1:8080"
# с кем соединяться при старте
# peer = "1.2.3.4:40817"
tofu = true
# панель состояния
ui = "127.0.0.1:8099"
# мост сцены: локальный UDP, который ходит по N-OSI (удалённый экран NeWS)
# scene = "127.0.0.1:7201"
# кому отдавать сцену (hex-id узлов через запятую). Пусто — всем туннелям.
# scene_allow = ["3475f98bd59fcfc0"]
# какие окна (id узлов) отдавать через мост; пусто — все
# window_allow = [42]
"#
        .replace("KEYHEX", &key);
        std::fs::write(path, text).unwrap_or_else(|e| die(&format!("запись {path}: {e}")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        println!("создан конфиг {path} (права 600) — правь и запускай: nosi-tund --config {path}");
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().skip(1).collect();

        // предварительно: --config и --init, чтобы флаги перекрывали файл
        let mut cfg_path: Option<String> = None;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--config" => cfg_path = args.get(i + 1).cloned(),
                "--init" => {
                    let p = match args.get(i + 1) {
                        Some(v) if !v.starts_with('-') => v.clone(),
                        _ => "nosi.toml".to_string(),
                    };
                    init_cfg(&p);
                    return;
                }
                _ => {}
            }
            i += 1;
        }
        let cfg = cfg_path.as_deref().map(load_cfg).unwrap_or_default();

        let mut bind = cfg.bind.clone().unwrap_or_else(|| "0.0.0.0:40817".into());
        let mut tun_name = cfg.tun.clone().unwrap_or_else(|| "nosi0".into());
        let mut key_hex = cfg.key_hex.clone();
        if key_hex.is_none() {
            if let Some(path) = &cfg.key_file {
                match std::fs::read_to_string(path) {
                    Ok(t) => key_hex = Some(t.trim().to_string()),
                    Err(e) => eprintln!("ключ {path}: {e}"),
                }
            }
        }
        let mut peer: Option<SocketAddr> = cfg.peer.as_deref().and_then(|p| match p.parse() {
            Ok(a) => Some(a),
            Err(_) => die(&format!("peer {p}: нужен ip:port")),
        });
        let mut tofu = cfg.tofu.unwrap_or(false);
        let mut serve: Option<std::path::PathBuf> = cfg.serve.clone().map(Into::into);
        let mut bridge = cfg.bridge.clone();
        let mut no_tun = cfg.no_tun.unwrap_or(false);
        let mut eth_iface = cfg.eth.clone();
        let mut ui = cfg.ui.clone();
        let mut scene_addr = cfg.scene.clone();
        let mut scene_allow: Vec<String> = cfg.scene_allow.clone().unwrap_or_default();
        let mut window_allow: Vec<u32> = cfg.window_allow.clone().unwrap_or_default();
        let mut doctor_mode = false;

        let mut it = args.into_iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--config" | "--init" => {
                    it.next();
                }
                "--bind" => bind = it.next().unwrap_or_else(|| die("--bind требует адрес")),
                "--tun" => tun_name = it.next().unwrap_or_else(|| die("--tun требует имя")),
                "--key-hex" => key_hex = it.next(),
                "--key-file" => {
                    let path = it.next().unwrap_or_else(|| die("--key-file требует путь"));
                    match std::fs::read_to_string(&path) {
                        Ok(t) => key_hex = Some(t.trim().to_string()),
                        Err(e) => die(&format!("ключ {path}: {e}")),
                    }
                }
                "--peer" => {
                    let v = it.next().unwrap_or_else(|| die("--peer требует адрес"));
                    peer = Some(v.parse().unwrap_or_else(|_| die(&format!("peer {v}: нужен ip:port"))));
                }
                "--tofu" => tofu = true,
                "--serve" => serve = Some(it.next().unwrap_or_else(|| die("--serve требует каталог")).into()),
                "--bridge" => bridge = it.next(),
                "--no-tun" => no_tun = true,
                "--eth" => eth_iface = Some(it.next().unwrap_or_else(|| die("--eth требует имя интерфейса"))),
                "--ui" => ui = it.next(),
                "--scene" => scene_addr = it.next(),
                "--window-allow" => {
                    if let Some(v) = it.next() {
                        window_allow.extend(v.split(',').filter_map(|x| x.trim().parse::<u32>().ok()));
                    }
                }
                "--scene-allow" => {
                    if let Some(v) = it.next() {
                        scene_allow.extend(v.split(',').map(|x| x.trim().to_string()));
                    }
                }
                "--help" | "-h" => {
                    help();
                    return;
                }
                "--version" | "-V" => {
                    println!("nosi-tund {} (N-OSI)", env!("CARGO_PKG_VERSION"));
                    return;
                }
                "--doctor" => doctor_mode = true,
                other => die(&format!("неизвестный аргумент {other}; см. --help")),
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
        // --- мост сцены: локальный UDP ↔ капсулы (удалённый экран NeWS по N-OSI).
        // NeWS (--serve-scene / --view) говорит обычным UDP, а узел заворачивает
        // эти же байты в подписанные капсулы и чанкует по MTU.
        let mut scene_sock: Option<std::net::UdpSocket> = None;
        let mut scene_app: Option<std::net::SocketAddr> = None;
        let mut scene_seq: u64 = 0;
        let mut denied_windows: std::collections::HashSet<u32> = std::collections::HashSet::new();
        if let Some(addr) = &scene_addr {
            match std::net::UdpSocket::bind(addr) {
                Ok(sock) => {
                    sock.set_nonblocking(true).ok();
                    let local = sock.local_addr().map(|a| a.to_string()).unwrap_or_default();
                    println!("мост сцены: udp {local} ↔ капсулы (--scene)");
                    scene_sock = Some(sock);
                }
                Err(e) => eprintln!("мост сцены {addr}: {e}"),
            }
        }
        let started = Instant::now();
        let mut seen_errors: std::collections::HashSet<String> = std::collections::HashSet::new();
        // приветствия печатаем один раз на пира: повторные HELLO/ACCEPT — норма хэндшейка
        let mut greeted: std::collections::HashSet<([u8; 8], u8)> = std::collections::HashSet::new();
        let mut last_keepalive = std::time::Instant::now();
        loop {
            // Шина сцены: дельты от пиров → локальному приложению, пакеты приложения → пирам.
            if let Some(sock) = &scene_sock {
                let mut inbox: Vec<Vec<u8>> = Vec::new();
                let peers = {
                    let mut d = daemon.lock().unwrap();
                    while let Some((_p, _s, data)) = d.take_scene() {
                        inbox.push(data);
                    }
                    d.tunnel_peers()
                };
                // права на просмотр: пусто — всем туннелям, иначе только разрешённым (fail-closed)
                let peers = nosi_daemon::Daemon::scene_viewers(&peers, &scene_allow);
                if let Some(app) = scene_app {
                    for data in &inbox {
                        let _ = sock.send_to(data, app);
                    }
                }
                let mut buf = vec![0u8; 65535];
                if let Ok((n, from)) = sock.recv_from(&mut buf) {
                    scene_app = Some(from);
                    // право read на конкретное окно: пиксели окна чужому узлу не уходят
                    let allowed = match window_node_of(&buf[..n]) {
                        Some(node) if !window_allow.is_empty() => window_allow.contains(&node),
                        _ => true,
                    };
                    if allowed && !peers.is_empty() {
                        let mut d = daemon.lock().unwrap();
                        for p in peers {
                            if d.send_scene(p, scene_seq, &buf[..n]).is_ok() {
                                scene_seq = scene_seq.wrapping_add(1);
                            }
                        }
                    } else if !allowed {
                        if denied_windows.insert(window_node_of(&buf[..n]).unwrap_or(0)) {
                            eprintln!("сцена: окну {} отказано (нет права read)", window_node_of(&buf[..n]).unwrap_or(0));
                        }
                    }
                }
            }
            let mut d = daemon.lock().unwrap();
            // часы демона: реальное время с запуска (мс)
            d.clock_ms = started.elapsed().as_millis() as u64;
            let _ = d.tick(); // ретрансмиты + пакетный ACK
            let _ = d.hello_candidates(); // discovery: hello обнаруженным через gossip
            // keepalive/роуминг: каждые 15 с — свежий подписанный hello каждому пиру.
            // Приёмное hello перезаписывает адрес сессии, NAT-привязка живёт,
            // соединение восстанавливается после сна или смены сети без рестарта.
            if last_keepalive.elapsed() >= Duration::from_secs(15) {
                last_keepalive = std::time::Instant::now();
                let hello = handshake2::hello2(&identity);
                for (_pid, addr) in d.session_addrs() {
                    let _ = d.carrier.send_to(&hello, addr);
                }
            }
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
                    if greeted.insert((peer, 0u8)) {
                        println!("handshake: HELLO от {:016x} (ответ отправлен)", u64::from_be_bytes(peer));
                    }
                }
                Ok(Handle::Accept { peer }) => {
                    if greeted.insert((peer, 1u8)) {
                        println!("handshake: ACCEPT от {:016x}, отправляю свою Capability", u64::from_be_bytes(peer));
                    }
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

    /// Идентификатор окна из пакета кадров (тег 5). Чужие пакеты — None.
    fn window_node_of(pkt: &[u8]) -> Option<u32> {
        if pkt.len() < 5 || pkt[0] != 5 {
            return None;
        }
        Some(u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]))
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
  nosi-tund --init [nosi.toml]                  создать конфиг со свежим ключом
  nosi-tund --config nosi.toml                  запустить из конфига (флаги перекрывают)
  nosi-tund --version                           версия бинаря
  nosi-tund --scene 127.0.0.1:7201              мост сцены: локальный UDP ↔ капсулы
  nosi-tund --scene ... --scene-allow <hex,...> отдавать сцену только этим узлам
  nosi-tund --scene ... --window-allow 42      отдавать только окно 42 (пиксели)
  nosi-tund --doctor                            проверить окружение
  nosi-tund --help                              эта страница

Флаги: --config, --init, --bind, --tun, --key-hex, --key-file, --peer, --tofu,
       --serve, --bridge, --no-tun, --eth, --ui, --doctor, --help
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
