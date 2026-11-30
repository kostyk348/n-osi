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
    use nosi_daemon::{
        http_response, parse_request_path, serve_file, Daemon, Handle, TunPort, DEFAULT_GRANT,
        HTTP_REQ, HTTP_RESP,
    };
    use nosi_l2_mesh::{handshake2, id_from_ed, Identity, MeshNode, RealCatalog};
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

    pub fn run() {
        let mut bind = "0.0.0.0:40817".to_string();
        let mut tun_name = "nosi0".to_string();
        let mut key_hex: Option<String> = None;
        let mut peer: Option<SocketAddr> = None;
        let mut tofu = false;
        let mut serve: Option<std::path::PathBuf> = None;
        let mut bridge: Option<String> = None;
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
        let tun = TunDevice::open(&tun_name).expect("TUN: нужен root / CAP_NET_ADMIN");
        println!(
            "nosi-tund: id={:016x} tun={} bind={}",
            u64::from_be_bytes(node.id),
            tun.name(),
            bind
        );

        let daemon = Arc::new(Mutex::new(Daemon::new(node, carrier)));
        let tun = Arc::new(Mutex::new(TunWrap { t: tun }));

        // Поток TUN → капсулы: блокирующее чтение интерфейса
        let d_tun = daemon.clone();
        let t_tun = tun.clone();
        std::thread::spawn(move || loop {
            let pkt = { TunPort::read_out(&mut *t_tun.lock().unwrap()) };
            let Some(pkt) = pkt else { continue };
            let mut d = d_tun.lock().unwrap();
            if let Err(e) = d.push_ip(&pkt) {
                // нет туннеля/сессии/кредитов — пакет теряется (MVP)
                eprintln!("push_ip: {e}");
            }
        });

        // Сервер HTTP (--serve): запросы из туннеля → файлы каталога → ответ
        if let Some(root) = serve {
            let d_serve = daemon.clone();
            println!("http-сервер: каталог {:?}", root);
            std::thread::spawn(move || loop {
                let job = d_serve.lock().unwrap().take_http_req();
                if let Some((id, req)) = job {
                    let path = parse_request_path(&req).unwrap_or_default();
                    let (status, body) = match serve_file(&root, &path) {
                        Some(b) => ("200 OK", b),
                        None => ("404 Not Found", b"not found".to_vec()),
                    };
                    let resp = http_response(status, &body);
                    let mut d = d_serve.lock().unwrap();
                    if let Err(e) = d.send_http(HTTP_RESP, id, &resp) {
                        eprintln!("serve: {e}");
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            });
        }

        // Мост HTTP (--bridge): браузер → локальный TCP → туннель → сервер
        if let Some(addr) = bridge {
            let d_bridge = daemon.clone();
            let listener = std::net::TcpListener::bind(&addr).expect("bridge bind");
            println!("http-мост: слушаю {addr} (только localhost!)");
            std::thread::spawn(move || {
                let next_id = Arc::new(AtomicU64::new(1));
                for conn in listener.incoming() {
                    let Ok(mut conn) = conn else { continue };
                    let d = d_bridge.clone();
                    let idc = next_id.clone();
                    std::thread::spawn(move || {
                        let id = idc.fetch_add(1, Ordering::Relaxed);
                        // читаем запрос до конца заголовков (GET MVP)
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        loop {
                            use std::io::Read;
                            match conn.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 65536 {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        {
                            let mut d = d.lock().unwrap();
                            if let Err(e) = d.send_http(HTTP_REQ, id, &buf) {
                                eprintln!("bridge: {e}");
                                return;
                            }
                        }
                        // ждём ответ для этого req_id
                        let deadline = Instant::now() + Duration::from_secs(10);
                        loop {
                            if Instant::now() > deadline {
                                return;
                            }
                            let mut d = d.lock().unwrap();
                            if let Some((rid, resp)) = d.take_http_resp() {
                                if rid == id {
                                    use std::io::Write;
                                    let _ = conn.write_all(&resp);
                                    let _ = conn.flush();
                                    return;
                                }
                                // чужой id не наш — вернуть нельзя (однопоточность моста MVP),
                                // запросы браузера идут последовательно
                            }
                            drop(d);
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    });
                }
            });
        }

        // Главный цикл: карриер → диспетчер; периодический HELLO, пока нет туннеля
        let mut catalog = RealCatalog::new();
        let mut sent_cap = false;
        let started = Instant::now();
        loop {
            // часы демона: реальное время с запуска (мс)
            daemon.lock().unwrap().clock_ms = started.elapsed().as_millis() as u64;
            let _ = daemon.lock().unwrap().tick(); // ретрансмиты + пакетный ACK
            if peer.is_some() && !sent_cap {
                let mut d = daemon.lock().unwrap();
                if d.tunnel_ready() {
                    sent_cap = true;
                } else {
                    let hello = handshake2::hello2(&identity);
                    let _ = d.carrier.send_to(&hello, peer.unwrap());
                }
                drop(d);
            }
            let datagram = daemon.lock().unwrap().carrier.try_recv();
            let Some((pkt, from)) = datagram else {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            };
            let mut d = daemon.lock().unwrap();
            let res = d.handle_datagram(&pkt, from, &mut *tun.lock().unwrap(), &mut catalog, &identity, tofu);
            match res {
                Ok(Handle::Hello { reply, peer }) => {
                    println!("handshake: HELLO от {:016x}", u64::from_be_bytes(peer));
                    let _ = d.carrier.send_to(&reply, from);
                }
                Ok(Handle::Accept { peer }) => {
                    println!("handshake: ACCEPT от {:016x}, отправляю свою Capability", u64::from_be_bytes(peer));
                    let _ = d.send_my_cap();
                }
                Ok(Handle::CapReceived { peer }) => {
                    sent_cap = true;
                    println!("туннель готов: Capability от {:016x} подтверждена", u64::from_be_bytes(peer));
                    let _ = d.send_my_cap();
                }
                Ok(_) => {}
                Err(e) => eprintln!("обработка: {e}"),
            }
            let _ = Instant::now(); // цикл остаётся неблокирующим
        }
    }
}
