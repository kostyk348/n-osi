//! Демо HTTP-моста N-OSI в одном процессе, без TUN:
//! два узла → подписанный хэндшейк → сессия → мост (TCP 127.0.0.1:8098) → сервер (site-demo/).
//! Браузер открывает http://127.0.0.1:8098/ — страница едет капсулами через оверлей.
//!
//! Запуск: cargo run -p nosi-daemon --example bridge-demo
//! Остановка: Ctrl+C

use nosi_carrier::UdpCarrier;
use nosi_daemon::{spawn_bridge, spawn_server, Daemon};
use nosi_l2_mesh::{handshake2, Identity, MeshNode, RealCatalog};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn main() {
    let site = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site-demo");

    let da = Daemon::new(
        MeshNode::from_identity(Identity::from_seed([1u8; 32])),
        Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()),
    );
    let db = Daemon::new(
        MeshNode::from_identity(Identity::from_seed([2u8; 32])),
        Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()),
    );
    let addr_a = da.carrier.local_addr().unwrap();
    let addr_b = db.carrier.local_addr().unwrap();
    let (mut da, mut db) = (da, db);

    // подписанный хэндшейк (каталоги уже с закреплёнными ключами)
    let ia = da.node.identity.clone().unwrap();
    let ib = db.node.identity.clone().unwrap();
    let mut book_a = RealCatalog::new();
    let id_b = book_a.register(ib.ed_pub_bytes(), ib.x_pub.to_bytes(), "node-b");
    let mut book_b = RealCatalog::new();
    let id_a = book_b.register(ia.ed_pub_bytes(), ia.x_pub.to_bytes(), "node-a");
    // мой id (id_b вычислился при регистрации в book_a)
    let my_id = da.node.id;
    let (_, accept) =
        handshake2::on_hello2(&mut db.node, &ib, &book_b, &handshake2::hello2(&ia)).unwrap();
    handshake2::on_accept2(&mut da.node, &ia, &book_a, id_b, &accept).unwrap();

    // взаимные права: каждый владелец своего ресурса подписывает право пиру
    da.establish_out(id_b, addr_b, db.issue_tunnel_cap().unwrap(), 8_000_000);
    db.establish_out(id_a, addr_a, da.issue_tunnel_cap().unwrap(), 8_000_000);
    da.peer_session(id_b, addr_b);
    db.peer_session(id_a, addr_a);

    let da = Arc::new(Mutex::new(da));
    let db = Arc::new(Mutex::new(db));

    // pump-потоки обеих сторон (датаграмма связывается до второго лока)
    for (d, mut cat, my) in [(da.clone(), book_a, ia.clone()), (db.clone(), book_b, ib.clone())] {
        std::thread::spawn(move || loop {
            let mut tun = NullTun;
            let mut guard = d.lock().unwrap();
            guard.clock_ms += 1;
            let _ = guard.tick();
            let got = guard.carrier.try_recv();
            drop(guard);
            if let Some((pkt, from)) = got {
                let _ = d.lock().unwrap().handle_datagram(&pkt, from, &mut tun, &mut cat, &my, false);
            }
            std::thread::sleep(Duration::from_millis(1));
        });
    }

    struct NullTun;
    impl nosi_daemon::TunPort for NullTun {
        fn read_out(&mut self) -> Option<Vec<u8>> {
            None
        }
        fn write_in(&mut self, _pkt: &[u8]) {}
    }

    spawn_server(db.clone(), site);
    let bridge = spawn_bridge(da.clone(), "127.0.0.1:8098", id_b).unwrap();
    let ui = nosi_daemon::spawn_ui(da.clone(), "127.0.0.1:8099").unwrap();
    println!("панель: http://{ui}/");
    println!("готово: http://{bridge}/  (Ctrl+C — выход)");

    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
