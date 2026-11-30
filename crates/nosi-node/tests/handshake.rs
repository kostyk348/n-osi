//! M1: холодный старт двух узлов: каталог → хэндшейк → bootstrap-кредиты → обмен капсулой.

use nosi_l1_link::{frame, GuardedLink};
use nosi_l2_mesh::handshake;
use nosi_l2_mesh::{CreditLedger, MeshNode, PeerCatalog, BOOTSTRAP_CREDITS};
use nosi_l3_capsule::*;

#[test]
fn cold_start_then_talk() {
    let key_a = [1u8; 32];
    let key_b = [2u8; 32];
    let a = MeshNode::new(key_a);
    let b = MeshNode::new(key_b);

    // каталоги: каждый знает только второго
    let mut cat_a = PeerCatalog::new();
    cat_a.insert(key_b, "node-b");
    let mut cat_b = PeerCatalog::new();
    cat_b.insert(key_a, "node-a");

    // единый реестр в скелете; синхронизация кредитов по ACK — веха M3
    let mut ledger = CreditLedger::new();

    // A → B: HELLO; B проверяет каталог и отвечает ACCEPT
    let hello = handshake::hello(&key_a);
    let (seen, accept) = handshake::on_hello(&cat_b, &mut ledger, b.id, &key_b, &hello).unwrap();
    assert_eq!(seen, a.id);
    // A → B: ACCEPT, A проверяет id = f(ключ)
    handshake::on_accept(&mut ledger, a.id, b.id, &accept).unwrap();
    assert_eq!(ledger.balance(a.id, b.id), BOOTSTRAP_CREDITS);
    assert_eq!(ledger.balance(b.id, a.id), BOOTSTRAP_CREDITS);

    // теперь A шлёт капсулу B тем же путём, что в демо
    let cap = Capability { token: [7u8; 16], resource: 1, op: OP_START, uses: 1, expires_ms: 2000 };
    let capsule =
        Capsule { schema_id: SCHEMA_DEMO_SETPOINT, seq: 1, ttl_ms: 2000, cap, payload: vec![OP_START, 0, 0] };
    let inner = encode(&capsule);
    ledger.consume(a.id, b.id, (24 + inner.len() + 8) as u64).unwrap();
    let pkt = a.send(b.id, &key_b, 1, &inner);
    let mut link_b = GuardedLink::new(512, 1000);
    link_b.set_link_key();
    let pkt2 = link_b.accept(&frame(0, 1, 1, &pkt)).unwrap();
    let (_, inner2) = b.receive(&pkt2).unwrap();
    assert_eq!(parse(&inner2).unwrap(), capsule);
}
