//! Интеграционные проверки инвариантов N-OSI на полном пути A → B.

use nosi_l1_link::{frame, FrameErr, GuardedLink};
use nosi_l2_mesh::{CreditLedger, MeshErr, MeshNode};
use nosi_l3_capsule::*;
use nosi_l4_compute::{Engine, Interlocks, Limits};
use nosi_l5_surface::{Op, Vm, VmErr, VecEventPort};

fn keypair() -> (MeshNode, MeshNode, [u8; 32]) {
    let key_a = [1u8; 32];
    let key_b = [2u8; 32];
    (MeshNode::new(key_a), MeshNode::new(key_b), key_b)
}

fn capsule(seq: u64) -> Capsule {
    Capsule {
        schema_id: SCHEMA_DEMO_SETPOINT,
        seq,
        ttl_ms: 2000,
        cap: Capability { token: [7u8; 16], resource: 0x0001_0003, op: OP_START, uses: 1, expires_ms: 2000 },
        payload: vec![OP_START, 0, 0],
    }
}

/// Полный путь: клик → капсула → конверт → кадр → приём → Capability → интерлоки → состояние.
#[test]
fn happy_path_start_button() {
    let (a, b, key_b) = keypair();
    let mut link_b = GuardedLink::new(512, 1000);
    link_b.set_link_key();
    let mut ledger = CreditLedger::new();
    ledger.grant(a.id, b.id, 4096);
    let mut caps_b = CapabilityStore::new();
    caps_b.issue(capsule(1042).cap);

    let inner = encode(&capsule(1042));
    ledger.consume(a.id, b.id, (24 + inner.len() + 8) as u64).unwrap();
    let pkt = a.send(b.id, &key_b, 1, &inner);
    let fr = frame(0, 1, 7, &pkt);
    let pkt2 = link_b.accept(&fr).unwrap();
    let (_, inner2) = b.receive(&pkt2).unwrap();
    let got = parse(&inner2).unwrap();

    let mut replay = ReplayGuard::new();
    replay.check(got.seq).unwrap();
    caps_b.validate_and_spend(&got.cap.token, got.cap.resource, got.cap.op, 100).unwrap();

    let mut locks = Interlocks::new();
    locks.set_bounds(0x0001_0003, Limits { min: 0, max: 1000 });
    let mut eng = Engine::new(locks);
    let arg = u16::from_be_bytes([got.payload[1], got.payload[2]]);
    eng.execute(got.seq, got.cap.resource, got.payload[0], arg).unwrap();
    assert!(eng.state.running);
}

#[test]
fn replayed_capsule_is_dropped() {
    let mut g = ReplayGuard::new();
    g.check(1042).unwrap();
    assert_eq!(g.check(1042), Err(CapsuleErr::Replay));
}

#[test]
fn single_use_capability_burns_token() {
    let mut caps = CapabilityStore::new();
    caps.issue(capsule(1).cap);
    caps.validate_and_spend(&[7u8; 16], 0x0001_0003, OP_START, 100).unwrap();
    assert_eq!(
        caps.validate_and_spend(&[7u8; 16], 0x0001_0003, OP_START, 100),
        Err(CapsuleErr::NoCapability)
    );
}

#[test]
fn credits_block_sending_beyond_grant() {
    let (a, b, _) = keypair();
    let mut ledger = CreditLedger::new();
    assert_eq!(ledger.consume(a.id, b.id, 100), Err(MeshErr::NoCredit));
}

#[test]
fn tampered_frame_is_dropped_by_l1() {
    let mut link = GuardedLink::new(512, 1000);
    link.set_link_key();
    let mut fr = frame(0, 1, 1, &[0u8; 64]);
    let n = fr.len();
    fr[n - 8] ^= 0xFF;
    assert_eq!(link.accept(&fr), Err(FrameErr::BadCrc));
}

#[test]
fn l4_interlock_blocks_out_of_bounds_setpoint() {
    let mut e = Engine::new(Interlocks::new());
    e.interlocks.set_bounds(0x1, Limits { min: 0, max: 100 });
    assert!(e.execute(1, 0x1, OP_SET, 500).is_err());
    assert!(e.state.values.get(&0x1).is_none());
}

#[test]
fn l4_watchdog_loss_fails_closed() {
    let mut e = Engine::new(Interlocks::new());
    e.execute(1, 0x1, OP_START, 0).unwrap();
    e.on_watchdog_lost(2);
    assert!(!e.state.running);
    assert!(matches!(e.execute(3, 0x1, OP_START, 0), Err(_)));
}

#[test]
fn l5_infinite_loop_hits_fuel_bound() {
    let prog = [Op::Push(1), Op::Jmp(-1)];
    let mut port = VecEventPort::default();
    let mut vm = Vm::new(&prog, 100, &mut port);
    assert_eq!(vm.run(), Err(VmErr::FuelExhausted));
}
