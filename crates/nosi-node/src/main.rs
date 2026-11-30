//! Демо-узел N-OSI: полный путь «кнопка Пуск» (пример из ТЗ) в одном процессе.
//! Узел A (пульт оператора) → узел B (исполнитель): L5 → L3 → L2 → L1 → L3 → L4 → L5.

use nosi_l1_link::{frame, GuardedLink};
use nosi_l2_mesh::{CreditLedger, MeshNode};
use ed25519_dalek::SigningKey;
use nosi_l3_capsule::{
    encode, parse, CapabilityStore, Capsule, ReplayGuard, sign_capability, OP_START,
    SCHEMA_DEMO_SETPOINT,
};
use nosi_l4_compute::{Engine, Interlocks, Limits};
use nosi_l5_surface::{Op, SceneGraph, Vm, VecEventPort};

fn main() {
    // --- Узлы и ключи (L2): адрес = f(ключ) -----------------------------------
    let key_a = [1u8; 32];
    let key_b = [2u8; 32];
    let a = MeshNode::new(key_a);
    let b = MeshNode::new(key_b);
    println!(
        "[L2] узлы: A = {:016x}, B = {:016x} (адрес = f(ключ))",
        u64::from_be_bytes(a.id),
        u64::from_be_bytes(b.id)
    );

    // --- Канал (L1): ключ установлен, кадры проходят страж ---------------------
    let mut link_b = GuardedLink::new(512, 1000);
    link_b.set_link_key();

    // --- Кредиты (L2): B выдал A 4096 байтов на канал ---------------------------
    let mut ledger = CreditLedger::new();
    ledger.grant(a.id, b.id, 4096);

    // --- L5: клик «Пуск» — локальный обработчик в песочнице ----------------------
    let click_prog = [Op::Push(1042), Op::Send(1), Op::Halt];
    let mut port = VecEventPort::default();
    let mut vm = Vm::new(&click_prog, 64, &mut port);
    vm.run().expect("обработчик клика уложился в топливо");
    let fuel_left = vm.fuel_left();
    drop(vm);
    let click = port.events[0];
    println!(
        "[L5] событие клика: kind={}, arg={} (топлива осталось: {})",
        click.kind, click.arg, fuel_left
    );

    // --- L3: капсула с подписанным Capability (B — владелец pump1) ---------------
    let owner_b = SigningKey::from_bytes(&[9u8; 32]);
    let cap = sign_capability(&owner_b, 0x0001_0003, OP_START, 1, 2000);
    let mut caps_b = CapabilityStore::new();
    caps_b.set_owner(0x0001_0003, cap.signer);
    let capsule = Capsule {
        schema_id: SCHEMA_DEMO_SETPOINT,
        seq: click.arg as u64,
        ttl_ms: 2000,
        cap,
        payload: vec![OP_START, 0, 0],
    };

    // --- L2 → L1: шифруем, списываем кредиты, упаковываем в кадр ------------------
    let inner = encode(&capsule);
    ledger.consume(a.id, b.id, (24 + inner.len() + 8) as u64).expect("кредитов достаточно");
    let pkt = a.send(b.id, &key_b, 1, &inner);
    let fr = frame(0, 1, 7, &pkt);
    println!(
        "[L3] капсула seq={} ({} байт) → [L2] конверт {} байт (кредиты: {}) → [L1] кадр {} байт",
        capsule.seq,
        inner.len(),
        pkt.len(),
        ledger.balance(a.id, b.id),
        fr.len()
    );

    // --- Приём на B: L1 → L2 → L3 -------------------------------------------------
    let pkt2 = link_b.accept(&fr).expect("кадр прошёл страж канала");
    let (src, inner2) = b.receive(&pkt2).expect("AEAD-проверка прошла");
    let got = parse(&inner2).expect("капсула строгой схемы");
    println!(
        "[L1] кадр цел → [L2] от {:016x} → [L3] капсула seq={} принята",
        u64::from_be_bytes(src),
        got.seq
    );

    // --- L3 на B: replay + Capability (часы B: now = 100 мс) -----------------------
    let mut replay_b = ReplayGuard::new();
    replay_b.check(got.seq).expect("не replay");
    caps_b.validate_and_spend(&got.cap, 100).expect("Capability валидна");
    println!("[L3] seq монотонный, подпись владельца проверена (uses сожжены)");

    // --- L4 на B: интерлоки и исполнение ------------------------------------------
    let mut locks = Interlocks::new();
    locks.set_bounds(0x0001_0003, Limits { min: 0, max: 1000 });
    let mut eng = Engine::new(locks);
    let arg = u16::from_be_bytes([got.payload[1], got.payload[2]]);
    eng.execute(got.seq, got.cap.resource, got.payload[0], arg).expect("интерлоки пройдены");
    println!(
        "[L4] команда применена: running = {} (хэш состояния {:016x})",
        eng.state.running,
        eng.state_hash()
    );

    // --- Ответ B → A: дельта сцены на пульте ---------------------------------------
    let mut scene_a = SceneGraph::new();
    scene_a.add(1, 10, 20, "ПУСК");
    let delta = scene_a.set_pos(1, 12, 24).expect("узел сцены есть");
    println!("[L5] дельта сцены: {} байт на изменившийся параметр", delta.len());
}
