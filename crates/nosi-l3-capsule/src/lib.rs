//! L3 — Capability & Causal State Bus (N-OSI).
//!
//! State Capsule — фиксированная схема, 125 байт заголовка, big-endian:
//! `schema_id u32 | flags u16 | seq u64 | ttl_ms u16 | signer [u8;32] | sig [u8;64] |
//!  cap_resource u32 | cap_op u8 | cap_uses u16 | cap_expires_ms u32 | payload_len u16 | payload`
//!
//! Инварианты уровня:
//! * строгий парсинг: неизвестный флаг/схема, лишние байты, payload не по схеме — отброс;
//! * причинность: seq строго монотонный по потоку — replay отбрасывается;
//! * права: право на действие подписано **владельцем ресурса** (Ed25519 по
//!   `nosi-cap ‖ resource ‖ op ‖ uses ‖ expires`). Нет владельца в реестре,
//!   чужая/поддельная подпись, просрочка или исчерпанные использования — отброс.
//!   Одноразовость: приёмник ведёт остаток использований по каждой подписи.

use std::collections::HashMap;
use std::fmt;

use ed25519_dalek::{Signer, SigningKey, Verifier};

pub const SCHEMA_DEMO_SETPOINT: u32 = 1;
/// Схема туннелирования: payload = сырой IP-пакет (v4/v6), не короче IP-заголовка.
pub const SCHEMA_TUN_PKT: u32 = 2;
/// Схема HTTP-моста: payload = [kind u8][req_id u64 BE][данные запроса/ответа].
pub const SCHEMA_HTTP: u32 = 3;
/// Минимальная длина HTTP-сообщения моста.
pub const HTTP_MIN_LEN: usize = 9;
pub const HDR_LEN: usize = 125;
/// Зарезервировано: любой установленный бит флагов = ошибка парсинга.
/// Капсула нормализована: payload = [u16 real_len][данные][нулевой паддинг].
pub const FLAG_PADDED: u16 = 0b0000_0001;
/// Известные биты flags; неизвестные → UnknownFlag (schema-first).
pub const FLAG_KNOWN_MASK: u16 = FLAG_PADDED;
/// Минимальная длина IP-пакета (заголовок IPv4).
pub const IP_MIN_LEN: usize = 20;

/// Коды операций (контракт L3 ↔ L4/демон, те же значения в потребителях).
pub const OP_SET: u8 = 1;
pub const OP_START: u8 = 2;
pub const OP_STOP: u8 = 3;
/// Перенос туннелированного трафика к владельцу ресурса.
pub const OP_TUN_SEND: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleErr {
    Truncated,
    TrailingBytes,
    UnknownFlag,
    UnknownSchema,
    BadPayload,
    Replay,
    NoCapability,
    BadCapability,
    Exhausted,
}

impl fmt::Display for CapsuleErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CapsuleErr::Truncated => "капсула обрезана",
            CapsuleErr::TrailingBytes => "лишние байты за схемой",
            CapsuleErr::UnknownFlag => "неизвестный бит флагов",
            CapsuleErr::UnknownSchema => "неизвестная схема",
            CapsuleErr::BadPayload => "payload не по схеме",
            CapsuleErr::Replay => "повтор старой капсулы (replay)",
            CapsuleErr::NoCapability => "владелец ресурса не зарегистрирован",
            CapsuleErr::BadCapability => "подпись Capability не прошла / не под это действие",
            CapsuleErr::Exhausted => "использования Capability исчерпаны",
        };
        f.write_str(s)
    }
}
impl std::error::Error for CapsuleErr {}

/// Право на действие: подпись владельца ресурса. `sig` покрывает
/// resource/op/uses/expires — подделка любого поля ломает подпись.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub signer: [u8; 32],
    pub sig: [u8; 64],
    pub resource: u32,
    pub op: u8,
    pub uses: u16,
    pub expires_ms: u32,
}

fn cap_message(cap: &Capability) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + 4 + 1 + 2 + 4);
    m.extend_from_slice(b"nosi-cap");
    m.extend_from_slice(&cap.resource.to_be_bytes());
    m.push(cap.op);
    m.extend_from_slice(&cap.uses.to_be_bytes());
    m.extend_from_slice(&cap.expires_ms.to_be_bytes());
    m
}

/// Владелец ресурса подписывает право на (ресурс, операция) с лимитом uses и ttl.
pub fn sign_capability(
    ed: &SigningKey,
    resource: u32,
    op: u8,
    uses: u16,
    expires_ms: u32,
) -> Capability {
    let unsigned = Capability {
        signer: ed.verifying_key().to_bytes(),
        sig: [0u8; 64],
        resource,
        op,
        uses,
        expires_ms,
    };
    let sig = ed.sign(&cap_message(&unsigned)).to_bytes();
    Capability { sig, ..unsigned }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    pub schema_id: u32,
    pub seq: u64,
    pub ttl_ms: u16,
    pub cap: Capability,
    pub payload: Vec<u8>,
}

pub fn encode(c: &Capsule) -> Vec<u8> {
    encode_with(c, 0, &c.payload)
}

/// Кодирование с явными flags и готовым телом payload (внутреннее).
fn encode_with(c: &Capsule, flags: u16, body: &[u8]) -> Vec<u8> {
    assert!(body.len() <= u16::MAX as usize, "payload не влезает в u16");
    let mut b = Vec::with_capacity(HDR_LEN + body.len());
    b.extend_from_slice(&c.schema_id.to_be_bytes());
    b.extend_from_slice(&flags.to_be_bytes());
    b.extend_from_slice(&c.seq.to_be_bytes());
    b.extend_from_slice(&c.ttl_ms.to_be_bytes());
    b.extend_from_slice(&c.cap.signer);
    b.extend_from_slice(&c.cap.sig);
    b.extend_from_slice(&c.cap.resource.to_be_bytes());
    b.push(c.cap.op);
    b.extend_from_slice(&c.cap.uses.to_be_bytes());
    b.extend_from_slice(&c.cap.expires_ms.to_be_bytes());
    b.extend_from_slice(&(body.len() as u16).to_be_bytes());
    b.extend_from_slice(body);
    b
}

/// Размер-бакет нормализации: фиксированные ступени до 1400, дальше кратно 1024.
pub fn normalize_bucket(total: usize) -> usize {
    const STEPS: [usize; 7] = [128, 192, 256, 384, 512, 768, 1400];
    if let Some(&b) = STEPS.iter().find(|&&b| b >= total) {
        return b;
    }
    total.div_ceil(1024) * 1024
}

/// Кодирование с нормализацией длины: тело префиксуется u16-длиной и паддится
/// Парсер прозрачно снимает паддинг по FLAG_PADDED.
pub fn encode_normalized(c: &Capsule) -> Vec<u8> {
    assert!(c.payload.len() <= u16::MAX as usize);
    let mut body = Vec::with_capacity(2 + c.payload.len());
    body.extend_from_slice(&(c.payload.len() as u16).to_be_bytes());
    body.extend_from_slice(&c.payload);
    let target = normalize_bucket(HDR_LEN + body.len());
    body.resize(target - HDR_LEN, 0);
    encode_with(c, FLAG_PADDED, &body)
}

pub fn parse(buf: &[u8]) -> Result<Capsule, CapsuleErr> {
    if buf.len() < HDR_LEN {
        return Err(CapsuleErr::Truncated);
    }
    let schema_id = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let flags = u16::from_be_bytes(buf[4..6].try_into().unwrap());
    let seq = u64::from_be_bytes(buf[6..14].try_into().unwrap());
    let ttl_ms = u16::from_be_bytes(buf[14..16].try_into().unwrap());
    let signer: [u8; 32] = buf[16..48].try_into().unwrap();
    let sig: [u8; 64] = buf[48..112].try_into().unwrap();
    let resource = u32::from_be_bytes(buf[112..116].try_into().unwrap());
    let op = buf[116];
    let uses = u16::from_be_bytes(buf[117..119].try_into().unwrap());
    let expires_ms = u32::from_be_bytes(buf[119..123].try_into().unwrap());
    let plen = u16::from_be_bytes(buf[123..125].try_into().unwrap()) as usize;

    if flags & !FLAG_KNOWN_MASK != 0 {
        return Err(CapsuleErr::UnknownFlag);
    }
    if buf.len() != HDR_LEN + plen {
        return Err(
            if buf.len() > HDR_LEN + plen {
                CapsuleErr::TrailingBytes
            } else {
                CapsuleErr::Truncated
            },
        );
    }
    let payload = buf[HDR_LEN..].to_vec();
    // нормализация: payload = [u16 real_len][данные][паддинг]
    let payload = if flags & FLAG_PADDED != 0 {
        if payload.len() < 2 {
            return Err(CapsuleErr::Truncated);
        }
        let real = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if 2 + real > payload.len() {
            return Err(CapsuleErr::Truncated);
        }
        payload[2..2 + real].to_vec()
    } else {
        payload
    };

    match schema_id {
        // Демо-схема: ровно 3 байта — op u8 + arg u16 BE.
        SCHEMA_DEMO_SETPOINT => {
            if payload.len() != 3 {
                return Err(CapsuleErr::BadPayload);
            }
        }
        // Туннель: сырой IP-пакет, не короче заголовка IPv4.
        SCHEMA_TUN_PKT => {
            if payload.len() < IP_MIN_LEN {
                return Err(CapsuleErr::BadPayload);
            }
        }
        // HTTP-мост: kind + req_id + данные.
        SCHEMA_HTTP => {
            if payload.len() < HTTP_MIN_LEN {
                return Err(CapsuleErr::BadPayload);
            }
        }
        _ => return Err(CapsuleErr::UnknownSchema),
    }
    Ok(Capsule {
        schema_id,
        seq,
        ttl_ms,
        cap: Capability { signer, sig, resource, op, uses, expires_ms },
        payload,
    })
}

/// Причинность по потоку: seq строго возрастает — перехваченная старая капсула отбрасывается.
pub struct ReplayGuard {
    last: Option<u64>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self { last: None }
    }

    pub fn check(&mut self, seq: u64) -> Result<(), CapsuleErr> {
        if self.last.is_some_and(|l| seq <= l) {
            return Err(CapsuleErr::Replay);
        }
        self.last = Some(seq);
        Ok(())
    }

    pub fn last(&self) -> Option<u64> {
        self.last
    }
}

/// Реестр: ресурс → владелец (ed_pub) + остаток использований по каждой подписи.
pub struct CapabilityStore {
    owners: HashMap<u32, [u8; 32]>,
    spent: HashMap<[u8; 64], u16>,
}

impl CapabilityStore {
    pub fn new() -> Self {
        Self { owners: HashMap::new(), spent: HashMap::new() }
    }

    /// Владелец ресурса закрепляет свой публичный ключ.
    pub fn set_owner(&mut self, resource: u32, ed_pub: [u8; 32]) {
        self.owners.insert(resource, ed_pub);
    }

    /// Проверка права и списание одного использования.
    /// Подпись полностью сожжённого права остаётся в `spent` со значением 0 —
    /// «воскрешение» права из повторной капсулы невозможно.
    pub fn validate_and_spend(&mut self, cap: &Capability, now_ms: u32) -> Result<(), CapsuleErr> {
        let Some(&owner) = self.owners.get(&cap.resource) else {
            return Err(CapsuleErr::NoCapability);
        };
        if owner != cap.signer {
            return Err(CapsuleErr::BadCapability);
        }
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&cap.signer) else {
            return Err(CapsuleErr::BadCapability);
        };
        let sig = ed25519_dalek::Signature::from_bytes(&cap.sig);
        vk.verify(&cap_message(cap), &sig).map_err(|_| CapsuleErr::BadCapability)?;
        if now_ms >= cap.expires_ms {
            return Err(CapsuleErr::BadCapability);
        }
        let rem = self.spent.entry(cap.sig).or_insert(cap.uses);
        if *rem == 0 {
            return Err(CapsuleErr::Exhausted);
        }
        *rem -= 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn cap() -> Capability {
        sign_capability(&owner(), 0x0001_0003, OP_START, 1, 2000)
    }

    fn capsule() -> Capsule {
        Capsule {
            schema_id: SCHEMA_DEMO_SETPOINT,
            seq: 1042,
            ttl_ms: 2000,
            cap: cap(),
            payload: vec![OP_START, 0, 0],
        }
    }

    /// Нормализация: длина всегда из бакета, содержимое восстанавливается бит-в-бит.
    #[test]
    fn normalized_sizes_and_roundtrip() {
        const STEPS: [usize; 7] = [128, 192, 256, 384, 512, 768, 1400];
        for n in [20usize, 40, 120, 300, 700, 1300, 4000] {
            let c = Capsule {
                schema_id: SCHEMA_TUN_PKT,
                seq: 7,
                ttl_ms: 500,
                cap: sign_capability(&owner(), 1, OP_TUN_SEND, 5, 10_000),
                payload: (0..n).map(|i| (i % 251) as u8).collect(),
            };
            let enc = encode_normalized(&c);
            let ok = STEPS.contains(&enc.len()) || (enc.len() > 1400 && enc.len().is_multiple_of(1024));
            assert!(ok, "размер {} не из бакета", enc.len());
            let p = parse(&enc).unwrap();
            assert_eq!(p.payload, c.payload, "паддинг не снят корректно");
            assert_eq!(p.seq, c.seq);
        }
        // обычный encode по-прежнему без флага и без паддинга
        let c = capsule();
        assert_eq!(parse(&encode(&c)).unwrap(), c);
    }

    #[test]
    fn roundtrip() {
        let c = capsule();
        let p = parse(&encode(&c)).unwrap();
        assert_eq!(p, c);
    }

    #[test]
    fn replay_is_dropped() {
        let mut g = ReplayGuard::new();
        g.check(1042).unwrap();
        assert_eq!(g.check(1042), Err(CapsuleErr::Replay));
        assert_eq!(g.check(1000), Err(CapsuleErr::Replay));
        assert!(g.check(1043).is_ok());
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut b = encode(&capsule());
        b.push(0xFF);
        assert_eq!(parse(&b), Err(CapsuleErr::TrailingBytes));
    }

    #[test]
    fn unknown_flag_bit_rejected() {
        let mut b = encode(&capsule());
        b[5] |= 0b10; // бит 0 = FLAG_PADDED (известен), бит 1 — неизвестен
        assert_eq!(parse(&b), Err(CapsuleErr::UnknownFlag));
    }

    #[test]
    fn unknown_schema_rejected() {
        let mut b = encode(&capsule());
        b[0] = 9;
        assert_eq!(parse(&b), Err(CapsuleErr::UnknownSchema));
    }

    #[test]
    fn bad_payload_rejected() {
        let mut c = capsule();
        c.payload = vec![OP_START];
        assert_eq!(parse(&encode(&c)), Err(CapsuleErr::BadPayload));
    }

    #[test]
    fn capability_lifecycle() {
        let mut store = CapabilityStore::new();
        let c = cap();
        // владелец ресурса не зарегистрирован
        assert_eq!(store.validate_and_spend(&c, 100), Err(CapsuleErr::NoCapability));
        store.set_owner(0x0001_0003, c.signer);
        // чужой подписант
        let mut forged = c;
        forged.signer = [1u8; 32];
        assert_eq!(store.validate_and_spend(&forged, 100), Err(CapsuleErr::BadCapability));
        // подделанное поле (uses поднят) ломает подпись
        let mut tampered = c;
        tampered.uses = 9;
        assert_eq!(store.validate_and_spend(&tampered, 100), Err(CapsuleErr::BadCapability));
        // просрочено (проверка до списания)
        assert_eq!(store.validate_and_spend(&c, 2000), Err(CapsuleErr::BadCapability));
        // валидно; uses=1 — подпись сгорает после первой траты и не воскресает
        store.validate_and_spend(&c, 100).unwrap();
        assert_eq!(store.validate_and_spend(&c, 100), Err(CapsuleErr::Exhausted));
    }

    #[test]
    fn multi_use_capability_and_tunnel_schema() {
        // uses=3: три траты подряд, четвёртая — Exhausted
        let c = sign_capability(&owner(), 0x77, OP_TUN_SEND, 3, u32::MAX);
        let mut store = CapabilityStore::new();
        store.set_owner(0x77, c.signer);
        store.validate_and_spend(&c, 0).unwrap();
        store.validate_and_spend(&c, 0).unwrap();
        store.validate_and_spend(&c, 0).unwrap();
        assert_eq!(store.validate_and_spend(&c, 0), Err(CapsuleErr::Exhausted));

        // схема туннеля: сырой IP-пакет проходит, короткий payload — отброс
        let mut ip = vec![0x45u8, 0, 0, 40]; // начало IPv4-заголовка
        ip.resize(20, 0);
        let tc = Capsule {
            schema_id: SCHEMA_TUN_PKT,
            seq: 7,
            ttl_ms: 1000,
            cap: sign_capability(&owner(), 0x77, OP_TUN_SEND, 9, u32::MAX),
            payload: ip.clone(),
        };
        assert_eq!(parse(&encode(&tc)).unwrap().payload, ip);
        let mut short = tc.clone();
        short.payload = vec![0x45];
        assert_eq!(parse(&encode(&short)), Err(CapsuleErr::BadPayload));
    }

    /// Бенч: 1 млн разборов капсулы.
    /// Запуск: cargo test --release -p nosi-l3-capsule -- --ignored --nocapture
    #[test]
    #[ignore]
    fn bench_parse_1m() {
        let buf = encode(&capsule());
        let t0 = std::time::Instant::now();
        let mut ok = 0u64;
        for _ in 0..1_000_000 {
            if parse(&buf).is_ok() {
                ok += 1;
            }
        }
        let ns = t0.elapsed().as_nanos() as f64 / ok as f64;
        println!("parse капсулы ({} байт): {:.0} нс/шт, {} операций", buf.len(), ns, ok);
    }
}
