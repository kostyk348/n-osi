//! L3 — Capability & Causal State Bus (N-OSI).
//!
//! State Capsule — фиксированная схема, 44 байта заголовка, big-endian:
//! `schema_id u32 | flags u16 | seq u64 | ttl_ms u16 | cap_token [u8;16] |
//!  cap_resource u32 | cap_op u8 | cap_uses u8 | cap_expires_ms u32 | payload_len u16 | payload`
//!
//! Инварианты уровня:
//! * строгий парсинг: неизвестный флаг/схема, лишние байты, payload не по схеме — отброс;
//! * причинность: seq строго монотонный по потоку — replay отбрасывается;
//! * права: капсула без валидного Capability под конкретное (ресурс, операция) отбрасывается.

use std::collections::HashMap;
use std::fmt;

pub const SCHEMA_DEMO_SETPOINT: u32 = 1;
pub const HDR_LEN: usize = 44;
/// Зарезервировано: любой установленный бит флагов = ошибка парсинга.
pub const FLAG_KNOWN_MASK: u16 = 0;

/// Коды операций демо-схемы (контракт L3 ↔ L4, те же значения в nosi-l4-compute).
pub const OP_SET: u8 = 1;
pub const OP_START: u8 = 2;
pub const OP_STOP: u8 = 3;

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
            CapsuleErr::NoCapability => "нет такого Capability",
            CapsuleErr::BadCapability => "Capability не под это действие",
            CapsuleErr::Exhausted => "использования Capability исчерпаны",
        };
        f.write_str(s)
    }
}
impl std::error::Error for CapsuleErr {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub token: [u8; 16],
    pub resource: u32,
    pub op: u8,
    pub uses: u8,
    pub expires_ms: u32,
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
    assert!(c.payload.len() <= u16::MAX as usize);
    let mut b = Vec::with_capacity(HDR_LEN + c.payload.len());
    b.extend_from_slice(&c.schema_id.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&c.seq.to_be_bytes());
    b.extend_from_slice(&c.ttl_ms.to_be_bytes());
    b.extend_from_slice(&c.cap.token);
    b.extend_from_slice(&c.cap.resource.to_be_bytes());
    b.push(c.cap.op);
    b.push(c.cap.uses);
    b.extend_from_slice(&c.cap.expires_ms.to_be_bytes());
    b.extend_from_slice(&(c.payload.len() as u16).to_be_bytes());
    b.extend_from_slice(&c.payload);
    b
}

pub fn parse(buf: &[u8]) -> Result<Capsule, CapsuleErr> {
    if buf.len() < HDR_LEN {
        return Err(CapsuleErr::Truncated);
    }
    let schema_id = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let flags = u16::from_be_bytes(buf[4..6].try_into().unwrap());
    let seq = u64::from_be_bytes(buf[6..14].try_into().unwrap());
    let ttl_ms = u16::from_be_bytes(buf[14..16].try_into().unwrap());
    let mut token = [0u8; 16];
    token.copy_from_slice(&buf[16..32]);
    let resource = u32::from_be_bytes(buf[32..36].try_into().unwrap());
    let op = buf[36];
    let uses = buf[37];
    let expires_ms = u32::from_be_bytes(buf[38..42].try_into().unwrap());
    let plen = u16::from_be_bytes(buf[42..44].try_into().unwrap()) as usize;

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

    if schema_id != SCHEMA_DEMO_SETPOINT {
        return Err(CapsuleErr::UnknownSchema);
    }
    // Демо-схема: ровно 3 байта — op u8 + arg u16 BE.
    if payload.len() != 3 {
        return Err(CapsuleErr::BadPayload);
    }
    Ok(Capsule {
        schema_id,
        seq,
        ttl_ms,
        cap: Capability { token, resource, op, uses, expires_ms },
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

/// Реестр выданных Capability. Валидация = конкретный (ресурс, операция),
/// не истёк, есть использования; трата сжигает использование.
pub struct CapabilityStore {
    caps: HashMap<[u8; 16], Capability>,
}

impl CapabilityStore {
    pub fn new() -> Self {
        Self { caps: HashMap::new() }
    }

    pub fn issue(&mut self, c: Capability) {
        self.caps.insert(c.token, c);
    }

    pub fn validate_and_spend(
        &mut self,
        token: &[u8; 16],
        resource: u32,
        op: u8,
        now_ms: u32,
    ) -> Result<(), CapsuleErr> {
        let Some(c) = self.caps.get_mut(token) else {
            return Err(CapsuleErr::NoCapability);
        };
        if c.resource != resource || c.op != op {
            return Err(CapsuleErr::BadCapability);
        }
        if now_ms >= c.expires_ms {
            return Err(CapsuleErr::BadCapability);
        }
        if c.uses == 0 {
            return Err(CapsuleErr::Exhausted);
        }
        c.uses -= 1;
        if c.uses == 0 {
            self.caps.remove(token); // одноразовый токен сожжён
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap() -> Capability {
        Capability { token: [7u8; 16], resource: 0x0001_0003, op: OP_START, uses: 1, expires_ms: 2000 }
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
        b[5] |= 0b1;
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
        // нет токена
        assert_eq!(store.validate_and_spend(&[7u8; 16], 0x0001_0003, OP_START, 100), Err(CapsuleErr::NoCapability));
        store.issue(cap());
        // не под ту операцию
        assert_eq!(store.validate_and_spend(&[7u8; 16], 0x0001_0003, OP_STOP, 100), Err(CapsuleErr::BadCapability));
        // не под тот ресурс
        assert_eq!(store.validate_and_spend(&[7u8; 16], 0x9999, OP_START, 100), Err(CapsuleErr::BadCapability));
        // просрочен
        assert_eq!(store.validate_and_spend(&[7u8; 16], 0x0001_0003, OP_START, 2000), Err(CapsuleErr::BadCapability));
        // валидно; uses=1 — токен сгорает после первой траты
        store.validate_and_spend(&[7u8; 16], 0x0001_0003, OP_START, 100).unwrap();
        assert_eq!(store.validate_and_spend(&[7u8; 16], 0x0001_0003, OP_START, 100), Err(CapsuleErr::NoCapability));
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
