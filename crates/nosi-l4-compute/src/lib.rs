//! L4 — Deterministic Compute & Policy (N-OSI).
//!
//! Правила уровня — декларативные (START / STOP / SET): произвольного кода здесь нет,
//! поэтому бесконечный цикл на L4 невозможен по конструкции. Произвольный мобильный код
//! живёт в песочнице L5 с топливом. Интерлоки — fail-closed, независимы от клиента и UI.
//! Журнал с хэшем состояния даёт воспроизводимость: одинаковый вход → одинаковый хэш.
//!
//! Коды операций совпадают с контрактом L3 (см. nosi-l3-capsule::OP_*).

use std::collections::BTreeMap;
use std::fmt;

pub const OP_SET: u8 = 1;
pub const OP_START: u8 = 2;
pub const OP_STOP: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputeErr {
    OutOfBounds { resource: u32, value: i64, min: i64, max: i64 },
    Interlocked { reason: &'static str },
    UnknownOp(u8),
}

impl fmt::Display for ComputeErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComputeErr::OutOfBounds { resource, value, min, max } => {
                write!(f, "ресурс {resource:#x}: значение {value} вне [{min}, {max}]")
            }
            ComputeErr::Interlocked { reason } => write!(f, "интерлок: {reason}"),
            ComputeErr::UnknownOp(op) => write!(f, "неизвестная операция {op}"),
        }
    }
}
impl std::error::Error for ComputeErr {}

fn fnv64(data: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub min: i64,
    pub max: i64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NodeState {
    pub running: bool,
    pub values: BTreeMap<u32, i64>,
}

/// Жёсткие границы ресурсов + watchdog. Fail-closed: интерлок блокирует действие.
pub struct Interlocks {
    bounds: BTreeMap<u32, Limits>,
    pub watchdog_ok: bool,
}

impl Default for Interlocks {
    fn default() -> Self {
        Self { bounds: BTreeMap::new(), watchdog_ok: true }
    }
}

impl Interlocks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_bounds(&mut self, resource: u32, l: Limits) {
        self.bounds.insert(resource, l);
    }

    pub fn check_set(&self, resource: u32, v: i64) -> Result<(), ComputeErr> {
        match self.bounds.get(&resource) {
            Some(Limits { min, max }) if v < *min || v > *max => Err(ComputeErr::OutOfBounds {
                resource,
                value: v,
                min: *min,
                max: *max,
            }),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub resource: u32,
    pub op: u8,
    pub arg: u16,
    pub state_hash: u64,
}

pub struct Engine {
    pub state: NodeState,
    pub interlocks: Interlocks,
    journal: Vec<Record>,
}

impl Engine {
    pub fn new(interlocks: Interlocks) -> Self {
        Self { state: NodeState::default(), interlocks, journal: Vec::new() }
    }

    pub fn journal(&self) -> &[Record] {
        &self.journal
    }

    /// Хэш состояния — детерминированный (BTreeMap идёт в порядке ключей).
    pub fn state_hash(&self) -> u64 {
        let mut buf = Vec::with_capacity(1 + self.state.values.len() * 12);
        buf.push(self.state.running as u8);
        for (k, v) in &self.state.values {
            buf.extend_from_slice(&k.to_be_bytes());
            buf.extend_from_slice(&v.to_be_bytes());
        }
        fnv64(&buf)
    }

    /// Применение действия из капсулы. Всё, что нарушает границы/интерлоки, отбрасывается.
    pub fn execute(&mut self, seq: u64, resource: u32, op: u8, arg: u16) -> Result<(), ComputeErr> {
        match op {
            OP_START => {
                if !self.interlocks.watchdog_ok {
                    return Err(ComputeErr::Interlocked { reason: "watchdog потерян" });
                }
                self.state.running = true;
            }
            OP_STOP => self.state.running = false,
            OP_SET => {
                let v = arg as i64;
                self.interlocks.check_set(resource, v)?;
                self.state.values.insert(resource, v);
            }
            other => return Err(ComputeErr::UnknownOp(other)),
        }
        let h = self.state_hash();
        self.journal.push(Record { seq, resource, op, arg, state_hash: h });
        Ok(())
    }

    /// Потеря watchdog — fail-closed: остановить всё и зафиксировать в журнале.
    pub fn on_watchdog_lost(&mut self, seq: u64) {
        self.interlocks.watchdog_ok = false;
        self.state.running = false;
        let h = self.state_hash();
        self.journal.push(Record { seq, resource: 0, op: OP_STOP, arg: 0, state_hash: h });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locks() -> Interlocks {
        let mut l = Interlocks::new();
        l.set_bounds(0x0001, Limits { min: 0, max: 100 });
        l
    }

    #[test]
    fn out_of_bounds_blocked() {
        let mut e = Engine::new(locks());
        assert!(matches!(
            e.execute(1, 0x0001, OP_SET, 500),
            Err(ComputeErr::OutOfBounds { value: 500, min: 0, max: 100, .. })
        ));
        assert!(e.state.values.get(&0x0001).is_none());
    }

    #[test]
    fn watchdog_loss_fails_closed() {
        let mut e = Engine::new(locks());
        e.execute(1, 0x0001, OP_START, 0).unwrap();
        assert!(e.state.running);
        e.on_watchdog_lost(2);
        assert!(!e.state.running);
        assert_eq!(
            e.execute(3, 0x0001, OP_START, 0),
            Err(ComputeErr::Interlocked { reason: "watchdog потерян" })
        );
    }

    #[test]
    fn determinism_same_input_same_state() {
        let mut e1 = Engine::new(locks());
        let mut e2 = Engine::new(locks());
        for e in [&mut e1, &mut e2] {
            e.execute(1, 0x0001, OP_SET, 10).unwrap();
            e.execute(2, 0x0001, OP_START, 0).unwrap();
            e.execute(3, 0x0001, OP_SET, 20).unwrap();
            e.execute(4, 0x0001, OP_STOP, 0).unwrap();
        }
        let j1: Vec<_> = e1.journal().iter().map(|r| r.state_hash).collect();
        let j2: Vec<_> = e2.journal().iter().map(|r| r.state_hash).collect();
        assert_eq!(j1, j2);
        assert_eq!(e1.state_hash(), e2.state_hash());
    }
}
