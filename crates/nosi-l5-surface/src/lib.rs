//! L5 — NeWS Spatial & Reactive Surface (N-OSI).
//!
//! Микро-ВМ сцены: 8 опкодов, стек ≤ 16, регистры [u16;16], топливо на исполнение.
//! Единственный внешний выход — трейт `EventPort` (хост подключает его к L3):
//! сеть, диск, процессы из песочницы недостижимы по конструкции — у ВМ просто нет
//! других выходов, кроме `port.send`.
//!
//! Граф сцены — SoA: параллельные массивы id/координат/привязки + тексты вне
//! горячего пути. Дельта позиции — фиксированные 10 байт.

use std::fmt;

pub const BIND_NONE: u32 = u32::MAX;
pub const DELTA_TAG: u8 = 1;
pub const FIELD_POS: u8 = 1;
pub const FIELD_TEXT: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmErr {
    FuelExhausted,
    StackOverflow,
    StackUnderflow,
    BadAddress,
}

impl fmt::Display for VmErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            VmErr::FuelExhausted => "топливо ВМ исчерпано",
            VmErr::StackOverflow => "переполнение стека ВМ",
            VmErr::StackUnderflow => "стек ВМ пуст",
            VmErr::BadAddress => "адрес вне диапазона ВМ",
        };
        f.write_str(s)
    }
}
impl std::error::Error for VmErr {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Push(u16),
    Load(u8),
    Store(u8),
    Add,
    Jz(i16),
    Jmp(i16),
    Send(u8),
    Halt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    pub kind: u8,
    pub arg: u16,
}

/// Единственный выход песочницы. Хост подключает к L3.
pub trait EventPort {
    fn send(&mut self, e: Event);
}

#[derive(Default)]
pub struct VecEventPort {
    pub events: Vec<Event>,
}

impl EventPort for VecEventPort {
    fn send(&mut self, e: Event) {
        self.events.push(e);
    }
}

pub struct Vm<'p> {
    prog: &'p [Op],
    pc: usize,
    stack: Vec<u16>,
    pub vars: [u16; 16],
    fuel_left: u64,
    port: &'p mut dyn EventPort,
}

const STACK_CAP: usize = 16;

impl<'p> Vm<'p> {
    pub fn new(prog: &'p [Op], max_fuel: u64, port: &'p mut dyn EventPort) -> Self {
        Self {
            prog,
            pc: 0,
            stack: Vec::with_capacity(STACK_CAP),
            vars: [0; 16],
            fuel_left: max_fuel,
            port,
        }
    }

    pub fn fuel_left(&self) -> u64 {
        self.fuel_left
    }

    pub fn run(&mut self) -> Result<(), VmErr> {
        loop {
            if self.fuel_left == 0 {
                return Err(VmErr::FuelExhausted);
            }
            self.fuel_left -= 1;
            let Some(op) = self.prog.get(self.pc) else { return Ok(()) };
            self.pc += 1;
            match *op {
                Op::Push(v) => self.push(v)?,
                Op::Load(r) => self.push(self.get(r)?)?,
                Op::Store(r) => {
                    let v = self.pop()?;
                    self.set(r, v)?;
                }
                Op::Add => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.push(a.wrapping_add(b))?;
                }
                Op::Jz(t) => {
                    let v = self.pop()?;
                    if v == 0 {
                        self.jump(t)?;
                    }
                }
                Op::Jmp(t) => self.jump(t)?,
                Op::Send(kind) => {
                    let arg = self.pop()?;
                    self.port.send(Event { kind, arg });
                }
                Op::Halt => return Ok(()),
            }
        }
    }

    fn jump(&mut self, t: i16) -> Result<(), VmErr> {
        let target = self.pc as isize + t as isize;
        if target < 0 {
            return Err(VmErr::BadAddress);
        }
        self.pc = target as usize;
        Ok(())
    }

    fn get(&self, r: u8) -> Result<u16, VmErr> {
        self.vars.get(r as usize).copied().ok_or(VmErr::BadAddress)
    }

    fn set(&mut self, r: u8, v: u16) -> Result<(), VmErr> {
        let Some(cell) = self.vars.get_mut(r as usize) else {
            return Err(VmErr::BadAddress);
        };
        *cell = v;
        Ok(())
    }

    fn push(&mut self, v: u16) -> Result<(), VmErr> {
        if self.stack.len() >= STACK_CAP {
            return Err(VmErr::StackOverflow);
        }
        self.stack.push(v);
        Ok(())
    }

    fn pop(&mut self) -> Result<u16, VmErr> {
        self.stack.pop().ok_or(VmErr::StackUnderflow)
    }
}

/// Граф сцены в DOP-раскладке (SoA): горячий путь — числовые дельты.
pub struct SceneGraph {
    pub ids: Vec<u32>,
    pub x: Vec<i64>,
    pub y: Vec<i64>,
    pub binding: Vec<u32>,
    pub texts: Vec<String>,
}

impl SceneGraph {
    pub fn new() -> Self {
        Self {
            ids: Vec::new(),
            x: Vec::new(),
            y: Vec::new(),
            binding: Vec::new(),
            texts: Vec::new(),
        }
    }

    pub fn add(&mut self, id: u32, x: i64, y: i64, text: &str) -> usize {
        self.ids.push(id);
        self.x.push(x);
        self.y.push(y);
        self.binding.push(BIND_NONE);
        self.texts.push(text.to_string());
        self.ids.len() - 1
    }

    /// O(n) линейный поиск по id; для сцен до ~10k узлов достаточно,
    /// дальше — индекс HashMap<u32, usize> (веха M3).
    pub fn index_of(&self, id: u32) -> Option<usize> {
        self.ids.iter().position(|&i| i == id)
    }

    /// Удаление узла (окно закрыто приложением). Дельта для сети — `FIELD_TEXT`
    /// с пустым текстом и флагом удаления не нужна: удаление передаётся как
    /// отдельная команда протокола L5 (см. nosi-news-proto), сцена только
    /// применяет его локально.
    pub fn remove(&mut self, id: u32) -> bool {
        if let Some(i) = self.index_of(id) {
            self.ids.swap_remove(i);
            self.x.swap_remove(i);
            self.y.swap_remove(i);
            self.texts.swap_remove(i);
            self.binding.swap_remove(i);
            true
        } else {
            false
        }
    }


    /// Хэш состояния реплики (FNV-1a по ids/координатам/текстам): две реплики,
    /// применившие один набор дельт в разном порядке, обязаны совпасть.
    pub fn state_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |b: u8| {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        };
        for i in 0..self.ids.len() {
            for b in self.ids[i].to_be_bytes() {
                mix(b);
            }
            for b in self.x[i].to_be_bytes() {
                mix(b);
            }
            for b in self.y[i].to_be_bytes() {
                mix(b);
            }
            for b in self.texts[i].as_bytes() {
                mix(*b);
            }
        }
        h
    }

    /// Дельта позиции: ровно 22 байта `[tag 1][id u32 4][FIELD_POS 1][x i64 8][y i64 8]`.
    /// Мировые координаты 64-битные: холст не ограничен 32 км.
    pub fn set_pos(&mut self, id: u32, x: i64, y: i64) -> Option<Vec<u8>> {
        let i = self.index_of(id)?;
        self.x[i] = x;
        self.y[i] = y;
        let mut d = Vec::with_capacity(22);
        d.push(DELTA_TAG);
        d.extend_from_slice(&id.to_be_bytes());
        d.push(FIELD_POS);
        d.extend_from_slice(&x.to_be_bytes());
        d.extend_from_slice(&y.to_be_bytes());
        Some(d)
    }

    /// Дельта текста: `[tag][id u32][FIELD_TEXT][len u8][bytes..]`.
    pub fn set_text(&mut self, id: u32, text: &str) -> Option<Vec<u8>> {
        let i = self.index_of(id)?;
        self.texts[i] = text.to_string();
        let bytes = text.as_bytes();
        if bytes.len() > u8::MAX as usize {
            return None;
        }
        let mut d = Vec::with_capacity(7 + bytes.len());
        d.push(DELTA_TAG);
        d.extend_from_slice(&id.to_be_bytes());
        d.push(FIELD_TEXT);
        d.push(bytes.len() as u8);
        d.extend_from_slice(bytes);
        Some(d)
    }

    /// Применение дельты на приёмнике — симметрично отправителю.
    pub fn apply_delta(&mut self, d: &[u8]) -> Result<(), &'static str> {
        if d.len() < 6 {
            return Err("дельта обрезана");
        }
        if d[0] != DELTA_TAG {
            return Err("неизвестный тег дельты");
        }
        let id = u32::from_be_bytes(d[1..5].try_into().unwrap());
        let field = d[5];
        let i = self.index_of(id).ok_or("нет такого узла сцены")?;
        match field {
            FIELD_POS => {
                if d.len() != 22 {
                    return Err("дельта позиции не по схеме");
                }
                self.x[i] = i64::from_be_bytes(d[6..14].try_into().unwrap());
                self.y[i] = i64::from_be_bytes(d[14..22].try_into().unwrap());
                Ok(())
            }
            FIELD_TEXT => {
                let len = *d.get(6).ok_or("дельта текста обрезана")? as usize;
                if d.len() != 7 + len {
                    return Err("дельта текста не по схеме");
                }
                self.texts[i] = String::from_utf8(d[7..].to_vec()).map_err(|_| "текст не UTF-8")?;
                Ok(())
            }
            _ => Err("неизвестное поле"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infinite_loop_hits_fuel_bound() {
        let prog = [Op::Push(1), Op::Jmp(-1)];
        let mut port = VecEventPort::default();
        let mut vm = Vm::new(&prog, 100, &mut port);
        assert_eq!(vm.run(), Err(VmErr::FuelExhausted));
        assert_eq!(vm.fuel_left(), 0);
    }

    #[test]
    fn stack_overflow_blocked() {
        let prog = [Op::Push(1); 17];
        let mut port = VecEventPort::default();
        let mut vm = Vm::new(&prog, 64, &mut port);
        assert_eq!(vm.run(), Err(VmErr::StackOverflow));
    }

    #[test]
    fn sandbox_can_only_emit_events() {
        let prog = [Op::Push(5), Op::Store(2), Op::Push(42), Op::Send(3), Op::Halt];
        let mut port = VecEventPort::default();
        let mut vm = Vm::new(&prog, 64, &mut port);
        vm.run().unwrap();
        // всё состояние ВМ видно и локально; наружу прошло ровно одно событие
        assert_eq!(vm.vars[2], 5);
        assert_eq!(port.events, vec![Event { kind: 3, arg: 42 }]);
    }

    #[test]
    fn pos_delta_is_22_bytes_and_symmetric() {
        let mut s = SceneGraph::new();
        s.add(7, 0, 0, "x");
        let d = s.set_pos(7, -123_456_789, 987_654_321).unwrap();
        // [tag 1][id 4][field 1][x i64 8][y i64 8] = 22 байта, мир 64-битный
        assert_eq!(d.len(), 22);
        let mut r = SceneGraph::new();
        r.add(7, 0, 0, "x");
        r.apply_delta(&d).unwrap();
        assert_eq!((r.x[0], r.y[0]), (-123_456_789, 987_654_321));
    }

    #[test]
    fn delta_for_unknown_node_rejected() {
        let mut g = SceneGraph::new();
        g.add(1, 0, 0, "");
        let mut d = g.set_pos(1, 1, 1).unwrap();
        d[2] = 9; // чужой id
        assert!(g.apply_delta(&d).is_err());
    }
    #[test]
    fn remove_takes_node_out_of_scene() {
        let mut s = SceneGraph::new();
        s.add(1, 0, 0, "a");
        s.add(2, 10, 10, "b");
        s.add(3, 20, 20, "c");
        let h0 = s.state_hash();
        assert!(s.remove(2));
        assert!(!s.remove(2), "повторное удаление — false");
        assert_eq!(s.ids.len(), 2);
        assert!(s.index_of(2).is_none());
        assert!(s.index_of(1).is_some() && s.index_of(3).is_some());
        assert_ne!(s.state_hash(), h0, "хэш изменился");
        // удаление не ломает дельты остальных
        assert!(s.set_pos(3, 99, 99).is_some());
    }
}
