//! L1 — Physical & Guarded Link (N-OSI).
//!
//! Единица данных — **Frame** (big-endian):
//! `magic u32 | flags u8 | link_id u16 | seq u32 | len u16 | payload[len] | crc32 u32`
//! (заголовок 13 байт, всего 17 + payload).
//!
//! Инвариант уровня: кадр с битым CRC, сверх канального лимита, при jabber-потоке
//! или управляющий кадр до установления канального ключа **не попадает наверх**.

use std::collections::VecDeque;
use std::fmt;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const MAGIC: u32 = 0x4E4F53_49; // "NOSI"
pub const HDR_LEN: usize = 13;
pub const FLAG_CONTROL: u8 = 0b0000_0001;
pub const FLAG_KNOWN_MASK: u8 = FLAG_CONTROL;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameErr {
    BadMagic,
    BadLen,
    Oversize,
    BadCrc,
    UnknownFlag,
    Jabber,
    ControlBeforeKey,
}

impl fmt::Display for FrameErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            FrameErr::BadMagic => "битая преамбула",
            FrameErr::BadLen => "длина не сходится",
            FrameErr::Oversize => "кадр сверх канального лимита",
            FrameErr::BadCrc => "битый CRC",
            FrameErr::UnknownFlag => "неизвестный флаг",
            FrameErr::Jabber => "jabber: превышена частота кадров",
            FrameErr::ControlBeforeKey => "управляющий кадр до канального ключа (zero-trust)",
        };
        f.write_str(s)
    }
}
impl std::error::Error for FrameErr {}

fn table() -> &'static [u32; 256] {
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        t
    })
}

/// CRC32 (IEEE) — первичная проверка целостности кадра.
pub fn crc32(data: &[u8]) -> u32 {
    let t = table();
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = t[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// Сборка кадра (для отправителя и тестов).
pub fn frame(flags: u8, link_id: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= u16::MAX as usize, "payload не влезает в u16");
    let mut f = Vec::with_capacity(HDR_LEN + payload.len() + 4);
    f.extend_from_slice(&MAGIC.to_be_bytes());
    f.push(flags);
    f.extend_from_slice(&link_id.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    f.extend_from_slice(payload);
    let crc = crc32(&f);
    f.extend_from_slice(&crc.to_be_bytes());
    f
}

/// Страж канала: размер, частота (bus-guardian), zero-trust для управляющих кадров.
pub struct GuardedLink {
    max_frame: usize,
    max_frames_per_sec: u32,
    key_set: bool,
    recent: VecDeque<Instant>,
}

impl GuardedLink {
    pub fn new(max_frame: usize, max_frames_per_sec: u32) -> Self {
        Self { max_frame, max_frames_per_sec, key_set: false, recent: VecDeque::new() }
    }

    /// Установление канального ключа — до этого управляющие кадры не принимаются.
    pub fn set_link_key(&mut self) {
        self.key_set = true;
    }

    pub fn link_key_set(&self) -> bool {
        self.key_set
    }

    /// Разбор входящего кадра. Всё, что не прошло, наверх не идёт.
    pub fn accept(&mut self, frame: &[u8]) -> Result<Vec<u8>, FrameErr> {
        // bus-guardian: не более max_frames_per_sec за последнюю секунду
        let now = Instant::now();
        while let Some(&t) = self.recent.front() {
            if now.duration_since(t) > Duration::from_secs(1) {
                self.recent.pop_front();
            } else {
                break;
            }
        }
        if self.recent.len() as u32 >= self.max_frames_per_sec {
            return Err(FrameErr::Jabber);
        }
        self.recent.push_back(now);

        if frame.len() < HDR_LEN + 4 {
            return Err(FrameErr::BadLen);
        }
        let (body, crc_b) = frame.split_at(frame.len() - 4);
        let crc = u32::from_be_bytes(crc_b.try_into().unwrap());
        if crc != crc32(body) {
            return Err(FrameErr::BadCrc);
        }
        let magic = u32::from_be_bytes(body[0..4].try_into().unwrap());
        if magic != MAGIC {
            return Err(FrameErr::BadMagic);
        }
        let flags = body[4];
        if flags & !FLAG_KNOWN_MASK != 0 {
            return Err(FrameErr::UnknownFlag);
        }
        let len = u16::from_be_bytes(body[11..13].try_into().unwrap()) as usize;
        if body.len() != HDR_LEN + len {
            return Err(FrameErr::BadLen);
        }
        if len > self.max_frame {
            return Err(FrameErr::Oversize);
        }
        if flags & FLAG_CONTROL != 0 && !self.key_set {
            return Err(FrameErr::ControlBeforeKey);
        }
        Ok(body[HDR_LEN..].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn good_frame_passes() {
        let mut link = GuardedLink::new(256, 100);
        let f = frame(0, 1, 1, b"hello");
        assert_eq!(link.accept(&f).unwrap(), b"hello");
    }

    #[test]
    fn bit_flip_breaks_crc() {
        let mut link = GuardedLink::new(256, 100);
        let mut f = frame(0, 1, 1, b"hello");
        let n = f.len();
        f[n - 6] ^= 0xFF; // байт в payload
        assert_eq!(link.accept(&f), Err(FrameErr::BadCrc));
    }

    #[test]
    fn control_frame_rejected_before_link_key() {
        let mut link = GuardedLink::new(256, 100);
        let f = frame(FLAG_CONTROL, 1, 1, b"key-exchange");
        assert_eq!(link.accept(&f), Err(FrameErr::ControlBeforeKey));
        link.set_link_key();
        assert!(link.accept(&frame(FLAG_CONTROL, 1, 2, b"key-exchange")).is_ok());
    }

    #[test]
    fn jabber_is_rate_limited() {
        let mut link = GuardedLink::new(256, 5);
        for i in 0..5 {
            assert!(link.accept(&frame(0, 1, i, b"x")).is_ok());
        }
        assert_eq!(link.accept(&frame(0, 1, 9, b"x")), Err(FrameErr::Jabber));
    }

    #[test]
    fn oversize_and_short_frames_rejected() {
        let mut link = GuardedLink::new(4, 100);
        assert_eq!(link.accept(&frame(0, 1, 1, b"123456")), Err(FrameErr::Oversize));
        assert_eq!(link.accept(&[0u8; 5]), Err(FrameErr::BadLen));
    }
}
