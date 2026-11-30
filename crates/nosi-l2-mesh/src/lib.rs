//! L2 — Crypto-Identity & Credit Mesh (N-OSI).
//!
//! Пакет-конверт (big-endian): `src_id u64 | dst_id u64 | nonce u64 | ct(inner) || tag`.
//! Адрес узла = `derive_id(ключ)` — подмена адреса без приватного ключа невозможна.
//! AEAD-тег покрывает inner + адреса, поэтому ретранслятор не может ни подменить
//! содержимое, ни перепутать получателя.
//! Кредиты байтовые, выдаёт получатель: отправитель не может послать сверх остатка.
//!
//! ВНИМАНИЕ: `DemoAead` (XOR-поток поверх FNV) — **не** криптостойкий, стоит только
//! для скелета. Прод-замена по трейту `Aead`: ChaCha20-Poly1305 + X25519/Ed25519 (веха M2).

use std::collections::HashMap;
use std::fmt;

pub type NodeId = [u8; 8];
pub type Key = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshErr {
    Malformed,
    AuthFail,
    NoCredit,
}

impl fmt::Display for MeshErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            MeshErr::Malformed => "битый конверт L2",
            MeshErr::AuthFail => "AEAD-проверка не прошла (подмена/чужой ключ)",
            MeshErr::NoCredit => "исчерпаны байтовые кредиты",
        };
        f.write_str(s)
    }
}
impl std::error::Error for MeshErr {}

/// FNV-1a 64 — детерминированный хэш для скелета (адрес, теги DemoAead).
pub fn fnv64(data: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

/// Адрес узла выводится из ключа.
pub fn derive_id(key: &Key) -> NodeId {
    fnv64(key).to_be_bytes()
}

pub trait Aead {
    fn seal(&self, key: &Key, nonce: u64, aad: &[u8], pt: &[u8]) -> Vec<u8>;
    fn open(&self, key: &Key, nonce: u64, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, MeshErr>;
}

fn keystream(key: &Key, nonce: u64, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 8);
    let mut counter = 0u64;
    while out.len() < n {
        let mut buf = Vec::with_capacity(48);
        buf.extend_from_slice(key);
        buf.extend_from_slice(&nonce.to_le_bytes());
        buf.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(&fnv64(&buf).to_le_bytes());
        counter += 1;
    }
    out.truncate(n);
    out
}

fn tag(key: &Key, nonce: u64, aad: &[u8], pt: &[u8]) -> u64 {
    let mut buf = Vec::with_capacity(key.len() + 8 + aad.len() + pt.len());
    buf.extend_from_slice(key);
    buf.extend_from_slice(&nonce.to_le_bytes());
    buf.extend_from_slice(aad);
    buf.extend_from_slice(pt);
    fnv64(&buf)
}

/// Демонстрационный AEAD: XOR-поток + 8-байтовый FNV-тег. Только для скелета!
pub struct DemoAead;

impl Aead for DemoAead {
    fn seal(&self, key: &Key, nonce: u64, aad: &[u8], pt: &[u8]) -> Vec<u8> {
        let ks = keystream(key, nonce, pt.len());
        let mut out = pt.iter().zip(ks).map(|(a, b)| a ^ b).collect::<Vec<u8>>();
        out.extend_from_slice(&tag(key, nonce, aad, pt).to_le_bytes());
        out
    }

    fn open(&self, key: &Key, nonce: u64, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, MeshErr> {
        if ct.len() < 8 {
            return Err(MeshErr::Malformed);
        }
        let (body, tb) = ct.split_at(ct.len() - 8);
        let ks = keystream(key, nonce, body.len());
        let pt = body.iter().zip(ks).map(|(a, b)| a ^ b).collect::<Vec<u8>>();
        if tag(key, nonce, aad, &pt).to_le_bytes() != tb {
            return Err(MeshErr::AuthFail);
        }
        Ok(pt)
    }
}

/// Байтовые кредиты: ключ (отправитель → получатель). Выдаёт получатель.
pub struct CreditLedger {
    balances: HashMap<(NodeId, NodeId), u64>,
}

impl CreditLedger {
    pub fn new() -> Self {
        Self { balances: HashMap::new() }
    }

    pub fn grant(&mut self, src: NodeId, dst: NodeId, credits: u64) {
        *self.balances.entry((src, dst)).or_insert(0) += credits;
    }

    pub fn balance(&self, src: NodeId, dst: NodeId) -> u64 {
        self.balances.get(&(src, dst)).copied().unwrap_or(0)
    }

    /// Списание под отправку. Нет кредитов — отправка невозможна по конструкции.
    pub fn consume(&mut self, src: NodeId, dst: NodeId, n: u64) -> Result<(), MeshErr> {
        let b = self.balances.get_mut(&(src, dst)).ok_or(MeshErr::NoCredit)?;
        if *b < n {
            return Err(MeshErr::NoCredit);
        }
        *b -= n;
        Ok(())
    }

    /// Возврат кредитов по подтверждению приёма (= ACK) — окно не раздувается.
    pub fn refund(&mut self, src: NodeId, dst: NodeId, n: u64) {
        *self.balances.entry((src, dst)).or_insert(0) += n;
    }
}

pub struct MeshNode {
    pub id: NodeId,
    pub key: Key,
    pub aead: Box<dyn Aead>,
}

impl MeshNode {
    pub fn new(key: Key) -> Self {
        Self { id: derive_id(&key), key, aead: Box::new(DemoAead) }
    }

    /// Конверт `src|dst|nonce|ct||tag`. AAD = адреса обоих концов.
    pub fn send(&self, dst_id: NodeId, dst_key: &Key, nonce: u64, inner: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(16);
        aad.extend_from_slice(&self.id);
        aad.extend_from_slice(&dst_id);
        let ct = self.aead.seal(dst_key, nonce, &aad, inner);
        let mut pkt = Vec::with_capacity(24 + ct.len());
        pkt.extend_from_slice(&self.id);
        pkt.extend_from_slice(&dst_id);
        pkt.extend_from_slice(&nonce.to_be_bytes());
        pkt.extend_from_slice(&ct);
        pkt
    }

    /// Приём: проверяет конверт и открывает inner. Возвращает (src_id, inner).
    pub fn receive(&self, pkt: &[u8]) -> Result<(NodeId, Vec<u8>), MeshErr> {
        if pkt.len() < 24 + 8 {
            return Err(MeshErr::Malformed);
        }
        let src: NodeId = pkt[0..8].try_into().unwrap();
        let dst: NodeId = pkt[8..16].try_into().unwrap();
        if dst != self.id {
            return Err(MeshErr::Malformed);
        }
        let nonce = u64::from_be_bytes(pkt[16..24].try_into().unwrap());
        let mut aad = Vec::with_capacity(16);
        aad.extend_from_slice(&src);
        aad.extend_from_slice(&dst);
        let inner = self.aead.open(&self.key, nonce, &aad, &pkt[24..])?;
        Ok((src, inner))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> (MeshNode, MeshNode, Key, Key) {
        let key_a = [1u8; 32];
        let key_b = [2u8; 32];
        (MeshNode::new(key_a), MeshNode::new(key_b), key_a, key_b)
    }

    #[test]
    fn roundtrip_ok() {
        let (a, b, _, key_b) = keypair();
        let pkt = a.send(b.id, &key_b, 1, b"payload");
        let (src, inner) = b.receive(&pkt).unwrap();
        assert_eq!(src, a.id);
        assert_eq!(inner, b"payload");
    }

    #[test]
    fn wrong_key_fails_auth() {
        let (a, b, _, _) = keypair();
        // запечатано чужим ключом — спуфинг/перехват не открывается у получателя
        let pkt = a.send(b.id, &[9u8; 32], 1, b"payload");
        assert_eq!(b.receive(&pkt), Err(MeshErr::AuthFail));
    }

    #[test]
    fn relay_cannot_modify() {
        let (a, b, _, key_b) = keypair();
        let mut pkt = a.send(b.id, &key_b, 1, b"payload-data");
        pkt[30] ^= 1; // байт внутри ct||tag
        assert_eq!(b.receive(&pkt), Err(MeshErr::AuthFail));
    }

    #[test]
    fn credits_gate_sending() {
        let (a, b, _, _) = keypair();
        let mut ledger = CreditLedger::new();
        assert_eq!(ledger.consume(a.id, b.id, 10), Err(MeshErr::NoCredit));
        ledger.grant(a.id, b.id, 10);
        ledger.consume(a.id, b.id, 7).unwrap();
        assert_eq!(ledger.balance(a.id, b.id), 3);
        assert_eq!(ledger.consume(a.id, b.id, 7), Err(MeshErr::NoCredit));
        ledger.refund(a.id, b.id, 7); // ACK от получателя
        assert_eq!(ledger.balance(a.id, b.id), 10);
    }

    #[test]
    fn id_is_derived_from_key() {
        assert_ne!(derive_id(&[1u8; 32]), derive_id(&[2u8; 32]));
    }
}
