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

/// --- M1: вход в сеть с нуля --------------------------------------------------

/// Начальные кредиты, выдаваемые свежезахендшейченному пиру (bootstrap, конфликт к.3).
pub const BOOTSTRAP_CREDITS: u64 = 4096;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

/// Каталог пиров: id → ключ + имя. Формат без зависимостей: построчно `id_hex key_hex name`.
pub struct PeerCatalog {
    peers: HashMap<NodeId, (Key, String)>,
}

impl PeerCatalog {
    pub fn new() -> Self {
        Self { peers: HashMap::new() }
    }

    /// Регистрация пира по ключу; возвращает выведенный id.
    pub fn insert(&mut self, key: Key, name: &str) -> NodeId {
        let id = derive_id(&key);
        self.peers.insert(id, (key, name.to_string()));
        id
    }

    pub fn get(&self, id: &NodeId) -> Option<&(Key, String)> {
        self.peers.get(id)
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(path)?;
        for (id, (key, name)) in &self.peers {
            writeln!(f, "{} {} {}", hex(id), hex(key), name)?;
        }
        Ok(())
    }

    pub fn load(path: &std::path::Path) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let mut cat = Self::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut parts = line.splitn(3, ' ');
            let (Some(id), Some(key), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("битая строка каталога: {line:?}"),
                ));
            };
            let id: NodeId = unhex(id)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "битый id"))?;
            let key: Key = unhex(key)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "битый ключ"))?;
            cat.peers.insert(id, (key, name.to_string()));
        }
        Ok(cat)
    }
}

/// Демо-хэндшейк (M1): ключ узла пока выступает симметричным «публичным» ключом;
/// в M2 заменяется на Ed25519 (подпись) + X25519 (обмен) без смены вызовов.
/// Аноним не впускается: обе стороны проверяют, что ключ известен в каталоге
/// и что id = f(ключ).
pub mod handshake {
    use super::*;

    pub const MSG_HELLO: u8 = 1;
    pub const MSG_ACCEPT: u8 = 2;
    pub const MSG_LEN: usize = 1 + 32;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HandshakeErr {
        BadMessage,
        UnknownPeer,
    }

    impl fmt::Display for HandshakeErr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let s = match self {
                HandshakeErr::BadMessage => "битое сообщение хэндшейка",
                HandshakeErr::UnknownPeer => "пир не в каталоге / id ≠ f(ключ)",
            };
            f.write_str(s)
        }
    }
    impl std::error::Error for HandshakeErr {}

    fn parse(msg: &[u8], want: u8) -> Result<Key, HandshakeErr> {
        if msg.len() != MSG_LEN || msg[0] != want {
            return Err(HandshakeErr::BadMessage);
        }
        msg[1..].try_into().map_err(|_| HandshakeErr::BadMessage)
    }

    /// Инициатор: собирает HELLO со своим ключом.
    pub fn hello(my_key: &Key) -> Vec<u8> {
        let mut m = Vec::with_capacity(MSG_LEN);
        m.push(MSG_HELLO);
        m.extend_from_slice(my_key);
        m
    }

    pub fn accept_msg(key: &Key) -> Vec<u8> {
        let mut m = Vec::with_capacity(MSG_LEN);
        m.push(MSG_ACCEPT);
        m.extend_from_slice(key);
        m
    }

    /// Приёмная сторона: ключ должен быть в каталоге, id = f(ключ);
    /// выдаёт bootstrap-кредиты «пир → мне», возвращает (id пира, ACCEPT).
    pub fn on_hello(
        catalog: &PeerCatalog,
        ledger: &mut CreditLedger,
        my_id: NodeId,
        my_key: &Key,
        hello: &[u8],
    ) -> Result<(NodeId, Vec<u8>), HandshakeErr> {
        let key = parse(hello, MSG_HELLO)?;
        let peer = derive_id(&key);
        catalog.get(&peer).ok_or(HandshakeErr::UnknownPeer)?;
        ledger.grant(peer, my_id, BOOTSTRAP_CREDITS);
        Ok((peer, accept_msg(my_key)))
    }

    /// Инициатор: ACCEPT должен нести ключ пира (id = f(ключ) обязан совпасть);
    /// выдаёт bootstrap-кредиты «пир → мне».
    pub fn on_accept(
        ledger: &mut CreditLedger,
        my_id: NodeId,
        peer_id: NodeId,
        accept: &[u8],
    ) -> Result<NodeId, HandshakeErr> {
        let key = parse(accept, MSG_ACCEPT)?;
        if derive_id(&key) != peer_id {
            return Err(HandshakeErr::UnknownPeer);
        }
        ledger.grant(peer_id, my_id, BOOTSTRAP_CREDITS);
        Ok(peer_id)
    }

    #[cfg(test)]
    mod htests {
        use super::*;

        #[test]
        fn hello_from_unknown_peer_rejected() {
            let cat = PeerCatalog::new();
            let mut led = CreditLedger::new();
            let stranger = [9u8; 32];
            let me = derive_id(&[2u8; 32]);
            assert_eq!(
                on_hello(&cat, &mut led, me, &[2u8; 32], &hello(&stranger)),
                Err(HandshakeErr::UnknownPeer)
            );
            assert_eq!(led.balance(derive_id(&stranger), me), 0);
        }

        #[test]
        fn bad_message_rejected() {
            let cat = PeerCatalog::new();
            let mut led = CreditLedger::new();
            assert_eq!(
                on_hello(&cat, &mut led, [0u8; 8], &[2u8; 32], &[1u8]),
                Err(HandshakeErr::BadMessage)
            );
        }

        #[test]
        fn full_handshake_funds_both_directions() {
            let key_a = [1u8; 32];
            let key_b = [2u8; 32];
            let a = MeshNode::new(key_a);
            let b = MeshNode::new(key_b);
            let mut cat_a = PeerCatalog::new();
            cat_a.insert(key_b, "b");
            let mut cat_b = PeerCatalog::new();
            cat_b.insert(key_a, "a");
            // В скелете единый реестр кредитов; синхронизация по ACK — веха M3.
            let mut led = CreditLedger::new();

            let (seen, accept) = on_hello(&cat_b, &mut led, b.id, &key_b, &hello(&key_a)).unwrap();
            assert_eq!(seen, a.id);
            on_accept(&mut led, a.id, b.id, &accept).unwrap();
            assert_eq!(led.balance(a.id, b.id), BOOTSTRAP_CREDITS);
            assert_eq!(led.balance(b.id, a.id), BOOTSTRAP_CREDITS);
        }

        #[test]
        fn accept_from_wrong_peer_rejected() {
            let mut led = CreditLedger::new();
            let me = derive_id(&[1u8; 32]);
            let peer = derive_id(&[2u8; 32]);
            let msg = accept_msg(&[9u8; 32]); // ключ не того пира
            assert_eq!(on_accept(&mut led, me, peer, &msg), Err(HandshakeErr::UnknownPeer));
            assert_eq!(led.balance(peer, me), 0);
        }

        #[test]
        fn catalog_save_load_roundtrip() {
            let mut cat = PeerCatalog::new();
            let id = cat.insert([3u8; 32], "узел-в");
            let p = std::env::temp_dir().join(format!("nosi_peers_{}.txt", std::process::id()));
            cat.save(&p).unwrap();
            let cat2 = PeerCatalog::load(&p).unwrap();
            assert_eq!(cat2.len(), 1);
            assert_eq!(cat2.get(&id).unwrap().1, "узел-в");
            let _ = std::fs::remove_file(&p);
        }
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
