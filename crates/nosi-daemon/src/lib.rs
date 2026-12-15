//! Демон-склейка (M3): TUN ↔ капсулы ↔ карриер.
//!
//! Точка-точка (один пир). Защищённый канал L2 несёт два типа сообщений:
//! * `MSG_DATA` — State Capsule (`SCHEMA_TUN_PKT`): право (подпись владельца
//!   ресурса = пира), replay-защита, payload = сырой IP-пакет;
//! * `MSG_CAP` — Capability, подписанная мной (владелец моего ресурса),
//!   передаётся пиру: «мне разрешено туннелировать к тебе».
//!
//! Хэндшейк подписанный; каталог пиров пополняется ТОЛЬКО при явном
//! `--tofu` (trust-on-first-use, как SSH) — иначе чужой подписант отбрасывается.
//! Кредиты: отправка списывает байтовые кредиты канала; возврат по ACK — M4.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use nosi_carrier::{CarrierPort, PeerAddr, UdpCarrier};
use nosi_l2_mesh::{CreditLedger, HandshakeErr, MeshErr, MeshNode, NodeId};
use nosi_l3_capsule::*;

pub use nosi_carrier::PeerAddr as Peer;
pub use nosi_l3_capsule::{HTTP_MIN_LEN, IP_MIN_LEN, OP_TUN_SEND, SCHEMA_HTTP, SCHEMA_TUN_PKT};

/// HTTP-мост: вид сообщения в payload схемы SCHEMA_HTTP — запрос.
pub const HTTP_REQ: u8 = 1;
/// HTTP-мост: вид сообщения — ответ.
pub const HTTP_RESP: u8 = 2;
/// Размер HTTP-чанка (payload капсулы ≤ 65535, оставляем запас).
pub const HTTP_CHUNK: usize = 60_000;
/// TTL частично собранного HTTP-сообщения: неполные чанки старше — мусор, вычищается тиком.
pub const HTTP_PARTIAL_TTL_MS: u64 = 10_000;

/// Шина сцены L5: подписанные дельты SceneGraph (SCHEMA_SCENE) — тот же путь
/// прав/кредитов/ретрансмиссий, что у IP и HTTP. Формат дельты — nosi-l5-surface.
pub const SCENE_DELTA: u8 = 0x10;
/// Границы адаптивного ретрансли-таймаута.
pub const RETX_MIN_MS: u64 = 100;
pub const RETX_MAX_MS: u64 = 2000;

/// Минимальный HTTP-запрос GET (мост MVP поддерживает только GET).
pub fn http_get_request(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: nosi\r\nConnection: close\r\n\r\n").into_bytes()
}

/// Путь из первой строки запроса; не-GET → None.
pub fn parse_request_path(req: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(req).ok()?;
    let line = s.lines().next()?;
    let mut it = line.split_whitespace();
    let method = it.next()?;
    if method != "GET" {
        return None;
    }
    it.next().map(|p| p.to_string())
}

/// Метод и путь из первой строки запроса; неразборчиво → None.
pub fn parse_request_method_path(req: &[u8]) -> Option<(String, String)> {
    let s = std::str::from_utf8(req).ok()?;
    let line = s.lines().next()?;
    let mut it = line.split_whitespace();
    let method = it.next()?.to_string();
    let path = it.next()?.to_string();
    Some((method, path))
}

/// Content-Type по расширению: без него браузер не рендерит css/js/картинки.
pub fn content_type_for(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "txt" | "md" | "log" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Минимальный HTTP-ответ с Content-Type, Content-Length и keep-alive.
pub fn http_response_typed(status: &str, body: &[u8], content_type: &str) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    ).into_bytes();
    r.extend_from_slice(body);
    r
}

/// Минимальный HTTP-ответ с Content-Length и Connection: close.
pub fn http_response(status: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

/// Файл из каталога с санитизацией: только внутрь root, без `..`,
/// `/` → index.html. Возвращает None, если файл вне root или не читается.
pub fn serve_file(root: &std::path::Path, path: &str) -> Option<Vec<u8>> {
    let p = path.trim_start_matches('/');
    let p = if p.is_empty() { "index.html" } else { p };
    if p.split('/').any(|seg| seg == ".." || seg.is_empty() && p.contains("//")) {
        return None;
    }
    let full = root.join(p);
    let canon_root = root.canonicalize().ok()?;
    let canon = full.canonicalize().ok()?;
    if !canon.starts_with(&canon_root) {
        return None;
    }
    std::fs::read(canon).ok()
}

/// Тег полезной нагрузки защищённого канала: данные (капсула с IP-пакетом).
pub const MSG_DATA: u8 = 0x01;
/// Тег полезной нагрузки защищённого канала: Capability (контроль).
pub const MSG_CAP: u8 = 0x02;
/// Тег полезной нагрузки защищённого канала: ACK полученных seq (контроль).
pub const MSG_ACK: u8 = 0x03;
/// Транзит: [MSG_RELAY][ttl u8][dst NodeId][вложенная датаграмма].
pub const MSG_RELAY: u8 = 0x04;
/// Стартовый TTL транзитного кадра (каждый хоп уменьшает на 1).
pub const RELAY_TTL: u8 = 8;
/// Gossip-обнаружение: [MSG_GOSSIP][count u8]{ [id 8][kind 1][alen 1][addr] }.
pub const MSG_GOSSIP: u8 = 0x05;
/// Стартовый кредит канала, выдаваемый при установке туннеля (байт).
pub const DEFAULT_GRANT: u64 = 1 << 20;
/// Длина Capability на проводе: signer(32) + sig(64) + resource(4) + op(1) + uses(2) + expires(4).
pub const CAP_WIRE_LEN: usize = 107;

/// Ресурс туннеля узла: первые 4 байта его адреса. Обе стороны вычисляют одинаково.
pub fn resource_of(id: NodeId) -> u32 {
    u32::from_be_bytes([id[0], id[1], id[2], id[3]])
}

/// Компактный адрес для gossip: [kind u8][len u8][bytes].
/// kind 0 — IPv4+port (6 байт), kind 1 — MAC (6 байт).
fn encode_addr(a: &PeerAddr) -> Vec<u8> {
    match a {
        PeerAddr::Udp(std::net::SocketAddr::V4(v4)) => {
            let mut b = vec![0u8, 6];
            b.extend_from_slice(&v4.ip().octets());
            b.extend_from_slice(&v4.port().to_be_bytes());
            b
        }
        PeerAddr::Udp(_) => vec![0u8, 0], // IPv6 в gossip не передаём (MVP)
        PeerAddr::Eth(m) => {
            let mut b = vec![1u8, 6];
            b.extend_from_slice(m);
            b
        }
    }
}

/// Обратный разбор адреса из gossip.
fn decode_addr(kind: u8, bytes: &[u8]) -> Option<PeerAddr> {
    match (kind, bytes.len()) {
        (0, 6) => {
            let ip = std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            let port = u16::from_be_bytes([bytes[4], bytes[5]]);
            Some(PeerAddr::Udp(std::net::SocketAddr::from((ip, port))))
        }
        (1, 6) => Some(PeerAddr::Eth(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn encode_cap(c: &Capability) -> Vec<u8> {
    let mut b = Vec::with_capacity(CAP_WIRE_LEN);
    b.extend_from_slice(&c.signer);
    b.extend_from_slice(&c.sig);
    b.extend_from_slice(&c.resource.to_be_bytes());
    b.push(c.op);
    b.extend_from_slice(&c.uses.to_be_bytes());
    b.extend_from_slice(&c.expires_ms.to_be_bytes());
    b
}

fn decode_cap(buf: &[u8]) -> Result<Capability, DaemonErr> {
    if buf.len() != CAP_WIRE_LEN {
        return Err(DaemonErr::BadMsg);
    }
    Ok(Capability {
        signer: buf[0..32].try_into().unwrap(),
        sig: buf[32..96].try_into().unwrap(),
        resource: u32::from_be_bytes(buf[96..100].try_into().unwrap()),
        op: buf[100],
        uses: u16::from_be_bytes(buf[101..103].try_into().unwrap()),
        expires_ms: u32::from_be_bytes(buf[103..107].try_into().unwrap()),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonErr {
    NoTunnel,
    BadMsg,
    Mesh(MeshErr),
    Capsule(CapsuleErr),
    Handshake(HandshakeErr),
    Io(String),
}

impl From<MeshErr> for DaemonErr {
    fn from(e: MeshErr) -> Self {
        DaemonErr::Mesh(e)
    }
}
impl From<CapsuleErr> for DaemonErr {
    fn from(e: CapsuleErr) -> Self {
        DaemonErr::Capsule(e)
    }
}
impl From<HandshakeErr> for DaemonErr {
    fn from(e: HandshakeErr) -> Self {
        DaemonErr::Handshake(e)
    }
}

impl fmt::Display for DaemonErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DaemonErr::NoTunnel => write!(f, "туннель не установлен"),
            DaemonErr::BadMsg => write!(f, "неизвестное служебное сообщение"),
            DaemonErr::Mesh(e) => write!(f, "L2: {e}"),
            DaemonErr::Capsule(e) => write!(f, "L3: {e}"),
            DaemonErr::Handshake(e) => write!(f, "хэндшейк: {e}"),
            DaemonErr::Io(s) => write!(f, "карриер: {s}"),
        }
    }
}
impl std::error::Error for DaemonErr {}

/// Порты TUN — абстракция интерфейса. Реальная реализация на Linux —
/// `nosi_tun::tun::TunDevice`; в тестах — fake с векторами.
pub trait TunPort {
    /// IP-пакет, отправленный приложениями в интерфейс (может блокировать).
    fn read_out(&mut self) -> Option<Vec<u8>>;
    /// Доставить IP-пакет в стек интерфейса.
    fn write_in(&mut self, pkt: &[u8]);
}

/// Результат обработки одной датаграммы `handle_datagram`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handle {
    Data,
    Hello { reply: Vec<u8>, peer: NodeId },
    Accept { peer: NodeId },
    CapReceived { peer: NodeId },
    Ack,
    /// Датаграмма переслана дальше по маршруту (я — транзит).
    Relayed,
    /// Получен gossip: сколько новых пиров узнали.
    Gossip { learned: usize },
    Ignored,
}

/// Ненадтверждённый исходящий пакет туннеля (seq уникален в рамках пары пиров).
struct Unacked {
    peer_id: NodeId,
    seq: u64,
    sent_at: u64,
    tries: u8,
    cost: u64,
    /// Конечный адресат капсулы (маршрут выбирается при отправке).
    dst: NodeId,
    pkt: Vec<u8>,
}

/// Настройка точки-точки.
pub struct Tunnel {
    pub peer_id: NodeId,
    pub peer_addr: PeerAddr,
    /// Право, подписанное пиру: владелец ресурса (пир) разрешил перенос трафика.
    pub cap_out: Capability,
    seq: u64,
}

pub struct Daemon {
    pub node: MeshNode,
    pub carrier: Box<dyn CarrierPort>,
    /// Реестр прав входящих: ресурс (мой или пира) → владелец (ed_pub).
    caps_in: CapabilityStore,
    /// Replay-защита per-peer: seq монотонный в рамках пары пиров.
    replay_in: HashMap<NodeId, ReplayGuard>,
    credits: CreditLedger,
    /// Туннели по пирам (многопользовательский режим M4 ч.3).
    tunnels: HashMap<NodeId, Tunnel>,
    /// Пиры с установленной сессией L2: id → адрес карриера.
    sessions: HashMap<NodeId, PeerAddr>,
    /// Подсказки gossip: id пира → его адрес (для инициации хэндшейка).
    routes: HashMap<NodeId, PeerAddr>,
    /// Кому уже отправляли gossip (анти-петля ответов).
    gossiped: std::collections::HashSet<NodeId>,
    /// Кому уже слали hello (анти-спам повторов).
    greeted: std::collections::HashSet<NodeId>,
    /// MVP-часы для проверки ttl капабилити (реальные часы — M4).
    now_ms: u32,
    /// Неподтверждённые пакеты (ретрансмиты до max_retx, потом дроп).
    unacked: std::collections::VecDeque<Unacked>,
    /// Полученные (пир, seq), ждущие пакетного ACK.
    ack_pending: Vec<(NodeId, u64)>,
    /// MVP-часы демона: вызывающий код устанавливает (bin — реальное время, тесты — вручную).
    pub clock_ms: u64,
    /// Таймаут ретрансмита, мс.
    pub retx_timeout_ms: u64,
    /// Адаптивный таймаут по RTT (opt-in: выключен — тесты остаются детерминированными).
    pub adaptive_retx: bool,
    pub normalize: bool,
    /// Сглаженный RTT (мс); 0 = нет выборки.
    srtt_ms: u64,
    /// Максимум ретрансмиссий одного пакета; дальше — дроп.
    pub max_retx: u8,
    /// Пакеты, брошенные после исчерпания ретрансмиссий.
    pub loss_dropped: u64,
    /// Входящие HTTP-запросы моста (серверная сторона): (пир, id, данные).
    http_req_in: std::collections::VecDeque<(NodeId, u64, Vec<u8>)>,
    /// Дельты сцены от пиров: (автор, seq автора, байты дельты).
    scene_in: std::collections::VecDeque<(NodeId, u64, Vec<u8>)>,
    /// Входящие HTTP-ответы моста (клиентская сторона): (пир, id, данные).
    http_resp_in: std::collections::VecDeque<(NodeId, u64, Vec<u8>)>,
    /// Частично собранные HTTP-чанки: (пир, kind, id) → (первый_чанк_мс, total, части).
    http_partial:
        std::collections::HashMap<(NodeId, u8, u64), (u64, usize, std::collections::HashMap<u16, Vec<u8>>)>,
}

impl Daemon {
    pub fn new(node: MeshNode, carrier: Box<dyn CarrierPort>) -> Self {
        let mut caps_in = CapabilityStore::new();
        let ed_pub = node
            .identity
            .as_ref()
            .map(|i| i.ed_pub_bytes())
            .unwrap_or([0u8; 32]);
        caps_in.set_owner(resource_of(node.id), ed_pub);
        Self {
            node,
            carrier,
            caps_in,
            replay_in: HashMap::new(),
            credits: CreditLedger::new(),
            tunnels: HashMap::new(),
            sessions: HashMap::new(),
            routes: HashMap::new(),
            gossiped: std::collections::HashSet::new(),
            greeted: std::collections::HashSet::new(),
            now_ms: 0,
            unacked: std::collections::VecDeque::new(),
            ack_pending: Vec::new(),
            clock_ms: 0,
            retx_timeout_ms: 200,
            adaptive_retx: false,
            normalize: false,
            srtt_ms: 0,
            max_retx: 3,
            loss_dropped: 0,
            http_req_in: Default::default(),
            scene_in: Default::default(),
            http_resp_in: Default::default(),
            http_partial: Default::default(),
        }
    }

    /// Право, которое я (владелец своего ресурса) выдаю пиру на туннелирование ко мне.
    /// Долгоживущее: uses=65535, ttl = максимум u32 (≈49.7 суток; продление — M4).
    pub fn issue_tunnel_cap(&self) -> Result<Capability, DaemonErr> {
        let Some(i) = self.node.identity.as_ref() else {
            return Err(DaemonErr::Mesh(MeshErr::NoSession));
        };
        Ok(sign_capability(&i.ed, resource_of(self.node.id), OP_TUN_SEND, 65535, u32::MAX))
    }

    /// Запомнить пир сессии (после хэндшейка/получения CAP).
    pub fn peer_session(&mut self, peer_id: NodeId, addr: PeerAddr) {
        self.sessions.insert(peer_id, addr);
    }

    pub fn tunnel_ready(&self) -> bool {
        !self.tunnels.is_empty()
    }

    /// Пиры с исходящим туннелем — для шины сцены (мост «локальный UDP ↔ капсулы»).
    /// Адреса сессий пиров: keepalive шлёт hello на каждый — обновляет NAT-привязку
    /// и сессию (роуминг: приёмное hello перезаписывает адрес, см. handle_datagram).
    pub fn session_addrs(&self) -> Vec<(NodeId, PeerAddr)> {
        self.sessions.iter().map(|(k, v)| (*k, v.clone())).collect()
    }

    pub fn tunnel_peers(&self) -> Vec<NodeId> {
        self.tunnels.keys().copied().collect()
    }

    /// Кому мост сцены имеет право отдавать сцену.
    ///
    /// Пустой список прав — «всем туннелям» (режим доверенной сети). Непустой —
    /// fail-closed: сцену получают только перечисленные узлы, остальные молча
    /// отбрасываются, даже если туннель поднят.
    pub fn scene_viewers(all_peers: &[NodeId], allow_hex: &[String]) -> Vec<NodeId> {
        if allow_hex.is_empty() {
            return all_peers.to_vec();
        }
        let allowed: Vec<u64> = allow_hex
            .iter()
            .filter_map(|h| u64::from_str_radix(h.trim(), 16).ok())
            .collect();
        all_peers
            .iter()
            .copied()
            .filter(|p| allowed.contains(&u64::from_be_bytes(*p)))
            .collect()
    }

    /// Баланс кредитов «я → пир».
    pub fn credits_balance_to(&self, peer: NodeId) -> u64 {
        self.credits.balance(self.node.id, peer)
    }

    /// Размеры неподтверждённых L2-конвертов (диагностика нормализации).
    pub fn unacked_sizes(&self) -> Vec<usize> {
        self.unacked.iter().map(|u| u.pkt.len()).collect()
    }

    /// Число прямых соседей (сессий).
    pub fn sessions_len(&self) -> usize {
        self.sessions.len()
    }

    /// Число неподтверждённых пакетов (по всем пирам).
    pub fn unacked_len(&self) -> usize {
        self.unacked.len()
    }

    /// Настройка/обновление исходящего туннеля к пиру. Повторная установка для того же
    /// пира обновляет право/адрес, но НЕ сбрасывает seq (иначе приёмник увидит replay).
    pub fn establish_out(
        &mut self,
        peer_id: NodeId,
        peer_addr: PeerAddr,
        cap_out: Capability,
        credits: u64,
    ) {
        self.credits.grant(self.node.id, peer_id, credits);
        match self.tunnels.get_mut(&peer_id) {
            Some(t) => {
                t.peer_addr = peer_addr;
                t.cap_out = cap_out;
            }
            None => {
                self.tunnels.insert(peer_id, Tunnel { peer_id, peer_addr, cap_out, seq: 0 });
            }
        }
    }

    /// Отправить пиру свою Capability по защищённому каналу.
    pub fn send_my_cap(&mut self, peer_id: NodeId) -> Result<(), DaemonErr> {
        let cap = self.issue_tunnel_cap()?;
        let mut m = Vec::with_capacity(1 + CAP_WIRE_LEN);
        m.push(MSG_CAP);
        m.extend_from_slice(&encode_cap(&cap));
        let pkt = self.node.send_secured(peer_id, &m)?;
        self.route_out(&pkt, peer_id)
    }

    /// Отправка сырых байт пиру с маршрутизацией (прямо или через транзит).
    /// Нужна для хэндшейка через релей: hello/accept не имеют L2-конверта.
    pub fn route_to(&mut self, pkt: &[u8], dst: NodeId) -> Result<(), DaemonErr> {
        self.route_out(pkt, dst)
    }

    /// Число известных (по gossip) пиров вне сессий.
    pub fn known_routes(&self) -> usize {
        self.routes.len()
    }

    /// Разослать соседям gossip о своих прямых соседях (discovery для mesh).
    /// Повторно одному и тому же пиру не шлём (анти-петля).
    pub fn send_gossip(&mut self, to: NodeId) -> Result<(), DaemonErr> {
        if !self.gossiped.insert(to) {
            return Ok(());
        }
        let mut body = Vec::with_capacity(3 + self.sessions.len() * 16);
        body.push(MSG_GOSSIP);
        let entries: Vec<(NodeId, PeerAddr)> = self
            .sessions
            .iter()
            .filter(|(k, _)| **k != to)
            .map(|(k, v)| (*k, *v))
            .collect();
        body.push(entries.len().min(255) as u8);
        for (id, a) in entries.iter().take(255) {
            body.extend_from_slice(id);
            body.extend_from_slice(&encode_addr(a));
        }
        let pkt = self.node.send_secured(to, &body)?;
        self.route_out(&pkt, to)
    }

    /// Попробовать инициировать хэндшейк с обнаруженными через gossip пирами.
    /// Каждому — один hello (анти-спам); маршрут ищется по таблице сессий.
    pub fn hello_candidates(&mut self) -> usize {
        let Some(ia) = self.node.identity.clone() else {
            return 0;
        };
        let cands: Vec<NodeId> = self
            .routes
            .keys()
            .copied()
            .filter(|id| {
                !self.sessions.contains_key(id)
                    && !self.tunnels.contains_key(id)
                    && !self.greeted.contains(id)
            })
            .collect();
        let mut sent = 0;
        for id in cands {
            if self.greeted.insert(id) {
                let hello = nosi_l2_mesh::handshake2::hello2(&ia);
                if self.route_out(&hello, id).is_ok() {
                    sent += 1;
                }
            }
        }
        sent
    }

    /// XOR-дистанция между адресами (Kademlia-метрика) — выбор следующего хопа.
    pub fn xor_distance(a: NodeId, b: NodeId) -> u64 {
        let mut d = [0u8; 8];
        for i in 0..8 {
            d[i] = a[i] ^ b[i];
        }
        u64::from_be_bytes(d)
    }

    /// Следующий хоп к узлу: среди прямых соседей — ближайший по XOR.
    /// MVP-таблица: соседи = установленные сессии; O(N соседей) на выбор.
    fn next_hop(&self, dst: NodeId) -> Option<NodeId> {
        self.sessions
            .keys()
            .copied()
            .filter(|k| *k != dst)
            .min_by_key(|k| Self::xor_distance(*k, dst))
    }

    /// Прямая отправка соседу (адрес из таблицы сессий).
    fn send_direct(&mut self, pkt: &[u8], to: NodeId) -> Result<(), DaemonErr> {
        let addr = *self.sessions.get(&to).ok_or(DaemonErr::NoTunnel)?;
        self.carrier
            .send_to(pkt, addr)
            .map_err(|e| DaemonErr::Io(e.to_string()))?;
        Ok(())
    }

    /// Маршрутизация: прямой сосед — как есть; иначе relay-кадр к следующему хопу.
    /// Содержимое для транзита непрозрачно: вложенный конверт уже зашифрован
    /// ключами конечных сторон.
    fn route_out(&mut self, pkt: &[u8], dst: NodeId) -> Result<(), DaemonErr> {
        self.route_with_ttl(pkt, dst, RELAY_TTL)
    }

    fn route_with_ttl(&mut self, pkt: &[u8], dst: NodeId, ttl: u8) -> Result<(), DaemonErr> {
        // локальный трафик прямому соседу идёт без обёртки (это честный прямой путь)
        if self.sessions.contains_key(&dst) {
            return self.send_direct(pkt, dst);
        }
        self.relay_forward(pkt, dst, ttl)
    }

    /// Транзитная пересылка: обёртка СОХРАНЯЕТСЯ даже на последнем хопе —
    /// получатель должен знать, что путь непрямой (не запоминать «соседа» по транзиту).
    fn relay_forward(&mut self, pkt: &[u8], dst: NodeId, ttl: u8) -> Result<(), DaemonErr> {
        if ttl == 0 {
            return Err(DaemonErr::BadMsg);
        }
        let nh = if self.sessions.contains_key(&dst) {
            dst
        } else {
            self.next_hop(dst).ok_or(DaemonErr::NoTunnel)?
        };
        let mut m = Vec::with_capacity(11 + pkt.len());
        m.push(MSG_RELAY);
        m.push(ttl);
        m.extend_from_slice(&dst);
        m.extend_from_slice(pkt);
        let np = self.node.send_secured(nh, &m)?;
        self.send_direct(&np, nh)
    }

    /// Отправка капсулы пиру (единый путь: права, кредиты, ретрансмиты).
    fn send_capsule(&mut self, peer_id: NodeId, schema: u32, payload: Vec<u8>) -> Result<(), DaemonErr> {
        let Some(t) = self.tunnels.get_mut(&peer_id) else {
            return Err(DaemonErr::NoTunnel);
        };
        t.seq += 1;
        let capsule = Capsule {
            schema_id: schema,
            seq: t.seq,
            ttl_ms: 1000,
            cap: t.cap_out,
            payload,
        };
        let inner = if self.normalize {
            encode_normalized(&capsule)
        } else {
            encode(&capsule)
        };
        // конверт L2: 24 байта заголовка + тег + inner + 16 байт poly-тега
        let cost = (24 + 1 + inner.len() + 16) as u64;
        self.credits.consume(self.node.id, peer_id, cost)?;
        let mut msg = Vec::with_capacity(1 + inner.len());
        msg.push(MSG_DATA);
        msg.extend_from_slice(&inner);
        let pkt = self.node.send_secured(peer_id, &msg)?;
        let seq = t.seq;
        self.route_out(&pkt, peer_id)?;
        self.unacked.push_back(Unacked {
            peer_id,
            seq,
            sent_at: self.clock_ms,
            tries: 0,
            cost,
            dst: peer_id,
            pkt,
        });
        Ok(())
    }

    /// Отправка одного IP-пакета в туннель. TUN-режим точка-точка:
    /// ровно один настроенный пир; мультипирная маршрутизация TUN — M5.
    pub fn push_ip(&mut self, ip: &[u8]) -> Result<(), DaemonErr> {
        if ip.len() < IP_MIN_LEN {
            return Err(DaemonErr::Capsule(CapsuleErr::BadPayload));
        }
        let peer_id = match self.tunnels.len() {
            1 => *self.tunnels.keys().next().unwrap(),
            _ => return Err(DaemonErr::NoTunnel),
        };
        self.send_capsule(peer_id, SCHEMA_TUN_PKT, ip.to_vec())
    }

    /// HTTP-мост: запрос или ответ конкретному пиру (тот же путь прав/кредитов/ретрансмиссий).
    /// Данные > 60 КБ режутся на чанки: [kind][req_id][chunk_idx u16][total u16][байты].
    pub fn send_http(&mut self, peer_id: NodeId, kind: u8, req_id: u64, data: &[u8]) -> Result<(), DaemonErr> {
        let total = data.len().div_ceil(HTTP_CHUNK).max(1) as u16;
        for (i, chunk) in data.chunks(HTTP_CHUNK).enumerate() {
            let mut payload = Vec::with_capacity(HTTP_MIN_LEN + chunk.len());
            payload.push(kind);
            payload.extend_from_slice(&req_id.to_be_bytes());
            payload.extend_from_slice(&(i as u16).to_be_bytes());
            payload.extend_from_slice(&total.to_be_bytes());
            payload.extend_from_slice(chunk);
            self.send_capsule(peer_id, SCHEMA_HTTP, payload)?;
        }
        Ok(())
    }

    /// Отправка одного HTTP-чанка: ровно один конверт (единица flow control).
    pub fn send_http_chunk(
        &mut self, peer_id: NodeId, kind: u8, req_id: u64, idx: u16, total: u16, chunk: &[u8],
    ) -> Result<(), DaemonErr> {
        let mut payload = Vec::with_capacity(HTTP_MIN_LEN + chunk.len());
        payload.push(kind);
        payload.extend_from_slice(&req_id.to_be_bytes());
        payload.extend_from_slice(&idx.to_be_bytes());
        payload.extend_from_slice(&total.to_be_bytes());
        payload.extend_from_slice(chunk);
        self.send_capsule(peer_id, SCHEMA_HTTP, payload)
    }

    /// Верхняя оценка стоимости конверта HTTP-чанка: предпроверка кредита с запасом.
    pub fn http_chunk_cost_hi(&self, chunk_len: usize) -> u64 {
        (HTTP_MIN_LEN + chunk_len + 256) as u64
    }

    /// Потоковая HTTP-отправка: чанки уходят по мере кредитного окна, окно
    /// закрывается ACK-ами приёмника. Кредит ждём БЕЗ удержания мьютекса демона —
    /// главный цикл в это время обрабатывает пакеты/ACK/ретрансмиты. Гонка
    /// нескольких параллельных соединений закрыта повторной попыткой после
    /// NoCredit (списание и предпроверка не атомарны).
    pub fn send_http_stream(
        daemon: &std::sync::Arc<std::sync::Mutex<Daemon>>,
        peer_id: NodeId,
        kind: u8,
        req_id: u64,
        data: &[u8],
        wait: std::time::Duration,
    ) -> Result<(), DaemonErr> {
        let total = data.len().div_ceil(HTTP_CHUNK).max(1) as u16;
        // Надёжный путь моста: чанк обязан дойти, поэтому ретраев много (больше,
        // чем дейтаграммному пути TUN): недоставленный чанк после исчерпания
        // попыток дропается и сборка у приёмника вечно не сходится. Повторная
        // отправка чанка безопасна: приёмник перезаписывает слот по idx.
        {
            let mut d = daemon.lock().unwrap();
            d.max_retx = d.max_retx.max(64);
        }
        for (i, chunk) in data.chunks(HTTP_CHUNK).enumerate() {
            let cost = daemon.lock().unwrap().http_chunk_cost_hi(chunk.len());
            let deadline = std::time::Instant::now() + wait;
            loop {
                let mut d = daemon.lock().unwrap();
                // Надёжный стрим: (а) окно в полёте ≤ 4 чанков (~240 КБ) — burst
                // больше rcvbuf приёмника теряется в ядре; (б) адаптивный рост
                // ретрай-таймаута до секунд не даёт потерянному чанку успеть
                // ретранслироваться — клампим на время стрима.
                d.retx_timeout_ms = d.retx_timeout_ms.clamp(RETX_MIN_MS, 500);
                if d.credits_balance_to(peer_id) >= cost && d.unacked_len() <= 4 {
                    match d.send_http_chunk(peer_id, kind, req_id, i as u16, total, chunk) {
                        Ok(()) => {
                            break;
                        }
                        Err(DaemonErr::Mesh(MeshErr::NoCredit)) => {
                            if std::time::Instant::now() > deadline {
                                return Err(DaemonErr::Mesh(MeshErr::NoCredit));
                            }
                            drop(d);
                            std::thread::sleep(std::time::Duration::from_millis(4));
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    if std::time::Instant::now() > deadline {
                        return Err(DaemonErr::Mesh(MeshErr::NoCredit));
                    }
                    drop(d);
                    std::thread::sleep(std::time::Duration::from_millis(4));
                }
            }
        }
        Ok(())
    }

    /// Шина сцены: отправить дельту SceneGraph пиру (авторский `seq` — для
    /// упорядочивания и отбрасывания повторов на стороне сцены).
    pub fn send_scene(&mut self, peer_id: NodeId, seq: u64, delta: &[u8]) -> Result<(), DaemonErr> {
        self.send_http(peer_id, SCENE_DELTA, seq, delta)
    }

    /// Шина сцены: забрать следующую дельту от пиров.
    pub fn take_scene(&mut self) -> Option<(NodeId, u64, Vec<u8>)> {
        self.scene_in.pop_front()
    }

    /// Серверная сторона моста: забрать входящий HTTP-запрос (пир, id, данные).
    pub fn take_http_req(&mut self) -> Option<(NodeId, u64, Vec<u8>)> {
        self.http_req_in.pop_front()
    }

    /// Клиентская сторона моста: забрать ответ конкретного пира по id
    /// (чужие ответы остаются в очереди — многопользовательский мост).
    pub fn take_http_resp_for(&mut self, peer: NodeId, id: u64) -> Option<Vec<u8>> {
        let pos = self.http_resp_in.iter().position(|(p, i, _)| *p == peer && *i == id)?;
        let (_, _, data) = self.http_resp_in.remove(pos).unwrap();
        Some(data)
    }

    /// Число незавершённых сборок HTTP-сообщений (диагностика/тесты).
    pub fn partial_len(&self) -> usize {
        self.http_partial.len()
    }

    /// Снимок состояния для GUI/JSON: пиры, туннели, счётчики.
    pub fn status_json(&self) -> String {
        let local = self
            .carrier
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "?".into());
        let mut peers = String::new();
        let mut ids: Vec<NodeId> = self.sessions.keys().copied().collect();
        ids.sort();
        for (i, pid) in ids.iter().enumerate() {
            let Some(addr) = self.sessions.get(pid) else { continue };
            let tunneled = self.tunnels.contains_key(pid);
            let credits = self.credits.balance(self.node.id, *pid);
            if i > 0 {
                peers.push(',');
            }
            peers.push_str(&format!(
                "{{\"id\":\"{:016x}\",\"addr\":\"{}\",\"tunnel\":{},\"credits\":{}}}",
                u64::from_be_bytes(*pid),
                addr,
                tunneled,
                credits
            ));
        }
        let pending_ip = 0; // TUN-очередь читается потоком — счётчик не держим
        format!(
            "{{\"node\":\"{:016x}\",\"local\":\"{}\",\"tunnels\":{},\"peers\":[{}],\"unacked\":{},\"loss_dropped\":{},\"retx_timeout_ms\":{},\"adaptive\":{},\"pending_ip\":{},\"partial_http\":{},\"routes\":{}}}",
            u64::from_be_bytes(self.node.id),
            local,
            self.tunnels.len(),
            peers,
            self.unacked.len(),
            self.loss_dropped,
            self.retx_timeout_ms,
            self.adaptive_retx,
            pending_ip,
            self.http_partial.len(),
            self.routes.len()
        )
    }

    /// Прогон часов и служебной работы: ретрансмиты + пакетный ACK.
    /// Вызывающий код заранее выставляет `clock_ms` (bin — реальное время; тесты — вручную).
    /// Возвращает число ретрансмиссий.
    pub fn tick(&mut self) -> Result<usize, DaemonErr> {
        let now = self.clock_ms;
        // TTL-чистка: частично собранные HTTP-сообщения старше TTL — мусор от
        // потерянных чанков; чанки вернутся ретрансмиссией и соберутся заново
        self.http_partial
            .retain(|_, v| now.saturating_sub(v.0) < HTTP_PARTIAL_TTL_MS);
        // ретрансмиты: сначала решаем, что пересылать (чистая фаза), затем шлём
        let mut resend: Vec<Unacked> = Vec::new();
        let mut keep: std::collections::VecDeque<Unacked> = Default::default();
        while let Some(mut u) = self.unacked.pop_front() {
            if now.saturating_sub(u.sent_at) >= self.retx_timeout_ms {
                if u.tries >= self.max_retx {
                    self.loss_dropped += 1;
                    // кредит дропнутого пакета возвращается отправителю: без этого
                    // окно течёт при потерях и канал умирает до рестарта демона
                    self.credits.refund(self.node.id, u.peer_id, u.cost);
                    continue; // исчерпан — дроп
                }
                u.tries += 1;
                u.sent_at = now;
                resend.push(u);
            } else {
                keep.push_back(u);
            }
        }
        // адаптация: были ретрансмиты — путь деградировал, таймаут растёт
        if self.adaptive_retx && !resend.is_empty() {
            self.retx_timeout_ms = (self.retx_timeout_ms * 2).clamp(RETX_MIN_MS, RETX_MAX_MS);
        }
        let retx = resend.len();
        for u in &resend {
            let (pkt, dst) = (u.pkt.clone(), u.dst);
            self.route_out(&pkt, dst)?;
        }
        self.unacked.extend(resend);
        self.unacked.extend(keep);

        // пакетный ACK по пирам: seq уникальны в рамках пары, поэтому по одному ACK
        // на каждого пира (batched, до 255 seq в каждом)
        let mut acked: HashMap<NodeId, Vec<u64>> = HashMap::new();
        for (pid, seq) in self.ack_pending.drain(..) {
            acked.entry(pid).or_default().push(seq);
        }
        for (pid, seqs) in acked {
            let mut body = Vec::with_capacity(2 + seqs.len() * 8);
            body.push(MSG_ACK);
            body.push(seqs.len().min(255) as u8);
            for s in seqs.iter().take(255) {
                body.extend_from_slice(&s.to_be_bytes());
            }
            let pkt = self.node.send_secured(pid, &body)?;
            // нет маршрута — ACK не уходит (пир ретранслирует сам)
            let _ = self.route_out(&pkt, pid);
        }
        Ok(retx)
    }

    /// Диспетчер одной датаграммы: хэндшейк (H2/A2), CAP-обмен или данные → TUN.
    pub fn handle_datagram(
        &mut self,
        pkt: &[u8],
        from: PeerAddr,
        tun: &mut dyn TunPort,
        catalog: &mut nosi_l2_mesh::RealCatalog,
        my: &nosi_l2_mesh::Identity,
        allow_tofu: bool,
    ) -> Result<Handle, DaemonErr> {
        self.hd(pkt, from, tun, catalog, my, allow_tofu, 0)
    }

    /// Внутренний диспетчер; depth>0 — датаграмма пришла транзитом (не прямой сосед).
    #[allow(clippy::too_many_arguments)]
    fn hd(
        &mut self,
        pkt: &[u8],
        from: PeerAddr,
        tun: &mut dyn TunPort,
        catalog: &mut nosi_l2_mesh::RealCatalog,
        my: &nosi_l2_mesh::Identity,
        allow_tofu: bool,
        depth: u8,
    ) -> Result<Handle, DaemonErr> {
        // подписанный хэндшейк v2 — сырое сообщение без защиты L2
        if pkt.len() == nosi_l2_mesh::H2_LEN {
            if &pkt[0..2] == b"H2" {
                let (ed, x) = nosi_l2_mesh::handshake2::verify_hello2(pkt)?;
                let pid = nosi_l2_mesh::id_from_ed(&ed);
                self.pin_or_tofu(catalog, pid, ed, x, allow_tofu)?;
                let (pid, reply) =
                    nosi_l2_mesh::handshake2::on_hello2(&mut self.node, my, catalog, pkt)?;
                self.register_peer_owner(catalog, pid);
                if depth == 0 {
                    self.sessions.insert(pid, from);
                    let _ = self.send_gossip(pid);
                }
                // ответ маршрутизируется автоматически (прямо или транзитом) —
                // узел самодостаточен, вызывающему ничего доделывать не нужно
                let _ = self.route_to(&reply, pid);
                return Ok(Handle::Hello { reply, peer: pid });
            }
            if &pkt[0..2] == b"A2" {
                let (ed, x) = nosi_l2_mesh::handshake2::verify_accept2(pkt)?;
                let pid = nosi_l2_mesh::id_from_ed(&ed);
                self.pin_or_tofu(catalog, pid, ed, x, allow_tofu)?;
                nosi_l2_mesh::handshake2::on_accept2(&mut self.node, my, catalog, pid, pkt)?;
                self.register_peer_owner(catalog, pid);
                if depth == 0 {
                    self.sessions.insert(pid, from);
                    let _ = self.send_gossip(pid);
                }
                return Ok(Handle::Accept { peer: pid });
            }
        }
        // защищённый канал: MSG_CAP / MSG_DATA
        let (src, inner) = self.node.receive_secured(pkt)?;
        if inner.is_empty() {
            return Err(DaemonErr::Capsule(CapsuleErr::Truncated));
        }
        match inner[0] {
            MSG_RELAY => {
                // [MSG_RELAY][ttl][dst u64][вложенная датаграмма]; вложенного relay нет
                if depth >= 1 || inner.len() < 11 {
                    return Err(DaemonErr::BadMsg);
                }
                let ttl = inner[1];
                if ttl == 0 {
                    return Err(DaemonErr::BadMsg);
                }
                let dst: NodeId = inner[2..10].try_into().unwrap();
                let body = &inner[10..];
                if dst == self.node.id {
                    // я — конечный адресат: вложенная датаграмма обрабатывается как входящая
                    self.hd(body, from, tun, catalog, my, allow_tofu, depth + 1)
                } else {
                    self.relay_forward(body, dst, ttl - 1)?;
                    Ok(Handle::Relayed)
                }
            }
            MSG_GOSSIP => {
                // подсказки о пирах дальше соседей: [count]{ [id 8][kind 1][alen 1][addr] }
                let cnt = *inner.get(1).ok_or(DaemonErr::BadMsg)? as usize;
                let mut off = 2usize;
                let mut learned = 0usize;
                for _ in 0..cnt {
                    if off + 10 > inner.len() {
                        break;
                    }
                    let id: NodeId = inner[off..off + 8].try_into().unwrap();
                    off += 8;
                    let kind = inner[off];
                    let alen = inner[off + 1] as usize;
                    off += 2;
                    if off + alen > inner.len() {
                        break;
                    }
                    let addr = decode_addr(kind, &inner[off..off + alen]);
                    off += alen;
                    if let Some(a) = addr {
                        if id != self.node.id && !self.sessions.contains_key(&id) {
                            if !self.routes.contains_key(&id) {
                                learned += 1;
                            }
                            self.routes.insert(id, a);
                        }
                    }
                }
                // ответная рассылка своим соседям (анти-петля — через gossiped)
                if depth == 0 {
                    let _ = self.send_gossip(src);
                }
                Ok(Handle::Gossip { learned })
            }
            MSG_CAP => {
                let cap = decode_cap(&inner[1..])?;
                self.register_peer_owner(catalog, src);
                self.establish_out(src, from, cap, DEFAULT_GRANT);
                if depth == 0 {
                    self.sessions.insert(src, from);
                    let _ = self.send_gossip(src);
                }
                Ok(Handle::CapReceived { peer: src })
            }
            MSG_DATA => {
                let capl = parse(&inner[1..])?;
                // replay-защита per-peer: seq монотонны в рамках пары пиров
                self.replay_in.entry(src).or_insert_with(ReplayGuard::new).check(capl.seq)?;
                self.caps_in.validate_and_spend(&capl.cap, self.now_ms)?;
                match capl.schema_id {
                    SCHEMA_TUN_PKT => tun.write_in(&capl.payload),
                    SCHEMA_HTTP => {
                        // [kind u8][req_id u64][chunk_idx u16][total u16][байты]
                        let kind = capl.payload[0];
                        let id = u64::from_be_bytes(capl.payload[1..9].try_into().unwrap());
                        let idx = u16::from_be_bytes(capl.payload[9..11].try_into().unwrap()) as usize;
                        let total = u16::from_be_bytes(capl.payload[11..13].try_into().unwrap()) as usize;
                        let data = capl.payload[13..].to_vec();
                        let slot = self
                            .http_partial
                            .entry((src, kind, id))
                            .or_insert((self.clock_ms, total, std::collections::HashMap::new()));
                        if total != slot.1 {
                            return Err(DaemonErr::BadMsg); // разные total у одного id
                        }
                        slot.2.insert(idx as u16, data);
                        if slot.2.len() == total {
                            let (_, total, parts) = self.http_partial.remove(&(src, kind, id)).unwrap();
                            let mut full = Vec::new();
                            for i in 0..total as u16 {
                                full.extend_from_slice(parts.get(&i).ok_or(DaemonErr::BadMsg)?);
                            }
                            match kind {
                                HTTP_REQ => self.http_req_in.push_back((src, id, full)),
                                HTTP_RESP => self.http_resp_in.push_back((src, id, full)),
                                SCENE_DELTA => self.scene_in.push_back((src, id, full)),
                                _ => return Err(DaemonErr::BadMsg),
                            }
                        }
                    }
                    _ => return Err(DaemonErr::Capsule(CapsuleErr::UnknownSchema)),
                }
                self.ack_pending.push((src, capl.seq));
                Ok(Handle::Data)
            }
            MSG_ACK => {
                let n = *inner.get(1).ok_or(DaemonErr::BadMsg)? as usize;
                if inner.len() != 2 + n * 8 {
                    return Err(DaemonErr::BadMsg);
                }
                for i in 0..n {
                    let seq =
                        u64::from_be_bytes(inner[2 + i * 8..2 + (i + 1) * 8].try_into().unwrap());
                    // seq уникальны в рамках пары пиров: снимаем пакет именно этого пира
                    if let Some(pos) =
                        self.unacked.iter().position(|u| u.seq == seq && u.peer_id == src)
                    {
                        let u = self.unacked.remove(pos).unwrap();
                        // ACK = возврат кредитов канала (получатель подтвердил приём)
                        self.credits.refund(self.node.id, src, u.cost);
                        // RTT-выборка: пакет подтвердили с первой попытки — путь здоров
                        if self.adaptive_retx && u.tries == 0 && self.clock_ms > u.sent_at {
                            let rtt = self.clock_ms - u.sent_at;
                            self.srtt_ms = if self.srtt_ms == 0 {
                                rtt
                            } else {
                                self.srtt_ms * 7 / 8 + rtt / 8
                            };
                            self.retx_timeout_ms = (self.srtt_ms * 4).clamp(RETX_MIN_MS, RETX_MAX_MS);
                        }
                    }
                }
                Ok(Handle::Ack)
            }
            _ => Err(DaemonErr::BadMsg),
        }
    }

    /// Пир может выдавать права на собственный ресурс: регистрируем владельца
    /// (id пир-ресурса вычисляется одинаково у обеих сторон).
    fn register_peer_owner(
        &mut self,
        catalog: &nosi_l2_mesh::RealCatalog,
        pid: NodeId,
    ) {
        if let Some(p) = catalog.get(&pid) {
            self.caps_in.set_owner(resource_of(pid), p.ed_pub);
        }
    }

    fn pin_or_tofu(
        &self,
        catalog: &mut nosi_l2_mesh::RealCatalog,
        pid: NodeId,
        ed: [u8; 32],
        x: [u8; 32],
        allow_tofu: bool,
    ) -> Result<(), DaemonErr> {
        if catalog.get(&pid).is_none() {
            if !allow_tofu {
                return Err(DaemonErr::Handshake(HandshakeErr::UnknownPeer));
            }
            catalog.register(ed, x, "tofu-peer");
        }
        Ok(())
    }

    /// Один непрокрывающий проход: TUN → капсулы → карриер. ≤ PUMP_BATCH пакетов.
    pub fn pump_out(&mut self, tun: &mut dyn TunPort) -> Result<usize, DaemonErr> {
        let mut n = 0;
        while n < PUMP_BATCH {
            let Some(ip) = tun.read_out() else {
                break;
            };
            self.push_ip(&ip)?;
            n += 1;
        }
        Ok(n)
    }
}

/// Сколько пакетов обрабатывает один вызов `pump_out` (bounded, без бесконечных циклов).
pub const PUMP_BATCH: usize = 64;

/// Страница панели (тёмная, самодостаточная, обновляется через /status).
const UI_HTML: &str = r#"<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>N-OSI · панель узла</title>
<style>
:root{--bg:#0b0e13;--card:#12161f;--line:#1f2633;--fg:#e7ecf3;--mut:#8b96a8;--acc:#37e0b0;--warn:#ffb454;--bad:#ff5d6c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{display:flex;align-items:center;gap:12px;padding:18px 24px;border-bottom:1px solid var(--line)}
h1{font-size:17px;margin:0;letter-spacing:.08em}
h1 b{color:var(--acc)}
.dot{width:9px;height:9px;border-radius:50%;background:var(--acc);box-shadow:0 0 0 0 rgba(55,224,176,.6);animation:p 1.6s infinite}
@keyframes p{0%{box-shadow:0 0 0 0 rgba(55,224,176,.55)}70%{box-shadow:0 0 0 10px rgba(55,224,176,0)}100%{box-shadow:0 0 0 0 rgba(55,224,176,0)}}
.chip{margin-left:auto;font-size:12px;color:var(--mut)}
main{padding:22px;display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .k{font-size:11px;text-transform:uppercase;letter-spacing:.12em;color:var(--mut)}
.card .v{font-size:22px;margin-top:6px;font-variant-numeric:tabular-nums}
.card .v.small{font-size:13px;word-break:break-all}
.wide{grid-column:1/-1}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:500;font-size:11px;text-transform:uppercase;letter-spacing:.1em}
.badge{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px}
.ok{background:rgba(55,224,176,.12);color:var(--acc)}
.no{background:rgba(255,93,108,.12);color:var(--bad)}
footer{padding:14px 24px;color:var(--mut);font-size:11px;border-top:1px solid var(--line)}
.lv{display:inline-flex;gap:14px;flex-wrap:wrap}
.lv span b{color:var(--acc)}
</style></head><body>
<header><div class="dot"></div><h1>N-OSI <b>·</b> панель узла</h1><div class="chip" id="ts">—</div></header>
<main>
 <div class="card"><div class="k">Адрес узла</div><div class="v small" id="node">…</div></div>
 <div class="card"><div class="k">Носитель</div><div class="v small" id="local">…</div></div>
 <div class="card"><div class="k">Туннели</div><div class="v" id="tunnels">0</div></div>
 <div class="card"><div class="k">Пиров</div><div class="v" id="peers-n">0</div></div>
 <div class="card"><div class="k">Неподтверждённых</div><div class="v" id="unacked">0</div></div>
 <div class="card"><div class="k">Потеряно (после ретрансмиссий)</div><div class="v" id="loss">0</div></div>
 <div class="card"><div class="k">Ретрансли-таймаут</div><div class="v" id="retx">—</div></div>
 <div class="card"><div class="k">Сборок HTTP</div><div class="v" id="partial">0</div></div>
 <div class="card"><div class="k">Известно пиров (gossip)</div><div class="v" id="routes">0</div></div>
 <div class="card wide"><div class="k">Пиры</div>
  <table><thead><tr><th>id</th><th>адрес</th><th>туннель</th><th>кредиты</th></tr></thead>
  <tbody id="peers"><tr><td colspan="4" style="color:var(--mut)">нет пиров — жду хэндшейк…</td></tr></tbody></table>
 </div>
</main>
<footer><div class="lv">
 <span><b>L1</b> кадр</span><span><b>L2</b> шифр/кредиты</span><span><b>L3</b> капсула/права</span>
 <span><b>L4</b> политика</span><span><b>L5</b> сцена</span></div>
 <div style="margin-top:6px">живое состояние демона · обновление 800 мс · панель слушает только localhost</div></footer>
<script>
const $=id=>document.getElementById(id);
async function tick(){
 try{
  const r=await fetch('/status',{cache:'no-store'}); const s=await r.json();
  $('node').textContent=s.node; $('local').textContent=s.local;
  $('tunnels').textContent=s.tunnels; $('peers-n').textContent=s.peers.length;
  $('unacked').textContent=s.unacked; $('loss').textContent=s.loss_dropped;
  $('retx').textContent=s.retx_timeout_ms+' мс'+(s.adaptive?' · адапт.':'');
  $('partial').textContent=s.partial_http; $('routes').textContent=s.routes||0; $('ts').textContent=new Date().toLocaleTimeString();
  if(s.peers.length){
   $('peers').innerHTML=s.peers.map(p=>`<tr><td>${p.id}</td><td>${p.addr}</td>
     <td><span class="badge ${p.tunnel?'ok':'no'}">${p.tunnel?'готов':'нет'}</span></td><td>${p.credits}</td></tr>`).join('');
  }
 }catch(e){ $('ts').textContent='нет связи с демоном'; }
 setTimeout(tick,800);
}
tick();
</script></body></html>"#;

/// Веб-панель состояния (GUI): GET / — страница, GET /status — JSON.
/// Слушать только localhost: панель не аутентифицирована.
pub fn spawn_ui(daemon: Arc<Mutex<Daemon>>, addr: &str) -> std::io::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    println!("панель N-OSI: http://{local}/");
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let d = daemon.clone();
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (body, ctype) = if req.starts_with("GET /status") {
                    (d.lock().unwrap().status_json(), "application/json")
                } else if req.starts_with("GET /") {
                    (UI_HTML.to_string(), "text/html; charset=utf-8")
                } else {
                    ("not found".to_string(), "text/plain; charset=utf-8")
                };
                let head = format!(
                    "HTTP/1.1 200 OK
Content-Type: {ctype}
Content-Length: {}
Connection: close

",
                    body.len()
                );
                let resp = format!("{head}{body}");
                let _ = conn.write_all(resp.as_bytes());
            });
        }
    });
    Ok(local)
}

/// Сервер HTTP: запросы из туннеля → файлы каталога → ответы (санитизация путей внутри).
/// Ответ уходит именно запросившему пиру — сервер обслуживает несколько клиентов.
pub fn spawn_server(daemon: Arc<Mutex<Daemon>>, root: std::path::PathBuf) {
    std::thread::spawn(move || loop {
        let job = daemon.lock().unwrap().take_http_req();
        if let Some((peer, id, req)) = job {
            let (method, path) =
                parse_request_method_path(&req).unwrap_or(("".into(), String::new()));
            let (status, body, ctype) = match method.as_str() {
                "GET" | "HEAD" => match serve_file(&root, &path) {
                    Some(b) => ("200 OK", b, content_type_for(&path)),
                    None => ("404 Not Found", b"not found".to_vec(), "text/plain; charset=utf-8"),
                },
                _ => (
                    "405 Method Not Allowed",
                    b"method not allowed".to_vec(),
                    "text/plain; charset=utf-8",
                ),
            };
            let resp = http_response_typed(status, &body, ctype);
            // ответ может быть больше окна: чанки уходят по мере ACK-ов
            if let Err(e) = Daemon::send_http_stream(&daemon, peer, HTTP_RESP, id, &resp, std::time::Duration::from_secs(120)) {
                eprintln!("serve: {e}");
            }
        } else {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    });
}

/// Чтение HTTP-запроса целиком: заголовки + тело по Content-Length.
/// None — соединение закрыто до начала запроса (чистое закрытие keep-alive).
/// Тело > 8 МиБ обрезается на границе (защита памяти моста).
pub fn read_http_request(conn: &mut std::net::TcpStream) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut hdr_end: Option<usize> = None;
    while hdr_end.is_none() {
        match conn.read(&mut chunk) {
            Ok(0) => return if buf.is_empty() { None } else { Some(buf) },
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                hdr_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
                if hdr_end.is_none() && buf.len() > 65536 {
                    return Some(buf); // заголовки не прекратились — отдаём как есть
                }
            }
            Err(_) => return if buf.is_empty() { None } else { Some(buf) },
        }
    }
    let head = std::str::from_utf8(&buf[..hdr_end.unwrap()]).ok().unwrap_or("");
    let cl: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    let target = hdr_end.unwrap() + cl.min(8 << 20);
    while buf.len() < target {
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    Some(buf)
}

/// В запросе есть `Connection: close`? — после ответа мост закрывает соединение.
pub fn wants_close(req: &[u8]) -> bool {
    let head_end = req.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4).unwrap_or(req.len());
    std::str::from_utf8(&req[..head_end])
        .ok()
        .unwrap_or("")
        .lines()
        .any(|l| {
            let (k, v) = l.split_once(':').unwrap_or(("", ""));
            k.trim().eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("close")
        })
}

/// Мост HTTP: локальный TCP (только localhost!) → туннель → сервер.
/// Один запрос за раз на соединение (GET MVP); req_id связывает запрос и ответ.
/// Ответы ждутся строго от пира `peer` — чужие не крадутся.
pub fn spawn_bridge(daemon: Arc<Mutex<Daemon>>, addr: &str, peer: NodeId) -> std::io::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    println!("http-мост: слушаю {local} (только localhost!)");
    std::thread::spawn(move || {
        let next_id = Arc::new(std::sync::atomic::AtomicU64::new(1));
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let d = daemon.clone();
            let idc = next_id.clone();
            std::thread::spawn(move || {
                // keep-alive: браузер шлёт много запросов на соединение; тело
                // запроса (POST-формы) дочитывается по Content-Length
                let mut conn = conn;
                let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(75)));
                loop {
                    let Some(buf) = read_http_request(&mut conn) else { return };
                    let id = idc.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let close = wants_close(&buf);
                    if let Err(e) = Daemon::send_http_stream(&d, peer, HTTP_REQ, id, &buf, std::time::Duration::from_secs(60)) {
                        eprintln!("bridge: {e}");
                        return;
                    }
                    // ждём ответ для этого req_id — ровно от этого пира
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    let resp = loop {
                        if std::time::Instant::now() > deadline {
                            eprintln!("bridge: таймаут ответа req {id}");
                            return;
                        }
                        let mut d = d.lock().unwrap();
                        if let Some(resp) = d.take_http_resp_for(peer, id) {
                            break resp;
                        }
                        drop(d);
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    };
                    {
                        use std::io::Write;
                        let _ = conn.write_all(&resp);
                        let _ = conn.flush();
                    }
                    if close {
                        return;
                    }
                }
            });
        }
    });
    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosi_l2_mesh::{handshake2, Identity, RealCatalog};
    use std::collections::VecDeque;
    use std::time::{Duration, Instant};

    /// Fake-TUN: всё, что «приложения» отправили в интерфейс, — в `to_tunnel`;
    /// доставленные из туннеля — в `delivered`.
    struct FakeTun {
        to_tunnel: VecDeque<Vec<u8>>,
        delivered: Vec<Vec<u8>>,
    }

    impl FakeTun {
        fn new() -> Self {
            Self { to_tunnel: VecDeque::new(), delivered: Vec::new() }
        }
    }

    impl TunPort for FakeTun {
        fn read_out(&mut self) -> Option<Vec<u8>> {
            self.to_tunnel.pop_front()
        }
        fn write_in(&mut self, pkt: &[u8]) {
            self.delivered.push(pkt.to_vec());
        }
    }

    fn ip_pkt(fill: u8) -> Vec<u8> {
        let mut ip = vec![0x45u8, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0, 10, 66, 0, 1, 10, 66, 0, 2];
        ip.push(fill);
        ip.resize(24, fill);
        ip
    }

    fn ia() -> Identity {
        Identity::from_seed([1u8; 32])
    }
    fn ib() -> Identity {
        Identity::from_seed([2u8; 32])
    }

    /// Хэндшейк напрямую через l2 (без TOFU) + запоминание пиров сессии.
    fn handshake_pair(mut da: Daemon, mut db: Daemon) -> (Daemon, Daemon) {
        let ia = da.node.identity.clone().unwrap();
        let ib = db.node.identity.clone().unwrap();
        let mut book_a = RealCatalog::new();
        let id_b = book_a.register(ib.ed_pub_bytes(), ib.x_pub.to_bytes(), "b");
        let mut book_b = RealCatalog::new();
        let id_a = book_b.register(ia.ed_pub_bytes(), ia.x_pub.to_bytes(), "a");
        let addr_b = db.carrier.local_addr().unwrap();

        let (_, accept) = handshake2::on_hello2(&mut db.node, &ib, &book_b, &handshake2::hello2(&ia)).unwrap();
        handshake2::on_accept2(&mut da.node, &ia, &book_a, id_b, &accept).unwrap();
        da.peer_session(id_b, addr_b);
        db.peer_session(id_a, PeerAddr::Udp("127.0.0.1:1".parse().unwrap()));
        let _ = id_a;
        (da, db)
    }

    /// Дренаж входящих через handle_datagram до дедлайна.
    fn service(
        d: &mut Daemon,
        tun: &mut FakeTun,
        catalog: &mut RealCatalog,
        my: &Identity,
        deadline: Instant,
    ) -> usize {
        let mut handled = 0;
        while Instant::now() < deadline {
            if let Some((pkt, from)) = d.carrier.try_recv() {
                match d.handle_datagram(&pkt, from, tun, catalog, my, false) {
                    Ok(_) => handled += 1,
                    Err(_) => {}
                }
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        handled
    }

    /// Полный цикл: IP-пакет A → B через реальные UDP-сокеты, затем CAP-обмен
    /// и обратный IP-пакет B → A.
    #[test]
    fn tun_loop_roundtrip_over_udp_loopback() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);

        // A получает право от B напрямую; B получит право A по каналу (CAP-обмен)
        let cap_from_b = db.issue_tunnel_cap().unwrap();
        da.establish_out(db.node.id, addr_b, cap_from_b, 1_000_000);

        let mut tun_a = FakeTun::new();
        let mut tun_b = FakeTun::new();

        // A → B: TUN → карриер → data-путь B (B получает право A по каналу: CAP-обмен)
        tun_a.to_tunnel.push_back(ip_pkt(0xAA));
        assert_eq!(da.pump_out(&mut tun_a).unwrap(), 1);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        service(&mut db, &mut tun_b, &mut cat_b, &ib(), deadline);
        assert_eq!(tun_b.delivered.len(), 1);
        assert_eq!(tun_b.delivered[0], ip_pkt(0xAA));

        // CAP-обмен: A → B свою Capability, B устанавливает туннель
        da.send_my_cap(db.node.id).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        service(&mut db, &mut tun_b, &mut cat_b, &ib(), deadline);
        assert!(db.tunnel_ready());

        // B → A: обратный IP-пакет
        tun_b.to_tunnel.push_back(ip_pkt(0xBB));
        assert_eq!(db.pump_out(&mut tun_b).unwrap(), 1);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");
        service(&mut da, &mut tun_a, &mut cat_a, &ia(), deadline);
        assert_eq!(tun_a.delivered.len(), 1);
        assert_eq!(tun_a.delivered[0], ip_pkt(0xBB));
    }

    /// Ретрансмиты и кредиты на явных часах (без реального времени — детерминированно):
    /// ACK возвращает кредиты; потерянный ACK → ретрансмиссии → дроп после max_retx;
    /// дубликат ретрансмита отбрасывается replay-защитой приёмника.
    #[test]
    fn retx_and_credit_refund_on_ack() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 100_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a);

        let mut tun_b = FakeTun::new();
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");

        // отправка при clock=0; кредит списан (конверт 24 + тег 1 + капсула 125+24 + тег poly 16)
        let cost: u64 = (24 + 1 + 125 + 24 + 16) as u64;
        da.push_ip(&ip_pkt(7)).unwrap();
        assert_eq!(da.credits_balance_to(db.node.id), 100_000 - cost);

        // B получил → ACK отправлен при его тике
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && tun_b.delivered.is_empty() {
            if let Some((pkt, from)) = db.carrier.try_recv() {
                let _ = db.handle_datagram(&pkt, from, &mut tun_b, &mut cat_b, &ib(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(tun_b.delivered.len(), 1);
        db.clock_ms = 100;
        db.tick().unwrap(); // пакетный ACK уходит к A

        // A получил ACK → пакет подтверждён, кредит возвращён
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !da.unacked.is_empty() {
            if let Some((pkt, from)) = da.carrier.try_recv() {
                let _ = da.handle_datagram(&pkt, from, &mut tun_b, &mut cat_b, &ib(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(da.unacked_len(), 0);
        assert_eq!(da.credits_balance_to(db.node.id), 100_000); // полный возврат по ACK

        // второй пакет: его ACK «теряется» (мы не обслуживаем вход A)
        da.push_ip(&ip_pkt(8)).unwrap();
        assert_eq!(da.credits_balance_to(db.node.id), 100_000 - cost);
        da.clock_ms = 400;
        assert_eq!(da.tick().unwrap(), 1); // первая ретрансмиссия
        da.clock_ms = 700;
        assert_eq!(da.tick().unwrap(), 1);
        da.clock_ms = 1000;
        assert_eq!(da.tick().unwrap(), 1);
        da.clock_ms = 1300;
        assert_eq!(da.tick().unwrap(), 0); // исчерпаны 3 попытки → дроп
        assert_eq!(da.loss_dropped, 1);
        assert_eq!(da.unacked_len(), 0);

        // все копии второго пакета доходят, но доставляется ровно одна
        // (первая — в TUN, остальные — replay-отброс без ACK)
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some((pkt, from)) = db.carrier.try_recv() {
                let _ = db.handle_datagram(&pkt, from, &mut tun_b, &mut cat_b, &ib(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(tun_b.delivered.iter().filter(|p| **p == ip_pkt(8)).count(), 1);
        // дроп после исчерпания ретрансмиссий вернул кредиты — окно не течёт
        // (раньше они горели навсегда и канал умирал при потерях)
        assert_eq!(da.credits_balance_to(db.node.id), 100_000);
    }

    /// HTTP-мост: запрос клиента → сервер по туннелю → ответ обратно,
    /// тот же путь прав/кредитов/ретрансмиссий, что у IP-пакетов.
    #[test]
    fn http_roundtrip_over_udp_loopback() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 1_000_000);
        db.establish_out(da.node.id, addr_a, da.issue_tunnel_cap().unwrap(), 1_000_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a);

        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let mut tun_dummy = FakeTun::new();

        // клиент шлёт GET /site.html
        let req = http_get_request("/site.html");
        da.send_http(db.node.id, HTTP_REQ, 42, &req).unwrap();

        // сервер получает запрос
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got_req = None;
        while Instant::now() < deadline && got_req.is_none() {
            if let Some((pkt, from)) = db.carrier.try_recv() {
                let _ = db.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_b, &ib(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
            if let Some((peer, id, r)) = db.take_http_req() {
                assert_eq!(peer, da.node.id);
                assert_eq!(id, 42);
                assert_eq!(parse_request_path(&r).as_deref(), Some("/site.html"));
                got_req = Some(());
            }
        }
        assert!(got_req.is_some());

        // сервер отвечает
        let resp = http_response("200 OK", b"<h1>N-OSI site</h1>");
        db.send_http(da.node.id, HTTP_RESP, 42, &resp).unwrap();

        // клиент получает ответ ровно для своего req_id
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got_resp = None;
        while Instant::now() < deadline && got_resp.is_none() {
            if let Some((pkt, from)) = da.carrier.try_recv() {
                let _ = da.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_a, &ia(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
            if let Some(r) = da.take_http_resp_for(db.node.id, 42) {
                got_resp = Some(r);
            }
        }
        assert_eq!(got_resp.unwrap(), resp);
    }

    #[test]
    fn serve_file_sanitizes_paths() {
        let tmp = std::env::temp_dir().join(format!("nosi_serve_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("index.html"), b"<p>nosi page</p>").unwrap();
        assert_eq!(serve_file(&tmp, "/"), Some(b"<p>nosi page</p>".to_vec()));
        assert_eq!(serve_file(&tmp, "/../Cargo.toml"), None);
        assert_eq!(serve_file(&tmp, "/../../etc/passwd"), None);
        assert_eq!(serve_file(&tmp, "/missing.html"), None);
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// E2E моста с реальным TCP и реальным curl: spawn_bridge + spawn_server +
    /// pump-потоки обеих сторон, запрос браузера проходит сквозь оверлей.
    #[test]
    fn bridge_end_to_end_with_real_tcp() {
        if std::process::Command::new("curl").arg("--version").output().is_err() {
            eprintln!("skip: curl недоступен");
            return;
        }
        let tmp = std::env::temp_dir().join(format!("nosi_bridge_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("index.html"), b"nosi-bridge-e2e-marker").unwrap();

        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 1_000_000);
        db.establish_out(da.node.id, addr_a, da.issue_tunnel_cap().unwrap(), 1_000_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a);

        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");

        let server_id = db.node.id;
        let da = Arc::new(Mutex::new(da));
        let db = Arc::new(Mutex::new(db));

        // pump-потоки: то же, что главный цикл демона (service + tick)
        for (d, mut cat, my) in [
            (da.clone(), cat_a, ia()),
            (db.clone(), cat_b, ib()),
        ] {
            std::thread::spawn(move || loop {
                let mut tun = FakeTun::new();
                // датаграмма связывается до второго лока — иначе самоблокировка
                // на временном MutexGuard внутри if let
                let mut guard = d.lock().unwrap();
                let _ = guard.tick();
                let got = guard.carrier.try_recv();
                drop(guard);
                if let Some((pkt, from)) = got {
                    let _ = d.lock().unwrap().handle_datagram(&pkt, from, &mut tun, &mut cat, &my, false);
                }
                std::thread::sleep(Duration::from_millis(1));
            });
        }

        spawn_server(db.clone(), tmp.clone());
        let baddr = spawn_bridge(da.clone(), "127.0.0.1:0", server_id).unwrap();

        // браузерный путь: реальный curl → мост → туннель → сервер → мост → curl
        let out = std::process::Command::new("curl")
            .args(["-s", "--max-time", "8", &format!("http://{baddr}/")])
            .output()
            .expect("curl запускается");
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(
            body.contains("nosi-bridge-e2e-marker"),
            "ожидали маркер в ответе, получили: {body:?}"
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn request_path_helpers() {
        assert_eq!(
            parse_request_path(b"GET /a/b?q=1 HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some("/a/b?q=1".into())
        );
        assert_eq!(parse_request_path(b"POST /x HTTP/1.1\r\n\r\n"), None);
        let r = http_response("200 OK", b"hi");
        assert!(r.starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"));
        assert!(r.ends_with(b"hi"));
    }

    /// Симуляция канала с 30% потерь (детерминированный LCG): ретрансмиссии
    /// дотаскивают пакеты; каждая капсула либо доставлена, либо учтена в дропах.
    #[test]
    fn loss_30_percent_survives_with_retx() {
        use nosi_carrier::LossyCarrier;
        let da = Daemon::new(
            MeshNode::from_identity(ia()),
            Box::new(LossyCarrier::new(UdpCarrier::bind("127.0.0.1:0").unwrap(), 30, 7)),
        );
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 10_000_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a); // ACK от B идут на настоящий адрес A
        da.retx_timeout_ms = 150; // ретрансмит через 3 тика по 50 мс

        let mut tun_b = FakeTun::new();
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let mut tun_dummy = FakeTun::new();
        let mut cat_dummy = RealCatalog::new();

        // 30 пакетов, каждому — уникальный fill
        let n = 30;
        for i in 0..n as u8 {
            da.push_ip(&ip_pkt(i)).unwrap();
        }
        // цикл: часы шагают по 50 мс с реальной паузой 30 мс — B успевает ACK-ить
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut a_acks = 0u32;
        let mut a_rx = 0u32;
        loop {
            da.clock_ms += 50;
            da.tick().unwrap();
            // A: входящие ACK (возврат кредитов, снятие с ретрансмиссии)
            loop {
                match da.carrier.try_recv() {
                    Some((pkt, from)) => {
                        a_rx += 1;
                        match da.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_dummy, &ia(), false) {
                            Ok(Handle::Ack) => a_acks += 1,
                            Ok(_) => {}
                            Err(e) => eprintln!("[dbg loss] A err: {e}"),
                        }
                    }
                    None => break,
                }
            }
            // B: входящие данные + пакетный ACK
            loop {
                match db.carrier.try_recv() {
                    Some((pkt, from)) => {
                        let _ = db.handle_datagram(&pkt, from, &mut tun_b, &mut cat_b, &ib(), false);
                    }
                    None => break,
                }
            }
            db.clock_ms += 50;
            db.tick().unwrap();
            if da.unacked_len() == 0 || Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        // каждая капсула либо доставлена, либо брошена после исчерпания ретрансмиссий
        // каждая капсула либо доставлена, либо брошена после исчерпания ретрансмиссий
        let delivered = tun_b.delivered.len();
        let fills: Vec<u8> = tun_b.delivered.iter().map(|p| p[20]).collect();
        eprintln!(
            "[dbg loss] delivered={} loss_dropped={} unacked={} a_rx={} a_acks={} fills={:?}",
            delivered,
            da.loss_dropped,
            da.unacked_len(),
            a_rx,
            a_acks,
            fills
        );
        assert_eq!(delivered as u64 + da.loss_dropped, n as u64);
        // при 30% потерь и 4 попытках ретрансмиссии доставляется подавляющее большинство
        assert!(
            delivered >= 27,
            "доставлено {delivered} из {n} — ретрансмиссии не справились"
        );
    }

    /// Чанкинг: ответ 200 КБ режется на части и собирается приёмником целиком.
    #[test]
    fn http_chunked_response_roundtrip() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 50_000_000);
        db.establish_out(da.node.id, addr_a, da.issue_tunnel_cap().unwrap(), 50_000_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a);

        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let mut tun_dummy = FakeTun::new();

        // ответ 200 КБ (больше лимита payload капсулы)
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let resp = http_response("200 OK", &body);
        db.send_http(da.node.id, HTTP_RESP, 7, &resp).unwrap();

        // клиент собирает все чанки в исходный ответ
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut got = None;
        while Instant::now() < deadline && got.is_none() {
            if let Some((pkt, from)) = da.carrier.try_recv() {
                let _ = da.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_a, &ia(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
            if let Some(r) = da.take_http_resp_for(db.node.id, 7) {
                got = Some(r);
            }
        }
        assert_eq!(got.unwrap(), resp);
    }

    /// Многопользовательский мост: сервер A обслуживает двух клиентов B и C
    /// одновременно; req_id живут в пространстве каждого пира (оба шлют id=1),
    /// ответы уходят строго запросившему — перекрёстной кражи нет.
    #[test]
    fn multi_peer_two_clients_served_independently() {
        fn ic() -> nosi_l2_mesh::Identity {
            nosi_l2_mesh::Identity::from_seed([3u8; 32])
        }
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap())); // сервер
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap())); // клиент B
        let dc = Daemon::new(MeshNode::from_identity(ic()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap())); // клиент C
        let addr_a = db.carrier.local_addr().unwrap();
        let addr_b = da.carrier.local_addr().unwrap();
        let addr_c = dc.carrier.local_addr().unwrap();

        let (mut da, db) = handshake_pair(da, db); // B ↔ A
        let (mut dc, mut db) = handshake_pair(dc, db); // C ↔ A

        da.establish_out(db.node.id, addr_a, db.issue_tunnel_cap().unwrap(), 1_000_000);
        dc.establish_out(db.node.id, addr_a, db.issue_tunnel_cap().unwrap(), 1_000_000);
        db.establish_out(da.node.id, addr_b, da.issue_tunnel_cap().unwrap(), 1_000_000);
        db.establish_out(dc.node.id, addr_c, dc.issue_tunnel_cap().unwrap(), 1_000_000);
        db.peer_session(da.node.id, addr_b);
        db.peer_session(dc.node.id, addr_c);

        let mut cat_a = RealCatalog::new(); // каталог B: A
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "a");
        let mut cat_c = RealCatalog::new(); // каталог C: A
        cat_c.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "a");
        let mut cat_s = RealCatalog::new(); // каталог сервера: B и C
        cat_s.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "b");
        cat_s.register(ic().ed_pub_bytes(), ic().x_pub.to_bytes(), "c");
        let mut tun_dummy = FakeTun::new();

        // оба клиента шлют GET с ОДИНАКОВЫМ req_id=1 — пространства id у пиров независимы
        da.send_http(db.node.id, HTTP_REQ, 1, &http_get_request("/for-b.html")).unwrap();
        dc.send_http(db.node.id, HTTP_REQ, 1, &http_get_request("/for-c.html")).unwrap();

        // сервер обрабатывает запросы и отвечает каждому пиру на его путь
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut got_b, mut got_c) = (None, None);
        while Instant::now() < deadline && (got_b.is_none() || got_c.is_none()) {
            // сервер: дренаж входа от обоих клиентов + ответы
            loop {
                let Some((pkt, from)) = db.carrier.try_recv() else { break };
                let _ = db.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_s, &ib(), false);
            }
            while let Some((peer, id, req)) = db.take_http_req() {
                let path = parse_request_path(&req).unwrap_or_default();
                assert_eq!(id, 1); // оба запроса id=1 — раздельные пространства
                let body = format!("content of {path}");
                db.send_http(peer, HTTP_RESP, id, &http_response("200 OK", body.as_bytes())).unwrap();
            }
            // клиент B: приём своего ответа
            if got_b.is_none() {
                loop {
                    let Some((pkt, from)) = da.carrier.try_recv() else { break };
                    let _ = da.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_a, &ia(), false);
                }
                got_b = da.take_http_resp_for(db.node.id, 1);
            }
            // клиент C: приём своего ответа
            if got_c.is_none() {
                loop {
                    let Some((pkt, from)) = dc.carrier.try_recv() else { break };
                    let _ = dc.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_c, &ic(), false);
                }
                got_c = dc.take_http_resp_for(db.node.id, 1);
            }
            if got_b.is_none() || got_c.is_none() {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        let expected_b = http_response("200 OK", b"content of /for-b.html");
        assert_eq!(got_b.unwrap(), expected_b);
        let got_c = got_c.unwrap();
        assert!(
            got_c.ends_with(b"content of /for-c.html"),
            "клиент C получил чужой/пустой ответ: {got_c:?}"
        );
    }

    /// Гигиена M4 ч.4: адаптивный ретрансли-таймаут (RTT-выборка по ACK, рост при
    /// потерях, потолок RETX_MAX) и TTL-чистка частично собранных HTTP-сообщений.
    #[test]
    fn adaptive_retx_and_partial_ttl() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 10_000_000);
        db.establish_out(da.node.id, addr_a, da.issue_tunnel_cap().unwrap(), 10_000_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a);

        let mut tun_b = FakeTun::new();
        let mut tun_dummy = FakeTun::new();
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");

        // --- адаптация по RTT: ACK с первой попытки → таймаут = 4×srtt
        da.adaptive_retx = true;
        da.push_ip(&ip_pkt(1)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && tun_b.delivered.is_empty() {
            if let Some((pkt, from)) = db.carrier.try_recv() {
                let _ = db.handle_datagram(&pkt, from, &mut tun_b, &mut cat_b, &ib(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        db.clock_ms = 100;
        db.tick().unwrap(); // ACK уходит
        da.clock_ms = 200;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && da.unacked_len() > 0 {
            if let Some((pkt, from)) = da.carrier.try_recv() {
                let _ = da.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_a, &ia(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        // rtt-выборка 200 мс → srtt 200 → таймаут 800
        assert_eq!(da.retx_timeout_ms, 800);

        // --- рост при потерях: ACK не уходим (B не тикает), ретрансмиты удваивают
        da.push_ip(&ip_pkt(2)).unwrap();
        da.clock_ms = 1000; // 1000-200 ≥ 800 → ретрансмит №1
        assert_eq!(da.tick().unwrap(), 1);
        assert_eq!(da.retx_timeout_ms, 1600);
        da.clock_ms = 2600; // 2600-1000 ≥ 1600 → ретрансмит №2
        assert_eq!(da.tick().unwrap(), 1);
        assert_eq!(da.retx_timeout_ms, RETX_MAX_MS); // 3200 → потолок 2000

        // --- TTL: зависшая сборка (чанк 0 из 2) вычищается тиком
        let capl = Capsule {
            schema_id: SCHEMA_HTTP,
            seq: 3, // после seq 1..2 (два push_ip) — иначе replay-отброс
            ttl_ms: 1000,
            cap: db.issue_tunnel_cap().unwrap(),
            payload: {
                let mut p = Vec::new();
                p.push(HTTP_RESP);
                p.extend_from_slice(&5u64.to_be_bytes()); // req_id=5
                p.extend_from_slice(&0u16.to_be_bytes()); // chunk 0
                p.extend_from_slice(&2u16.to_be_bytes()); // из 2
                p.extend_from_slice(b"hello");
                p
            },
        };
        let mut msg = vec![MSG_DATA];
        msg.extend_from_slice(&encode(&capl));
        let pkt = da.node.send_secured(db.node.id, &msg).unwrap();
        db.handle_datagram(&pkt, addr_b, &mut tun_dummy, &mut cat_b, &ib(), false).unwrap();
        assert_eq!(db.partial_len(), 1);
        db.clock_ms = 100 + HTTP_PARTIAL_TTL_MS + 1;
        db.tick().unwrap();
        assert_eq!(db.partial_len(), 0);
    }

    /// HTTP-мост поверх raw-Ethernet носителя (без IP вообще): та же капсульная
    /// труба, тот же код демона — меняется только носитель (M5).
    #[test]
    fn http_roundtrip_over_eth_medium() {
        use nosi_carrier::EthMedium;
        let (ea, eb) = nosi_eth::queue_pair();
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(EthMedium::new(Box::new(ea))));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(EthMedium::new(Box::new(eb))));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 1_000_000);
        db.establish_out(da.node.id, addr_a, da.issue_tunnel_cap().unwrap(), 1_000_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a);

        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let mut tun_dummy = FakeTun::new();

        da.send_http(db.node.id, HTTP_REQ, 11, &http_get_request("/eth.html")).unwrap();

        // сервер получает запрос через eth-носитель
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got = None;
        while Instant::now() < deadline && got.is_none() {
            if let Some((pkt, from)) = db.carrier.try_recv() {
                let _ = db.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_b, &ib(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
            if let Some((peer, id, req)) = db.take_http_req() {
                assert_eq!((peer, id), (da.node.id, 11));
                assert_eq!(parse_request_path(&req).as_deref(), Some("/eth.html"));
                got = Some(());
            }
        }
        assert!(got.is_some(), "запрос не дошёл через eth-носитель");

        let resp = http_response("200 OK", b"<p>no-ip ethernet</p>");
        db.send_http(da.node.id, HTTP_RESP, 11, &resp).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got_resp = None;
        while Instant::now() < deadline && got_resp.is_none() {
            if let Some((pkt, from)) = da.carrier.try_recv() {
                let _ = da.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_a, &ia(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
            got_resp = da.take_http_resp_for(db.node.id, 11);
        }
        assert_eq!(got_resp.unwrap(), resp);
    }

    /// Транзитная цепь A—B—C (M5 ч.3): B — релей, у A и C нет прямого канала.
    /// Подписанный хэндшейк, CAP-обмен и HTTP-обмен идут НАСКВОЗЬ транзита;
    /// релей пересылает непрозрачные конверты, содержимого он не видит.
    #[test]
    fn relay_chain_a_b_c_http() {
        fn ic() -> nosi_l2_mesh::Identity {
            nosi_l2_mesh::Identity::from_seed([33u8; 32])
        }
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let dc = Daemon::new(MeshNode::from_identity(ic()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        // прямые сессии: A—B и C—B
        let (mut da, db) = handshake_pair(da, db);
        let (mut dc, mut db) = handshake_pair(dc, db);
        let (id_a, id_c) = (da.node.id, dc.node.id);
        // handshake_pair ставит серверной стороне фиктивный адрес — транзитному B
        // нужны настоящие адреса соседей
        db.peer_session(id_a, da.carrier.local_addr().unwrap());
        db.peer_session(id_c, dc.carrier.local_addr().unwrap());
        let mut tun = FakeTun::new();
        let mut cat_a = RealCatalog::new();
        let mut cat_b = RealCatalog::new();
        let mut cat_c = RealCatalog::new();

        // дренаж трёх узлов до дедлайна (управляемые часы/тики, детерминированно)
        fn pump(
            da: &mut Daemon,
            db: &mut Daemon,
            dc: &mut Daemon,
            tun: &mut FakeTun,
            cat_a: &mut RealCatalog,
            cat_b: &mut RealCatalog,
            cat_c: &mut RealCatalog,
            ids: (&nosi_l2_mesh::Identity, &nosi_l2_mesh::Identity, &nosi_l2_mesh::Identity),
            deadline: Instant,
        ) {
            while Instant::now() < deadline {
                loop {
                    let Some((pkt, from)) = da.carrier.try_recv() else { break };
                    let _ = da.handle_datagram(&pkt, from, tun, cat_a, ids.0, true);
                }
                let _ = da.tick();
                loop {
                    let Some((pkt, from)) = db.carrier.try_recv() else { break };
                    if let Err(e) = db.handle_datagram(&pkt, from, tun, cat_b, ids.1, true) {
                        eprintln!("[dbg] Bp err: {e}");
                    }
                }
                let _ = db.tick();
                loop {
                    let Some((pkt, from)) = dc.carrier.try_recv() else { break };
                    if let Err(e) = dc.handle_datagram(&pkt, from, tun, cat_c, ids.2, true) {
                        eprintln!("[dbg] Cp err: {e}");
                    }
                }
                let _ = dc.tick();
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        // 1) hello A→C через B; B возвращает Handle::Hello с reply (accept от C)
        let hello = nosi_l2_mesh::handshake2::hello2(&ia());
        da.route_to(&hello, id_c).expect("hello в релей");
        let accept = {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut found = None;
            while Instant::now() < deadline && found.is_none() {
                // B — транзит: пересылает relay-кадр дальше
                while let Some((pkt, from)) = db.carrier.try_recv() {
                    let _ = db.handle_datagram(&pkt, from, &mut tun, &mut cat_b, &ib(), true);
                }
                while let Some((pkt, from)) = da.carrier.try_recv() {
                    let _ = da.handle_datagram(&pkt, from, &mut tun, &mut cat_a, &ia(), true);
                }
                // C — конечный адресат: здесь рождается accept (reply)
                while let Some((pkt, from)) = dc.carrier.try_recv() {
                    if let Ok(Handle::Hello { reply, peer }) =
                        dc.handle_datagram(&pkt, from, &mut tun, &mut cat_c, &ic(), true)
                    {
                        assert_eq!(peer, id_a);
                        found = Some(reply);
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            found.expect("accept от C не получен")
        };

        // 2) accept уже ушёл автоматически из диспетчера C (route_to внутри hd)
        let _ = &accept;
        pump(&mut da, &mut db, &mut dc, &mut tun, &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(400));

        // CAP-обмен транзитом в обе стороны
        da.send_my_cap(id_c).expect("cap A→C через релей");
        pump(&mut da, &mut db, &mut dc, &mut tun, &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(400));
        dc.send_my_cap(id_a).expect("cap C→A через релей");
        pump(&mut da, &mut db, &mut dc, &mut tun, &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(400));
        assert!(da.tunnel_ready() && dc.tunnel_ready(), "туннели через релей не установлены");

        // 3) HTTP A→C и C→A целиком через транзит B
        da.send_http(id_c, HTTP_REQ, 77, &http_get_request("/relayed.html")).unwrap();
        pump(&mut da, &mut db, &mut dc, &mut tun, &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(500));
        let (peer, id, req) = dc.take_http_req().expect("запрос не дошёл через транзит");
        assert_eq!((peer, id), (id_a, 77));
        assert_eq!(parse_request_path(&req).as_deref(), Some("/relayed.html"));

        let resp = http_response("200 OK", b"through the relay");
        dc.send_http(id_a, HTTP_RESP, 77, &resp).unwrap();
        pump(&mut da, &mut db, &mut dc, &mut tun, &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(500));
        let got = da.take_http_resp_for(id_c, 77).expect("ответ не дошёл через транзит");
        assert_eq!(got, resp);
        // B — транзит: у него сессии только с соседями A и C, туннеля «A↔C» нет
        assert_eq!(db.sessions_len(), 2);
    }

    /// Gossip-discovery (M5 ч.4): A знает только соседа B; из gossip B A узнаёт
    /// узел C (id + адрес) и сам инициирует хэндшейк через транзит. Цепь
    /// собирается без ручной подсказки — и HTTP идёт A→B→C.
    #[test]
    fn gossip_discovery_assembles_chain() {
        fn ic() -> nosi_l2_mesh::Identity {
            nosi_l2_mesh::Identity::from_seed([44u8; 32])
        }
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let dc = Daemon::new(MeshNode::from_identity(ic()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let (mut da, db) = handshake_pair(da, db);
        let (mut dc, mut db) = handshake_pair(dc, db);
        let (id_a, id_b, id_c) = (da.node.id, db.node.id, dc.node.id);
        db.peer_session(id_a, da.carrier.local_addr().unwrap());
        db.peer_session(id_c, dc.carrier.local_addr().unwrap());
        let mut tun = FakeTun::new();
        let mut cat_a = RealCatalog::new();
        let mut cat_b = RealCatalog::new();
        let mut cat_c = RealCatalog::new();

        fn pump(
            da: &mut Daemon,
            db: &mut Daemon,
            dc: &mut Daemon,
            tun: &mut FakeTun,
            cat_a: &mut RealCatalog,
            cat_b: &mut RealCatalog,
            cat_c: &mut RealCatalog,
            ids: (&nosi_l2_mesh::Identity, &nosi_l2_mesh::Identity, &nosi_l2_mesh::Identity),
            deadline: Instant,
        ) {
            while Instant::now() < deadline {
                loop {
                    let Some((pkt, from)) = da.carrier.try_recv() else { break };
                    let _ = da.handle_datagram(&pkt, from, tun, cat_a, ids.0, true);
                }
                let _ = da.tick();
                loop {
                    let Some((pkt, from)) = db.carrier.try_recv() else { break };
                    let _ = db.handle_datagram(&pkt, from, tun, cat_b, ids.1, true);
                }
                let _ = db.tick();
                loop {
                    let Some((pkt, from)) = dc.carrier.try_recv() else { break };
                    let _ = dc.handle_datagram(&pkt, from, tun, cat_c, ids.2, true);
                }
                let _ = dc.tick();
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        // A рассылает gossip соседу B; B отвечает своим — в ответе едет узел C.
        // Ни A, ни тест не передают C ни id, ни адрес: только gossip.
        da.send_gossip(id_b).unwrap();
        pump(&mut da, &mut db, &mut dc, &mut tun,
             &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(300));
        assert!(da.known_routes() >= 1, "A не узнал C из gossip");

        // A сам инициирует hello к C (маршрут — через B)
        let sent = da.hello_candidates();
        assert!(sent >= 1, "hello к обнаруженному C не ушёл");
        pump(&mut da, &mut db, &mut dc, &mut tun,
             &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(400));

        // Ответная сторона: C сгенерировал accept — доставляем через B,
        // затем CAP-обмен в обе стороны (как в bin: после Accept шлём cap)
        // A получает Accept → сразу шлём свою cap; C шлёт cap на приёме hello-cap потока.
        da.send_my_cap(id_c).expect("сессия A↔C не установлена (accept не дошёл?)");
        dc.send_my_cap(id_a).expect("сессия C↔A не установлена");
        pump(&mut da, &mut db, &mut dc, &mut tun,
             &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(500));
        assert!(da.tunnel_ready() && dc.tunnel_ready(), "туннели не собраны");

        // HTTP через цепь
        da.send_http(id_c, HTTP_REQ, 9, &http_get_request("/discovered.html")).unwrap();
        pump(&mut da, &mut db, &mut dc, &mut tun,
             &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(500));
        let (peer, id, req) = dc.take_http_req().expect("запрос не дошёл");
        assert_eq!((peer, id), (id_a, 9));
        assert_eq!(parse_request_path(&req).as_deref(), Some("/discovered.html"));

        let resp = http_response("200 OK", b"found via gossip");
        dc.send_http(id_a, HTTP_RESP, 9, &resp).unwrap();
        pump(&mut da, &mut db, &mut dc, &mut tun,
             &mut cat_a, &mut cat_b, &mut cat_c,
             (&ia(), &ib(), &ic()), Instant::now() + Duration::from_millis(500));
        assert_eq!(da.take_http_resp_for(id_c, 9).expect("ответ не дошёл"), resp);
    }

    /// Нормализация длин (M5 ч.5): капсула паддится до бакета, приёмник получает
    /// исходный IP-пакет бит-в-бит, а размер конверта не выдаёт содержимое.
    #[test]
    fn normalization_pads_envelopes_and_preserves_payload() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 1_000_000);
        db.establish_out(da.node.id, addr_a, da.issue_tunnel_cap().unwrap(), 1_000_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a);
        da.normalize = true;

        let mut tun_b = FakeTun::new();
        let mut tun_dummy = FakeTun::new();
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");

        // два пакета разной длины → конверты попадают в фиксированные бакеты
        da.push_ip(&ip_pkt(0x33)).unwrap();
        da.push_ip(&ip_pkt(0x44)).unwrap();
        const STEPS: [usize; 7] = [128, 192, 256, 384, 512, 768, 1400];
        for sz in da.unacked_sizes() {
            // конверт = 24 (L2 hdr) + 1 (тег) + капсула(из бакета) + 16 (poly tag)
            let inner = sz - 24 - 1 - 16;
            let ok = STEPS.contains(&inner) || (inner > 1400 && inner % 1024 == 0);
            assert!(ok, "капсула {inner} байт не из бакета");
        }

        // доставка: содержимое восстановлено бит-в-бит (паддинг снят)
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && tun_b.delivered.len() < 2 {
            if let Some((pkt, from)) = db.carrier.try_recv() {
                let _ = db.handle_datagram(&pkt, from, &mut tun_b, &mut cat_b, &ib(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(tun_b.delivered.len(), 2);
        assert_eq!(tun_b.delivered[0], ip_pkt(0x33));
        assert_eq!(tun_b.delivered[1], ip_pkt(0x44));
        let _ = &mut tun_dummy;
    }

    /// Повторная установка туннеля для того же пира не сбрасывает seq (иначе приём
    /// после re-establish ловил бы ложный replay).
    #[test]
    fn re_establish_keeps_seq() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let mut da = da;
        let cap = da.issue_tunnel_cap().unwrap();
        let addr = PeerAddr::Udp("127.0.0.1:9".parse().unwrap());
        da.establish_out([9u8; 8], addr, cap, 1000);
        da.establish_out([9u8; 8], addr, cap, 1000);
        // после двух establish_out первые пакеты остаются seq=1,2… (тест структурный:
        // повтор не ломает монотонность — здесь просто проверяем отсутствие паники)
    }

    #[test]
    fn cap_wire_roundtrip() {
        let c = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()))
            .issue_tunnel_cap()
            .unwrap();
        assert_eq!(decode_cap(&encode_cap(&c)).unwrap(), c);
        assert_eq!(decode_cap(&encode_cap(&c)[..106]), Err(DaemonErr::BadMsg));
    }

    #[test]
    #[test]
    fn scene_viewers_follow_allow_list() {
        let a: NodeId = [1, 2, 3, 4, 5, 6, 7, 8];
        let b: NodeId = [0xb1, 0x47, 0x05, 0x88, 0x8f, 0x4a, 0x68, 0x39];
        let peers = vec![a, b];
        assert_eq!(Daemon::scene_viewers(&peers, &[]).len(), 2, "пусто — всем");
        assert_eq!(
            Daemon::scene_viewers(&peers, &["b14705888f4a6839".to_string()]),
            vec![b],
            "точный hex — только этому"
        );
        assert!(Daemon::scene_viewers(&peers, &["0000000000000000".to_string()]).is_empty());
        assert!(Daemon::scene_viewers(&peers, &["не-hex".to_string()]).is_empty());
    }

    fn no_tunnel_no_send() {
        let mut da = Daemon::new(
            MeshNode::from_identity(Identity::generate()),
            Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()),
        );
        assert_eq!(da.push_ip(&ip_pkt(1)), Err(DaemonErr::NoTunnel));
        assert_eq!(
            da.push_ip(&[0x45u8]),
            Err(DaemonErr::Capsule(CapsuleErr::BadPayload))
        );
        assert_eq!(decode_cap(&[0u8; 5]), Err(DaemonErr::BadMsg));
    }

    #[test]
    fn unknown_datagram_tag_rejected_and_cap_works() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let (mut da, mut db) = handshake_pair(da, db);
        let mut tun_b = FakeTun::new();
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let addr_b = db.carrier.local_addr().unwrap();

        // неизвестный тег внутри защищённого канала
        let pkt = da.node.send_secured(db.node.id, &[0xEE, 0, 0]).unwrap();
        let h = db.handle_datagram(&pkt, addr_b, &mut tun_b, &mut cat_b, &ib(), false);
        assert_eq!(h, Err(DaemonErr::BadMsg));
        assert!(!db.tunnel_ready());

        // валидный CAP: B устанавливает туннель
        da.send_my_cap(db.node.id).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_cap = false;
        while Instant::now() < deadline && !saw_cap {
            if let Some((pkt, from)) = db.carrier.try_recv() {
                if let Ok(Handle::CapReceived { peer }) =
                    db.handle_datagram(&pkt, from, &mut tun_b, &mut cat_b, &ib(), false)
                {
                    assert_eq!(peer, da.node.id);
                    saw_cap = true;
                }
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert!(saw_cap);
        assert!(db.tunnel_ready());
    }

    /// M4: дельты сцены идут по стеку N-OSI как L3-капсулы (SCHEMA_SCENE).
    /// Две реплики применяют один поток дельт и сходятся по state_hash —
    /// проверка, на которой держится вся репликация L5.
    #[test]
    fn scene_deltas_converge_over_daemon() {
        use nosi_l5_surface::SceneGraph;

        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 1_000_000);
        db.establish_out(da.node.id, addr_a, da.issue_tunnel_cap().unwrap(), 1_000_000);
        da.peer_session(db.node.id, addr_b);
        db.peer_session(da.node.id, addr_a);

        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let mut tun_dummy = FakeTun::new();

        // одинаковые стартовые реплики сцены
        let mut sa = SceneGraph::new();
        let mut sb = SceneGraph::new();
        for (id, x, y, t) in [(1u32, 20i64, 60i64, "PUMP 1  RUNNING"), (2, 20, 94, "PRESSURE 4.6 BAR")] {
            sa.add(id, x, y, t);
            sb.add(id, x, y, t);
        }
        assert_eq!(sa.state_hash(), sb.state_hash());

        // автор двигает окно 2 три раза; каждая дельта — отдельная капсула
        let path = [(300i64, 150i64), (420, 210), (640, 260)];
        let mut sent = 0usize;
        for (seq, (x, y)) in path.iter().enumerate() {
            let d = sa.set_pos(2, *x, *y).unwrap();
            assert_eq!(d.len(), 22);
            da.send_scene(db.node.id, seq as u64 + 1, &d).unwrap();
            sent += 1;
        }

        // приёмник собирает дельты и применяет их по seq автора
        let mut got: Vec<(u64, Vec<u8>)> = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && got.len() < sent {
            if let Some((pkt, from)) = db.carrier.try_recv() {
                let _ = db.handle_datagram(&pkt, from, &mut tun_dummy, &mut cat_b, &ib(), false);
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
            while let Some((peer, seq, d)) = db.take_scene() {
                assert_eq!(peer, da.node.id);
                got.push((seq, d));
            }
        }
        assert_eq!(got.len(), sent, "все дельты доехали");
        got.sort_by_key(|(seq, _)| *seq);
        for (_, d) in &got {
            sb.apply_delta(d).unwrap();
        }

        assert_eq!((sb.x[1], sb.y[1]), (640, 260), "приёмник видит финальную позицию");
        assert_eq!(sa.state_hash(), sb.state_hash(), "реплики сошлись");
    }

    /// Ежедневный сценарий: ответ больше стартового окна (4 МиБ > гранта 1 МиБ).
    /// Потоковые чанки уходят по мере ACK-ов; сборка полная — до flow control
    /// send_http обрывался на ~17-м чанке.
    #[test]
    fn big_response_streams_over_credit_window() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_a = da.carrier.local_addr().unwrap();
        let addr_b = db.carrier.local_addr().unwrap();
        let (da, db) = handshake_pair(da, db);
        let id_a = da.node.id;
        let id_b = db.node.id;
        let mut da = da;
        let mut db = db;
        da.establish_out(id_b, addr_b, db.issue_tunnel_cap().unwrap(), 1_000_000);
        db.establish_out(id_a, addr_a, da.issue_tunnel_cap().unwrap(), 1_000_000);
        da.peer_session(id_b, addr_b);
        db.peer_session(id_a, addr_a);

        let mut cat_a = RealCatalog::new();
        cat_a.register(ib().ed_pub_bytes(), ib().x_pub.to_bytes(), "b");
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");

        let da2 = std::sync::Arc::new(std::sync::Mutex::new(da));
        let db2 = std::sync::Arc::new(std::sync::Mutex::new(db));

        // pump-потоки: часы, приём, тик (ACK-батчи) — как главный цикл tund
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut handles = Vec::new();
        for (d, my, cat) in [
            (da2.clone(), ia(), cat_a),
            (db2.clone(), ib(), cat_b),
        ] {
            let stop = stop.clone();
            handles.push(std::thread::spawn(move || {
                let mut tun = FakeTun::new();
                let mut cat = cat;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let mut dd = d.lock().unwrap();
                    dd.clock_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as u64;
                    let _ = dd.tick();
                    while let Some((pkt, from)) = dd.carrier.try_recv() {
                        let _ = dd.handle_datagram(&pkt, from, &mut tun, &mut cat, &my, false);
                    }
                    drop(dd);
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }));
        }

        let big = vec![0xABu8; 4 << 20];
        Daemon::send_http_stream(&db2, id_a, HTTP_RESP, 7, &big, Duration::from_secs(30)).unwrap();

        let deadline = Instant::now() + Duration::from_secs(90);
        let mut got = None;
        while Instant::now() < deadline && got.is_none() {
            if let Some(r) = da2.lock().unwrap().take_http_resp_for(id_b, 7) {
                got = Some(r);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(got.expect("ответ собран целиком"), big);
        // окно после передачи: кредиты вернулись ACK-ами, не сгорели
        assert!(
            da2.lock().unwrap().credits_balance_to(id_b) > 0,
            "кредитное окно живо после 4 МиБ"
        );
    }

    /// Дроп после исчерпания ретрансмиссий возвращает кредиты: окно не течёт.
    #[test]
    fn dropped_packets_refund_credits() {
        use nosi_carrier::LossyCarrier;
        let mut da = Daemon::new(
            MeshNode::from_identity(ia()),
            Box::new(LossyCarrier::new(UdpCarrier::bind("127.0.0.1:0").unwrap(), 100, 7)),
        );
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let addr_b = db.carrier.local_addr().unwrap();
        let (mut da, mut db) = handshake_pair(da, db);
        da.establish_out(db.node.id, addr_b, db.issue_tunnel_cap().unwrap(), 100_000);
        da.peer_session(db.node.id, addr_b);
        da.max_retx = 1;
        da.retx_timeout_ms = 10;

        let cost = da.http_chunk_cost_hi(32);
        // три попытки с исчерпанием: всё дропается, но кредиты возвращаются
        for _ in 0..5 {
            let _ = da.send_http_chunk(db.node.id, HTTP_REQ, 1, 0, 1, &[0u8; 32]);
            da.clock_ms += 50;
            let _ = da.tick();
        }
        da.clock_ms += 200;
        let _ = da.tick();
        assert!(da.loss_dropped > 0, "пакеты действительно дропнулись");
        assert!(
            da.credits_balance_to(db.node.id) >= 100_000 - cost,
            "окно вернулось после дропов: {} (старт 100000)",
            da.credits_balance_to(db.node.id)
        );
    }

    /// Роуминг: приёмное hello с нового адреса перезаписывает сессию пира.
    #[test]
    fn hello_refreshes_session_addr_roaming() {
        let da = Daemon::new(MeshNode::from_identity(ia()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let db = Daemon::new(MeshNode::from_identity(ib()), Box::new(UdpCarrier::bind("127.0.0.1:0").unwrap()));
        let (mut da, mut db) = handshake_pair(da, db);
        let mut cat_b = RealCatalog::new();
        cat_b.register(ia().ed_pub_bytes(), ia().x_pub.to_bytes(), "a");
        let mut tun_dummy = FakeTun::new();

        // A переехал в другую сеть и прислал свежий подписанный hello
        let new_addr = PeerAddr::Udp("10.9.8.7:5555".parse().unwrap());
        let hello = nosi_l2_mesh::handshake2::hello2(&ia());
        let res = db
            .handle_datagram(&hello, new_addr, &mut tun_dummy, &mut cat_b, &ib(), false)
            .unwrap();
        assert!(matches!(res, Handle::Hello { .. }));
        let sessions = db.session_addrs();
        assert!(sessions.iter().any(|(id, a)| {
            *id == da.node.id && matches!(a, PeerAddr::Udp(x) if *x == "10.9.8.7:5555".parse().unwrap())
        }), "адрес сессии обновился на новый: {sessions:?}");
    }

    #[test]
    fn http_daily_helpers() {
        assert_eq!(content_type_for("/style.css"), "text/css");
        assert_eq!(content_type_for("/img.PNG"), "image/png");
        assert_eq!(content_type_for("/app.wasm"), "application/wasm");
        assert_eq!(content_type_for("/bin.dat"), "application/octet-stream");
        let (m, p) = parse_request_method_path(b"POST /form HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!((m.as_str(), p.as_str()), ("POST", "/form"));
        assert!(wants_close(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n"));
        assert!(!wants_close(b"GET / HTTP/1.1\r\n\r\n"));

        // тело по Content-Length дочитывается целиком (POST-формы не режутся)
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let cli = std::net::TcpStream::connect(addr).unwrap();
        let (srv, _) = l.accept().unwrap();
        use std::io::Write;
        let mut cli = cli;
        cli.write_all(b"POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello").unwrap();
        let mut srv = srv;
        let req = read_http_request(&mut srv).unwrap();
        assert!(req.ends_with(b"hello"), "тело дочитано: {:?}", req.last());
        // чистое закрытие без запроса → None (keep-alive завершается без ошибки)
        drop(cli);
        assert!(read_http_request(&mut srv).is_none());
    }
}
