//! Панель управления N-OSI: порты, папка, друг — руками, в браузере.
//!
//! Зачем отдельная программа: у узла десятка флагов, и человеку «не в теме»
//! проще набрать порт в поле, чем запомнить `--bind 0.0.0.0:41000 --peer ...`.
//! Панель держит настройки в `nosi-control.ini`, запускает узел как дочерний
//! процесс (`nosi.cmd` на Windows, `scripts/nosi-start.sh` на Unix) и показывает
//! его журнал. Кнопки второго блока запускают окно NeWS, если `nosi-news` лежит рядом.
//!
//! Зависимостей нет: HTTP — свой, на `std::net`, HTML вшит.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_PORT: u16 = 8500;
const LOG_KEEP: usize = 400;

/// Настройки, которые человек правит руками.
#[derive(Debug, Clone)]
pub struct Config {
    /// UDP-порт узла: по нему с нами говорят другие.
    pub node_port: u16,
    /// Порт панели самого узла (страница состояния).
    pub ui_port: u16,
    /// Порт, на котором открывается раздаваемая страница.
    pub bridge_port: u16,
    /// Что раздавать (папка или файл).
    pub serve: String,
    /// Адрес друга: `host:port` или пусто.
    pub peer: String,
    /// Принять первый ключ друга без подтверждения.
    pub tofu: bool,
    /// Писать ли трафик в журнал (подробный режим).
    pub verbose: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            node_port: 41000,
            ui_port: 8099,
            bridge_port: 8080,
            serve: "site-demo".into(),
            peer: String::new(),
            tofu: true,
            verbose: false,
        }
    }
}

impl Config {
    fn load(path: &Path) -> Self {
        let mut c = Config::default();
        if let Ok(s) = std::fs::read_to_string(path) {
            for line in s.lines() {
                let Some((k, v)) = line.split_once('=') else { continue };
                let v = v.trim();
                match k.trim() {
                    "node_port" => c.node_port = v.parse().unwrap_or(c.node_port),
                    "ui_port" => c.ui_port = v.parse().unwrap_or(c.ui_port),
                    "bridge_port" => c.bridge_port = v.parse().unwrap_or(c.bridge_port),
                    "serve" => c.serve = v.to_string(),
                    "peer" => c.peer = v.to_string(),
                    "tofu" => c.tofu = v == "1" || v.eq_ignore_ascii_case("true"),
                    "verbose" => c.verbose = v == "1" || v.eq_ignore_ascii_case("true"),
                    _ => {}
                }
            }
        }
        c
    }

    fn save(&self, path: &Path) {
        let body = format!(
            "node_port={}\nui_port={}\nbridge_port={}\nserve={}\npeer={}\ntofu={}\nverbose={}\n",
            self.node_port,
            self.ui_port,
            self.bridge_port,
            self.serve,
            self.peer,
            if self.tofu { 1 } else { 0 },
            if self.verbose { 1 } else { 0 }
        );
        let _ = std::fs::write(path, body);
    }
}

/// Запущенный узел.
struct Node {
    child: Child,
    started: Instant,
    args: String,
}

/// Общее состояние панели.
#[derive(Default)]
struct App {
    config: Config,
    node: Option<Node>,
    note: String,
    /// Журнал узла: пишут потоки-читатели, показывает панель.
    log: Arc<Mutex<Vec<String>>>,
}

fn main() {
    let mut port = DEFAULT_PORT;
    let mut open = false;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => port = it.next().and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_PORT),
            "--open" => open = true,
            "--help" | "-h" => {
                println!("nosi-control [--port 8500] [--open]\n\nПанель управления в браузере: порты, папка, друг, запуск узла и окна NeWS.");
                return;
            }
            _ => {}
        }
    }

    let cfg_path = PathBuf::from("nosi-control.ini");
    let config = Config::load(&cfg_path);
    let app = Arc::new(Mutex::new(App { config, ..Default::default() }));

    let addr = format!("127.0.0.1:{port}");
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("не смогла занять {addr}: {e}\nпопробуй другой порт: nosi-control --port 8600");
            std::process::exit(1);
        }
    };
    println!("панель управления: http://{addr}/");
    println!("файл настроек: {}", cfg_path.display());
    if open {
        let _ = open_browser(&format!("http://{addr}/"));
    }

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let a = app.clone();
                std::thread::spawn(move || {
                    let _ = handle(s, a);
                });
            }
            Err(_) => continue,
        }
    }
}

fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        Command::new("cmd").args(["/c", "start", "", url]).spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(url).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(url).spawn()?;
    }
    Ok(())
}

fn handle(mut s: TcpStream, app: Arc<Mutex<App>>) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = [0u8; 8192];
    let n = s.read(&mut buf)?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]).to_string();
    let mut lines = req.lines();
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path_full = parts.next().unwrap_or("/");
    let (path, query) = match path_full.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_full, ""),
    };

    // тело POST (для формы)
    let mut body = String::new();
    if method == "POST" {
        if let Some(idx) = req.find("\r\n\r\n") {
            body = req[idx + 4..].to_string();
            let want: usize = lines
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split(':').nth(1))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if want > body.len() {
                let mut rest = vec![0u8; want - body.len()];
                let k = s.read(&mut rest).unwrap_or(0);
                body.push_str(&String::from_utf8_lossy(&rest[..k]));
            }
        }
    }
    let form = |body: &str, key: &str| -> Option<String> {
        body.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            if decode(k) == key {
                Some(decode(v))
            } else {
                None
            }
        })
    };
    let qform = |query: &str, key: &str| -> Option<String> {
        query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            if k == key {
                Some(decode(v))
            } else {
                None
            }
        })
    };

    match (method, path) {
        ("GET", "/") => {
            respond(&mut s, "text/html; charset=utf-8", page(&app));
            Ok(())
        }
        ("GET", p) if p == "/page" || p.starts_with("/page/") => {
            let a = app.lock().unwrap();
            let rel = p.trim_start_matches("/page").trim_start_matches('/');
            let (code, ctype, body) = match read_serve(&a.config.serve, if rel.is_empty() { "index.html" } else { rel }) {
                Ok((ctype, bytes)) => (200, ctype, bytes),
                Err(e) => (404, "text/plain; charset=utf-8", format!("не нашла: {e}").into_bytes()),
            };
            respond_bytes(&mut s, code, ctype, &body);
            Ok(())
        }
        ("GET", "/state") => {
            let mut j = { let mut a = app.lock().unwrap(); state_json(&mut a) };
            let _ = &mut j;
            respond(&mut s, "application/json; charset=utf-8", j);
            Ok(())
        }
        ("POST", "/start") => {
            let mut a = app.lock().unwrap();
            if let Some(v) = form(&body, "node_port").or_else(|| qform(query, "node_port")) {
                if let Ok(p) = v.parse::<u16>() {
                    a.config.node_port = p;
                }
            }
            if let Some(v) = form(&body, "ui_port").or_else(|| qform(query, "ui_port")) {
                if let Ok(p) = v.parse::<u16>() {
                    a.config.ui_port = p;
                }
            }
            if let Some(v) = form(&body, "bridge_port").or_else(|| qform(query, "bridge_port")) {
                if let Ok(p) = v.parse::<u16>() {
                    a.config.bridge_port = p;
                }
            }
            if let Some(v) = form(&body, "serve") {
                if !v.trim().is_empty() {
                    a.config.serve = v.trim().to_string();
                }
            }
            if let Some(v) = form(&body, "peer") {
                a.config.peer = v.trim().to_string();
            }
            if form(&body, "tofu").is_some() {
                a.config.tofu = true;
            } else {
                a.config.tofu = false;
            }
            a.config.verbose = form(&body, "verbose").is_some();
            let cfg = a.config.clone();
            let _ = start_node(&mut a, &cfg, &cfg_path());
            let j = state_json(&mut a);
            respond(&mut s, "application/json; charset=utf-8", j);
            Ok(())
        }
        ("POST", "/stop") => {
            let mut a = app.lock().unwrap();
            stop_node(&mut a);
            let j = state_json(&mut a);
            respond(&mut s, "application/json; charset=utf-8", j);
            Ok(())
        }
        ("POST", "/news") => {
            let mode = form(&body, "mode").unwrap_or_else(|| "window".into());
            let mut a = app.lock().unwrap();
            match launch_news(&mode) {
                Ok(()) => a.note = format!("NeWS: запущено ({mode})"),
                Err(e) => a.note = format!("NeWS: {e}"),
            }
            let j = state_json(&mut a);
            respond(&mut s, "application/json; charset=utf-8", j);
            Ok(())
        }
        _ => {
            respond_status(&mut s, 404, "нет такой страницы");
            Ok(())
        }
    }
}

/// Создать nosi.key, если его нет: 32 случайных байта из системного источника.
fn ensure_key(dir: &Path) -> Result<String, String> {
    let path = dir.join("nosi.key");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let k: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        if k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(k);
        }
    }
    let mut bytes = [0u8; 32];
    fill_random(&mut bytes)?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(&path, format!("{hex}
")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(hex)
}

#[cfg(unix)]
fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    f.read_exact(buf).map_err(|e| e.to_string())
}

#[cfg(windows)]
fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    // RtlGenRandom (SystemFunction036) из advapi32 — системный CSPRNG, без зависимостей
    type Fn = unsafe extern "system" fn(*mut u8, u32) -> u8;
    unsafe {
        let lib = libloading_windows_load("advapi32.dll")?;
        let sym = libloading_windows_sym(lib, b"SystemFunction036 ")?;
        let f: Fn = std::mem::transmute(sym);
        if f(buf.as_mut_ptr(), buf.len() as u32) == 0 {
            return Err("RtlGenRandom отказал".into());
        }
    }
    Ok(())
}

#[cfg(windows)]
unsafe fn libloading_windows_load(name: &str) -> Result<*mut std::ffi::c_void, String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(name: *const u8) -> *mut std::ffi::c_void;
    }
    let cname: Vec<u8> = name.bytes().chain(std::iter::once(0)).collect();
    let h = LoadLibraryA(cname.as_ptr());
    if h.is_null() {
        Err(format!("не загрузилась {name}"))
    } else {
        Ok(h)
    }
}

#[cfg(windows)]
unsafe fn libloading_windows_sym(lib: *mut std::ffi::c_void, name: &[u8]) -> Result<usize, String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetProcAddress(lib: *mut std::ffi::c_void, name: *const u8) -> usize;
    }
    let p = GetProcAddress(lib, name.as_ptr());
    if p == 0 {
        Err("нет SystemFunction036 в advapi32".into())
    } else {
        Ok(p)
    }
}

/// Аргументы для показа: значение ключа заменяется.
fn mask_args(args: &[String]) -> String {
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    let mut hide = false;
    for a in args {
        if hide {
            out.push("[СКРЫТО]".into());
            hide = false;
            continue;
        }
        if a == "--key-hex" {
            out.push(a.clone());
            hide = true;
            continue;
        }
        out.push(mask_secrets(a));
    }
    out.join(" ")
}

/// Скрыть длинные hex-строки (ключи) в произвольной строке.
fn mask_secrets(line: &str) -> String {
    fn flush(run: &mut String, out: &mut String) {
        if run.len() >= 32 && run.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push_str("[СКРЫТО]");
        } else {
            out.push_str(run);
        }
        run.clear();
    }
    let mut out = String::with_capacity(line.len());
    let mut run = String::new();
    for c in line.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// Найти nosi.key: рядом с бинарём, в cwd или выше.
fn find_key(dir: &Path) -> Option<String> {
    let mut places: Vec<PathBuf> = vec![dir.join("nosi.key"), PathBuf::from("nosi.key")];
    let mut p = dir.to_path_buf();
    for _ in 0..4 {
        if let Some(parent) = p.parent() {
            p = parent.to_path_buf();
            places.push(p.join("nosi.key"));
        }
    }
    for path in places {
        if let Ok(s) = std::fs::read_to_string(&path) {
            let k: String = s.chars().filter(|c| !c.is_whitespace()).collect();
            if k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(k);
            }
        }
    }
    None
}

fn cfg_path() -> PathBuf {
    PathBuf::from("nosi-control.ini")
}

fn start_node(a: &mut App, cfg: &Config, path: &Path) -> Result<(), String> {
    if a.node.is_some() {
        return Err("узел уже запущен".into());
    }
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let serve = if cfg.serve.trim().is_empty() { ".".to_string() } else { cfg.serve.clone() };
    let mut args: Vec<String> = vec![
        "--no-tun".into(),
        "--bind".into(),
        format!("0.0.0.0:{}", cfg.node_port),
        "--ui".into(),
        format!("127.0.0.1:{}", cfg.ui_port),
        "--serve".into(),
        serve,
        "--bridge".into(),
        format!("127.0.0.1:{}", cfg.bridge_port),
    ];
    if !cfg.peer.trim().is_empty() {
        args.push("--peer".into());
        args.push(cfg.peer.trim().to_string());
        if cfg.tofu {
            args.push("--tofu".into());
        }
    }
    if cfg.verbose {
        args.push("--verbose".into());
    }

    // ключ: ищем рядом; если нет — создаём автоматически (человеку не нужно знать про ключи)
    let key = match find_key(&dir) {
        Some(k) => k,
        None => match ensure_key(&dir) {
            Ok(k) => {
                a.note = "ключ создан автоматически (nosi.key)".into();
                k
            }
            Err(e) => {
                a.note = format!("не смогла создать ключ: {e}");
                return Err(a.note.clone());
            }
        },
    };
    args.push("--key-hex".into());
    args.push(key);

    let exe = if cfg!(windows) { dir.join("nosi-tund.exe") } else { dir.join("nosi-tund") };
    if !exe.is_file() {
        let msg = format!("рядом нет {} — распакуй архив целиком", exe.display());
        a.note = msg.clone();
        return Err(msg);
    }

    let shown = format!("{} {}", exe.display(), mask_args(&args));
    let mut cmd = Command::new(&exe);
    cmd.args(&args)
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let mut child = cmd.spawn().map_err(|e| format!("не смогла запустить узел: {e}"))?;
    let buf = a.log.clone();
    if let Ok(mut v) = buf.lock() {
        v.clear();
        v.push(format!("$ {shown}"));
    }
    let spawn_reader = |stream: Box<dyn Read + Send>, buf: Arc<Mutex<Vec<String>>>| {
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stream).lines().map_while(Result::ok) {
                if let Ok(mut v) = buf.lock() {
                    v.push(mask_secrets(&line));
                    if v.len() > LOG_KEEP {
                        let cut = v.len() - LOG_KEEP;
                        v.drain(0..cut);
                    }
                }
            }
        });
    };
    if let Some(out) = child.stdout.take() {
        spawn_reader(Box::new(out), buf.clone());
    }
    if let Some(err) = child.stderr.take() {
        spawn_reader(Box::new(err), buf.clone());
    }
    // даём узлу упасть сразу, если ему не хватило аргументов
    std::thread::sleep(Duration::from_millis(400));
    if let Ok(Some(status)) = child.try_wait() {
        let tail = buf.lock().map(|v| v.join("
")).unwrap_or_default();
        a.note = format!("узел завершился сразу (код {:?}): {}", status.code(),
            tail.lines().last().unwrap_or("см. журнал"));
        return Err(a.note.clone());
    }
    a.node = Some(Node { child, started: Instant::now(), args: shown });
    a.note = format!("узел запущен: UDP {}, панель http://127.0.0.1:{}", cfg.node_port, cfg.ui_port);
    let _ = cfg.save(path);
    Ok(())
}

fn stop_node(a: &mut App) {
    if let Some(mut n) = a.node.take() {
        let pid = n.child.id();
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(unix)]
        {
            let _ = n.child.kill();
        }
        let _ = n.child.wait();
        a.note = "узел остановлен".into();
    } else {
        a.note = "узел и так не запущен".into();
    }
}

/// Окно NeWS: ищем бинарь рядом и запускаем.
fn launch_news(mode: &str) -> Result<(), String> {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let exe = if cfg!(windows) { dir.join("nosi-news.exe") } else { dir.join("nosi-news") };
    if !exe.is_file() {
        return Err(format!("рядом нет {} — положи его в ту же папку", exe.display()));
    }
    let arg = if mode == "demo" { "--demo" } else { "--window" };
    Command::new(&exe)
        .arg(arg)
        .current_dir(&dir)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn state_json(a: &mut App) -> String {
    let (running, pid, up, args) = match a.node.as_mut() {
        Some(n) => {
            let alive = matches!(n.child.try_wait(), Ok(None));
            (alive, n.child.id(), n.started.elapsed().as_secs(), n.args.clone())
        }
        None => (false, 0, 0, String::new()),
    };
    let mut log = a.log.lock().map(|v| v.clone()).unwrap_or_default();
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ");
    let log_json = log
        .drain(..)
        .map(|l| format!("\"{}\"", esc(&l)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"running\":{running},\"pid\":{pid},\"uptime_s\":{up},\"args\":\"{}\",\"note\":\"{}\",\"config\":{{\"node_port\":{},\"ui_port\":{},\"bridge_port\":{},\"serve\":\"{}\",\"peer\":\"{}\",\"tofu\":{},\"verbose\":{}}},\"log\":[{log_json}]}}",
        esc(&args),
        esc(&a.note),
        a.config.node_port,
        a.config.ui_port,
        a.config.bridge_port,
        esc(&a.config.serve),
        esc(&a.config.peer),
        a.config.tofu,
        a.config.verbose
    )
}

fn page(app: &Arc<Mutex<App>>) -> String {
    let a = app.lock().unwrap();
    let c = &a.config;
    PAGE
        .replace("{{NODE_PORT}}", &c.node_port.to_string())
        .replace("{{UI_PORT}}", &c.ui_port.to_string())
        .replace("{{BRIDGE_PORT}}", &c.bridge_port.to_string())
        .replace("{{SERVE}}", &html_escape(&c.serve))
        .replace("{{PEER}}", &html_escape(&c.peer))
        .replace("{{TOFU}}", if c.tofu { "checked" } else { "" })
        .replace("{{VERBOSE}}", if c.verbose { "checked" } else { "" })
}

/// Прочитать файл из раздачи: папка или один файл; без выхода наружу.
fn read_serve(serve: &str, rel: &str) -> Result<(&'static str, Vec<u8>), String> {
    let root = Path::new(serve);
    let path = if root.is_dir() {
        if rel.contains("..") {
            return Err("путь наружу запрещён".into());
        }
        root.join(rel)
    } else if root.is_file() {
        root.to_path_buf()
    } else {
        return Err(format!("нет папки или файла «{serve}»"));
    };
    let canon_root = root.canonicalize().map_err(|e| e.to_string())?;
    let canon = path.canonicalize().map_err(|e| e.to_string())?;
    if !canon.starts_with(&canon_root) && root.is_dir() {
        return Err("путь наружу запрещён".into());
    }
    let bytes = std::fs::read(&canon).map_err(|e| e.to_string())?;
    let ctype = match canon.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "json" => "application/json; charset=utf-8",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    };
    Ok((ctype, bytes))
}

fn respond_bytes(s: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {code} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
    let _ = s.flush();
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                let hex = |c: u8| -> Option<u8> {
                    match c {
                        b'0'..=b'9' => Some(c - b'0'),
                        b'a'..=b'f' => Some(c - b'a' + 10),
                        b'A'..=b'F' => Some(c - b'A' + 10),
                        _ => None,
                    }
                };
                match (hex(b[i + 1]), hex(b[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push(h * 16 + l);
                        i += 3;
                    }
                    _ => {
                        out.push(b[i]);
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn respond(s: &mut TcpStream, ctype: &str, body: String) {
    let _ = write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(body.as_bytes());
    let _ = s.flush();
}

fn respond_status(s: &mut TcpStream, code: u16, msg: &str) {
    let body = format!("{code} {msg}");
    let _ = write!(
        s,
        "HTTP/1.1 {code} X\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

const PAGE: &str = r#"<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>N-OSI — панель</title>
<style>
:root{--bg:#0d0f10;--panel:#161b22;--line:#2a3338;--text:#e6e6e0;--dim:#9aa3a7;--rust:#bb7125;--ok:#7fb069;--bad:#e05a47}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 "PT Mono",Consolas,monospace}
header{padding:22px 28px;border-bottom:1px solid var(--line)}
h1{margin:0;font-size:20px;letter-spacing:.08em;text-transform:uppercase}
h1 b{color:var(--rust)}
main{max-width:760px;margin:0 auto;padding:24px 20px 60px}
section{background:var(--panel);border:1px solid var(--line);padding:20px;margin:0 0 18px}
h2{margin:0 0 14px;font-size:14px;letter-spacing:.1em;color:var(--dim);text-transform:uppercase}
label{display:block;margin:12px 0 4px;color:var(--dim);font-size:13px}
input[type=text],input[type=number]{width:100%;padding:10px 12px;background:#0b0e10;border:1px solid var(--line);color:var(--text);font:inherit}
input[type=number]{max-width:180px}
.row{display:flex;gap:16px;flex-wrap:wrap}
.chek{display:flex;align-items:center;gap:8px;margin-top:14px;color:var(--text)}
button{padding:11px 18px;background:var(--rust);border:0;color:#111;font:inherit;font-weight:700;cursor:pointer;letter-spacing:.04em}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--text);font-weight:400}
button:disabled{opacity:.4;cursor:default}
.btns{display:flex;gap:10px;margin-top:18px;flex-wrap:wrap}
.status{display:flex;gap:10px;align-items:center;font-size:14px}
.dot{width:9px;height:9px;border-radius:50%;background:var(--bad)}
.dot.on{background:var(--ok)}
pre{background:#0b0e10;border:1px solid var(--line);padding:12px;max-height:220px;overflow:auto;font-size:12px;line-height:1.45;margin:12px 0 0;white-space:pre-wrap}
a{color:var(--rust)}
.note{min-height:20px;color:var(--rust);font-size:13px;margin-top:10px}
.hint{color:var(--dim);font-size:12px;margin-top:6px}
</style></head><body>
<header><h1>N-OSI <b>/</b> панель управления</h1></header>
<main>
<section>
  <h2>узел</h2>
  <div class="status"><span id="dot" class="dot"></span><span id="stat">не запущен</span></div>
  <form id="f" onsubmit="return false">
    <div class="row">
      <div><label>Порт узла (UDP) — по нему к вам подключаются</label>
        <input type="number" id="node_port" value="{{NODE_PORT}}" min="1024" max="65535"></div>
      <div><label>Порт панели узла</label>
        <input type="number" id="ui_port" value="{{UI_PORT}}" min="1024" max="65535"></div>
      <div><label>Порт страницы</label>
        <input type="number" id="bridge_port" value="{{BRIDGE_PORT}}" min="1024" max="65535"></div>
    </div>
    <label>Что раздавать (папка или файл)</label>
    <input type="text" id="serve" value="{{SERVE}}">
    <div class="hint">Если не уверены — оставьте site-demo: это демо-страница.</div>
    <label>Адрес друга (пусто — просто ждать подключения)</label>
    <input type="text" id="peer" value="{{PEER}}" placeholder="например 192.168.1.7:41000">
    <div class="hint">Порт друга — тот, что он указал у себя в «Порт узла».</div>
    <div class="chek"><input type="checkbox" id="tofu" {{TOFU}}><label for="tofu" style="margin:0">Принять ключ друга при первом соединении</label></div>
    <div class="chek"><input type="checkbox" id="verbose" {{VERBOSE}}><label for="verbose" style="margin:0">Подробный журнал</label></div>
    <div class="btns">
      <button id="bstart" onclick="start()">Запустить</button>
      <button id="bstop" class="ghost" onclick="stop()">Остановить</button>
      <button class="ghost" onclick="openUi()">Открыть панель узла</button>
      <button class="ghost" onclick="openBridge()">Посмотреть страницу</button>
    </div>
  </form>
  <div class="note" id="note"></div>
  <pre id="log">журнал появится после запуска…</pre>
</section>
<section>
  <h2>рабочий стол NeWS (если nosi-news рядом)</h2>
  <div class="btns">
    <button class="ghost" onclick="news('window')">Открыть окно</button>
    <button class="ghost" onclick="news('demo')">Сделать картинки</button>
  </div>
  <div class="note" id="newsnote"></div>
</section>
</main>
<script>
const $=id=>document.getElementById(id);
let cfg={ui_port:{{UI_PORT}},bridge_port:{{BRIDGE_PORT}}};
function form(){
  return new URLSearchParams({
    node_port:$('node_port').value, ui_port:$('ui_port').value, bridge_port:$('bridge_port').value,
    serve:$('serve').value, peer:$('peer').value,
    tofu:$('tofu').checked?'1':'', verbose:$('verbose').checked?'1':''
  }).toString();
}
async function post(path,body){
  const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body||''});
  return r.json();
}
async function refresh(){
  try{
    const s=await (await fetch('/state')).json();
    cfg=s.config;
    $('dot').className='dot'+(s.running?' on':'');
    $('stat').textContent=s.running?('работает '+s.uptime_s+' с, порт '+s.config.node_port):'не запущен';
    $('bstart').disabled=s.running; $('bstop').disabled=!s.running;
    if(s.note) $('note').textContent=s.note;
    if(s.log&&s.log.length){ $('log').textContent=s.log.join('\n'); $('log').scrollTop=1e9; }
  }catch(e){}
}
async function start(){ const s=await post('/start',form()); await refresh(); }
async function stop(){ await post('/stop'); await refresh(); }
function openUi(){ window.open('http://127.0.0.1:'+$('ui_port').value+'/', '_blank'); }
function openBridge(){ window.open('/page', '_blank'); }
async function news(mode){ const s=await post('/news','mode='+mode); if(s.note) $('newsnote').textContent=s.note; }
refresh(); setInterval(refresh,1500);
</script></body></html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip() {
        let dir = std::env::temp_dir().join("nosi-control-test.ini");
        let c = Config { node_port: 45123, ui_port: 8567, bridge_port: 9081, serve: "site-demo".into(), peer: "1.2.3.4:41000".into(), tofu: false, verbose: true };
        c.save(&dir);
        let back = Config::load(&dir);
        assert_eq!(back.node_port, 45123);
        assert_eq!(back.ui_port, 8567);
        assert_eq!(back.bridge_port, 9081);
        assert_eq!(back.peer, "1.2.3.4:41000");
        assert!(!back.tofu);
        assert!(back.verbose);
        let _ = std::fs::remove_file(dir);
    }

    #[test]
    fn form_decode_handles_percent_and_plus() {
        assert_eq!(decode("site-demo"), "site-demo");
        assert_eq!(decode("C%3A%5Csite+demo"), "C:\\site demo");
        assert_eq!(decode("1.2.3.4%3A41000"), "1.2.3.4:41000");
    }

    #[test]
    fn page_fills_placeholders_and_escapes() {
        let app: Arc<Mutex<App>> = Arc::default();
        {
            let mut a = app.lock().unwrap();
            a.config.serve = "<site & demo>".into();
        }
        let html = page(&app);
        assert!(html.contains("&lt;site &amp; demo&gt;"), "значения экранированы");
        assert!(!html.contains("{{NODE_PORT}}"), "плейсхолдеры заменены");
        assert!(html.contains("/state"));
    }

    #[test]
    fn key_is_created_when_missing() {
        let dir = std::env::temp_dir().join("nosi-control-key");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let k = ensure_key(&dir).expect("ключ");
        assert_eq!(k.len(), 64);
        assert!(k.chars().all(|c| c.is_ascii_hexdigit()));
        // второй вызов читает тот же ключ, а не создаёт новый
        let again = ensure_key(&dir).expect("ключ повторно");
        assert_eq!(k, again);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secrets_are_masked_in_logs() {
        let line = "nosi-tund: id=c5970a9a6efe8ea5 --key-hex df1bc835b8b8182fb02514bac6f79825809a80861eb9e5435c04f104deb19a98 bind=0.0.0.0:41000";
        let masked = mask_secrets(line);
        assert!(!masked.contains("df1bc835b8b8182fb02514bac6f79825809a80861eb9e5435c04f104deb19a98"), "ключ скрыт");
        assert!(masked.contains("[СКРЫТО]"));
        assert!(masked.contains("bind=0.0.0.0:41000"), "остальное не тронуто");
        let shown = mask_args(&["--key-hex".into(), "aa".repeat(32), "--ui".into(), "x".into()]);
        assert!(!shown.contains(&"aa".repeat(32)));
        assert!(shown.contains("--ui"));
    }

    #[test]
    fn serve_reader_guards_traversal() {
        let dir = std::env::temp_dir().join("nosi-control-page");
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("index.html"), "<h1>ok</h1>").unwrap();
        let (ctype, body) = read_serve(dir.to_str().unwrap(), "index.html").expect("index");
        assert!(ctype.starts_with("text/html"));
        assert_eq!(body, b"<h1>ok</h1>");
        assert!(read_serve(dir.to_str().unwrap(), "../secret.txt").is_err(), "выход из папки запрещён");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_json_has_fields() {
        let app: Arc<Mutex<App>> = Arc::default();
        let j = { let mut a = app.lock().unwrap(); state_json(&mut a) };
        assert!(j.contains("\"running\":false"));
        assert!(j.contains("\"node_port\":41000"));
    }
}
