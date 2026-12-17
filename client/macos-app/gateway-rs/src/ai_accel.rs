use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use bytes::{Buf, BytesMut};
use flate2::write::GzEncoder;
use flate2::Compression;
use parking_lot::Mutex;
use regex::Regex;
use rustls_pki_types::ServerName;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::{
    build_strict_tls_config, find_crlf, find_header_end, format_host_port, is_private_ip,
    parse_host_port, tune_tcp_stream, AppState, LogHub,
};

const IDLE_POOL_TTL: Duration = Duration::from_secs(55);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(3600);
const MAX_POOL_PER_HOST: usize = 8;
const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const MAX_JSON_TRANSFORM_BYTES: usize = 16 * 1024 * 1024;
const IMG_SLIM_MIN_BYTES: usize = 512 * 1024;
const GZIP_MIN_BYTES: usize = 32 * 1024;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

struct PooledConn {
    stream: TlsStream<TcpStream>,
    read_buf: BytesMut,
    last_used: Instant,
}

#[derive(Default)]
struct AccelStats {
    requests: AtomicU64,
    reused_connections: AtomicU64,
    new_connections: AtomicU64,
    prompt_cache_normalized: AtomicU64,
    img_slimmed: AtomicU64,
    img_bytes_saved: AtomicU64,
    gzip_requests: AtomicU64,
    gzip_bytes_saved: AtomicU64,
    gzip_fallbacks: AtomicU64,
    sse_streams: AtomicU64,
    sse_pings: AtomicU64,
    errors: AtomicU64,
}

pub struct AiAccelState {
    proxy_addr: Option<(String, u16)>,
    auto_gzip: bool,
    route_aliases: HashMap<String, (String, u16)>,
    log: Arc<LogHub>,
    pools: Mutex<HashMap<(String, u16), VecDeque<PooledConn>>>,
    no_gzip_hosts: Mutex<HashSet<String>>,
    tls_cfg: Arc<rustls::ClientConfig>,
    stats: AccelStats,
    started_at: Instant,
}

impl AiAccelState {
    pub fn new(
        proxy_addr: Option<(String, u16)>,
        auto_gzip: bool,
        raw_aliases: &HashMap<String, String>,
        log: Arc<LogHub>,
    ) -> Self {
        let mut route_aliases = HashMap::new();
        route_aliases.insert("anthropic".to_string(), ("api.anthropic.com".to_string(), 443));
        route_aliases.insert("openai".to_string(), ("api.openai.com".to_string(), 443));
        for (k, v) in raw_aliases {
            let name = k.trim().to_ascii_lowercase();
            if let Some(hp) = parse_host_port(v, 443) {
                if !name.is_empty() {
                    route_aliases.insert(name, hp);
                }
            }
        }
        Self {
            proxy_addr,
            auto_gzip,
            route_aliases,
            log,
            pools: Mutex::new(HashMap::new()),
            no_gzip_hosts: Mutex::new(HashSet::new()),
            tls_cfg: build_strict_tls_config(true),
            stats: AccelStats::default(),
            started_at: Instant::now(),
        }
    }

    pub fn status_value(&self, listen_host: &str, listen_port: u16) -> Value {
        let idle_total: usize = self.pools.lock().values().map(|v| v.len()).sum();
        let mut no_gz: Vec<String> = self.no_gzip_hosts.lock().iter().cloned().collect();
        no_gz.sort();
        let up_proxy = match &self.proxy_addr {
            Some((h, p)) => format!("{}:{}", h, p),
            None => "direct".to_string(),
        };
        json!({
            "ok": true,
            "listen": format!("{}:{}", listen_host, listen_port),
            "upstream_proxy": up_proxy,
            "uptime_sec": (self.started_at.elapsed().as_secs_f64() * 10.0).round() / 10.0,
            "pool_idle_conns": idle_total,
            "no_gzip_hosts": no_gz,
            "stats": {
                "requests": self.stats.requests.load(Ordering::Relaxed),
                "reused_connections": self.stats.reused_connections.load(Ordering::Relaxed),
                "new_connections": self.stats.new_connections.load(Ordering::Relaxed),
                "prompt_cache_normalized": self.stats.prompt_cache_normalized.load(Ordering::Relaxed),
                "img_slimmed": self.stats.img_slimmed.load(Ordering::Relaxed),
                "img_bytes_saved": self.stats.img_bytes_saved.load(Ordering::Relaxed),
                "gzip_requests": self.stats.gzip_requests.load(Ordering::Relaxed),
                "gzip_bytes_saved": self.stats.gzip_bytes_saved.load(Ordering::Relaxed),
                "gzip_fallbacks": self.stats.gzip_fallbacks.load(Ordering::Relaxed),
                "sse_streams": self.stats.sse_streams.load(Ordering::Relaxed),
                "sse_pings": self.stats.sse_pings.load(Ordering::Relaxed),
                "errors": self.stats.errors.load(Ordering::Relaxed),
            }
        })
    }

    async fn acquire(&self, host: &str, port: u16) -> Result<(PooledConn, bool), String> {
        let key = (host.to_string(), port);
        loop {
            let cand = self.pools.lock().get_mut(&key).and_then(|q| q.pop_back());
            let Some(mut pc) = cand else { break };
            if pc.last_used.elapsed() > IDLE_POOL_TTL || !pc.read_buf.is_empty() {
                continue;
            }
            if is_tls_conn_alive(&mut pc.stream).await {
                return Ok((pc, true));
            }
        }

        let tcp = match &self.proxy_addr {
            Some((ph, pp)) => {
                let p_addr = format_host_port(ph, *pp);
                let mut s = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&p_addr))
                    .await
                    .map_err(|_| format!("connect proxy {} timeout", p_addr))?
                    .map_err(|e| format!("connect proxy {} err: {}", p_addr, e))?;
                tune_tcp_stream(&s);
                let authority = format_host_port(host, port);
                let req = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", authority, authority);
                tokio::time::timeout(CONNECT_TIMEOUT, s.write_all(req.as_bytes()))
                    .await
                    .map_err(|_| "proxy CONNECT write timeout".to_string())?
                    .map_err(|e| format!("proxy CONNECT write err: {}", e))?;
                let mut rbuf = Vec::with_capacity(256);
                let mut tmp = [0u8; 2048];
                while find_header_end(&rbuf).is_none() {
                    let n = tokio::time::timeout(CONNECT_TIMEOUT, s.read(&mut tmp))
                        .await
                        .map_err(|_| "proxy CONNECT read timeout".to_string())?
                        .map_err(|e| format!("proxy CONNECT read err: {}", e))?;
                    if n == 0 {
                        return Err("proxy closed during CONNECT".to_string());
                    }
                    rbuf.extend_from_slice(&tmp[..n]);
                    if rbuf.len() > 8192 {
                        return Err("proxy CONNECT response too large".to_string());
                    }
                }
                let sep = find_header_end(&rbuf).unwrap();
                let first = String::from_utf8_lossy(&rbuf[..sep])
                    .split("\r\n")
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !first.contains(" 200 ") && !first.ends_with(" 200") {
                    return Err(format!("proxy CONNECT rejected: {}", first));
                }
                s
            }
            None => {
                let t_addr = format_host_port(host, port);
                let s = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&t_addr))
                    .await
                    .map_err(|_| format!("connect {} timeout", t_addr))?
                    .map_err(|e| format!("connect {} err: {}", t_addr, e))?;
                tune_tcp_stream(&s);
                s
            }
        };

        let sni = ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid SNI host: {}", host))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_cfg));
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(sni, tcp))
            .await
            .map_err(|_| format!("TLS handshake {} timeout", host))?
            .map_err(|e| format!("TLS handshake {} err: {}", host, e))?;

        Ok((
            PooledConn {
                stream: tls,
                read_buf: BytesMut::with_capacity(8192),
                last_used: Instant::now(),
            },
            false,
        ))
    }

    async fn release(&self, host: &str, port: u16, mut pc: PooledConn) {
        if !pc.read_buf.is_empty() || !is_tls_conn_alive(&mut pc.stream).await {
            return;
        }
        pc.last_used = Instant::now();
        let mut pools = self.pools.lock();
        let q = pools.entry((host.to_string(), port)).or_default();
        while q.len() >= MAX_POOL_PER_HOST {
            q.pop_front();
        }
        q.push_back(pc);
    }
}

fn peek_socket_status(tcp: &TcpStream) -> i32 {
    let fd = tcp.as_raw_fd();
    let mut b = [0u8; 1];
    let ret = unsafe {
        libc::recv(
            fd,
            b.as_mut_ptr() as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if ret == 0 {
        -1
    } else if ret > 0 {
        1
    } else {
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
            0
        } else {
            -1
        }
    }
}

async fn is_tls_conn_alive(stream: &mut TlsStream<TcpStream>) -> bool {
    let status = {
        let (tcp, _) = stream.get_ref();
        peek_socket_status(tcp)
    };
    match status {
        0 => true,
        -1 => false,
        _ => {
            let mut b = [0u8; 1];
            matches!(
                tokio::time::timeout(Duration::from_millis(3), stream.read(&mut b)).await,
                Err(_)
            )
        }
    }
}

fn validate_public_host_port(authority: &str) -> Option<(String, u16)> {
    let s = authority.trim().to_ascii_lowercase();
    if s.is_empty() || s.contains('/') || s.contains('@') {
        return None;
    }
    let (raw_host, port) = if let Some((h, ps)) = s.rsplit_once(':') {
        let p = ps.parse::<u16>().ok()?;
        if p == 0 {
            return None;
        }
        (h, p)
    } else {
        (s.as_str(), 443)
    };
    let host = raw_host.trim_matches('.');
    if host.len() < 3 || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if host == "localhost"
        || host == "ip6-localhost"
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".internal")
    {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return None;
        }
    } else {
        for label in host.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return None;
            }
        }
    }
    Some((host.to_string(), port))
}

fn resolve_route(
    raw_path: &str,
    aliases: &HashMap<String, (String, u16)>,
) -> Option<(String, u16, String)> {
    let (path_raw, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_path, None),
    };
    let trimmed = path_raw.trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.splitn(3, '/').collect();
    let head = parts[0].to_ascii_lowercase();
    let (host, port, rest) = if let Some((h, p)) = aliases.get(&head) {
        let r = if parts.len() > 1 {
            format!("/{}", parts[1..].join("/"))
        } else {
            "/".to_string()
        };
        (h.clone(), *p, r)
    } else if head == "https" && parts.len() >= 2 {
        let (h, p) = validate_public_host_port(parts[1])?;
        let r = if parts.len() >= 3 {
            format!("/{}", parts[2])
        } else {
            "/".to_string()
        };
        (h, p, r)
    } else {
        return None;
    };
    let mut out_path = if rest.starts_with('/') {
        rest
    } else {
        format!("/{}", rest)
    };
    if let Some(q) = query {
        if !q.is_empty() {
            out_path.push('?');
            out_path.push_str(q);
        }
    }
    Some((host, port, out_path))
}

fn canonicalize_value_keys(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k, canonicalize_value_keys(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(canonicalize_value_keys).collect()),
        other => other,
    }
}

fn slim_image_bytes(raw: &[u8], max_px: u32) -> Option<(Vec<u8>, &'static str)> {
    if raw.len() < IMG_SLIM_MIN_BYTES || !Path::new("/usr/bin/sips").exists() {
        return None;
    }
    static RE_W: OnceLock<Regex> = OnceLock::new();
    static RE_H: OnceLock<Regex> = OnceLock::new();
    let re_w = RE_W.get_or_init(|| Regex::new(r"pixelWidth:\s*(\d+)").unwrap());
    let re_h = RE_H.get_or_init(|| Regex::new(r"pixelHeight:\s*(\d+)").unwrap());

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let td = std::env::temp_dir().join(format!("kuroshio-img-{}-{}", std::process::id(), nanos));
    fs::create_dir_all(&td).ok()?;
    let _ = fs::set_permissions(&td, fs::Permissions::from_mode(0o700));
    let in_p = td.join("in.img");
    let out_p = td.join("out.jpg");

    let res = (|| {
        fs::write(&in_p, raw).ok()?;
        let probe = StdCommand::new("/usr/bin/sips")
            .args(["-g", "pixelWidth", "-g", "pixelHeight"])
            .arg(&in_p)
            .output()
            .ok()?;
        if !probe.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&probe.stdout);
        let w: u32 = re_w.captures(&stdout).and_then(|c| c[1].parse().ok()).unwrap_or(0);
        let h: u32 = re_h.captures(&stdout).and_then(|c| c[1].parse().ok()).unwrap_or(0);
        if w.max(h) <= max_px && raw.len() <= 1024 * 1024 {
            return None;
        }
        let mut cmd = StdCommand::new("/usr/bin/sips");
        if w.max(h) > max_px {
            cmd.args(["-Z", &max_px.to_string()]);
        }
        cmd.args(["-s", "format", "jpeg", "-s", "formatOptions", "85"])
            .arg(&in_p)
            .arg("--out")
            .arg(&out_p);
        let out = cmd.output().ok()?;
        if !out.status.success() {
            return None;
        }
        let new_bytes = fs::read(&out_p).ok()?;
        if !new_bytes.is_empty() && new_bytes.len() < (raw.len() * 92) / 100 {
            Some((new_bytes, "image/jpeg"))
        } else {
            None
        }
    })();

    let _ = fs::remove_dir_all(&td);
    res
}

fn decode_b64_loose(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .ok()
}

fn walk_and_slim_images(node: &mut Value, max_px: u32, slimmed: &mut u64, saved: &mut u64) {
    static RE_DATA_URI: OnceLock<Regex> = OnceLock::new();
    let min_b64_len = (IMG_SLIM_MIN_BYTES * 13) / 10;

    match node {
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                walk_and_slim_images(item, max_px, slimmed, saved);
            }
        }
        Value::Object(map) => {
            let is_anthropic_img = map.get("type").and_then(|v| v.as_str()) == Some("image")
                && map
                    .get("source")
                    .and_then(|v| v.as_object())
                    .and_then(|s| s.get("type"))
                    .and_then(|v| v.as_str())
                    == Some("base64");
            if is_anthropic_img {
                if let Some(src) = map.get_mut("source").and_then(|v| v.as_object_mut()) {
                    if let Some(b64_s) = src.get("data").and_then(|v| v.as_str()) {
                        if b64_s.len() >= min_b64_len {
                            let old_len = b64_s.len();
                            if let Some(raw) = decode_b64_loose(b64_s) {
                                if let Some((new_raw, new_mime)) = slim_image_bytes(&raw, max_px) {
                                    let new_b64 =
                                        base64::engine::general_purpose::STANDARD.encode(&new_raw);
                                    let diff = old_len.saturating_sub(new_b64.len()) as u64;
                                    src.insert("data".to_string(), Value::String(new_b64));
                                    src.insert(
                                        "media_type".to_string(),
                                        Value::String(new_mime.to_string()),
                                    );
                                    *slimmed += 1;
                                    *saved += diff;
                                }
                            }
                        }
                    }
                }
                return;
            }

            let re_uri = RE_DATA_URI.get_or_init(|| {
                Regex::new(r"(?i)^data:image/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=\s]+)$")
                    .unwrap()
            });
            for key in ["url", "image_url"] {
                let replacement = map
                    .get(key)
                    .and_then(|v| v.as_str())
                    .filter(|s| s.starts_with("data:image/") && s.len() >= min_b64_len)
                    .and_then(|val_s| {
                        let cap = re_uri.captures(val_s)?;
                        let raw = decode_b64_loose(&cap[2])?;
                        let (new_raw, new_mime) = slim_image_bytes(&raw, max_px)?;
                        let new_uri = format!(
                            "data:{};base64,{}",
                            new_mime,
                            base64::engine::general_purpose::STANDARD.encode(&new_raw)
                        );
                        Some((new_uri.clone(), val_s.len().saturating_sub(new_uri.len()) as u64))
                    });
                if let Some((new_uri, diff)) = replacement {
                    map.insert(key.to_string(), Value::String(new_uri));
                    *slimmed += 1;
                    *saved += diff;
                }
            }

            for v in map.values_mut() {
                if v.is_object() || v.is_array() {
                    walk_and_slim_images(v, max_px, slimmed, saved);
                }
            }
        }
        _ => {}
    }
}

fn transform_json_payload(
    raw_body: Vec<u8>,
    raw_path: &str,
    up_path: &str,
    no_img_slim: bool,
) -> (Vec<u8>, u64, u64, u64) {
    let raw_len = raw_body.len();
    let Ok(mut val) = serde_json::from_slice::<Value>(&raw_body) else {
        return (raw_body, 0, 0, 0);
    };
    let Some(obj) = val.as_object_mut() else {
        return (raw_body, 0, 0, 0);
    };
    let mut mutated = false;
    let mut normalized = 0u64;
    let mut img_slimmed = 0u64;
    let mut img_saved = 0u64;

    if let Some(tools_val) = obj.get_mut("tools") {
        if tools_val.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
            let taken = std::mem::replace(tools_val, Value::Null);
            *tools_val = canonicalize_value_keys(taken);
            normalized = 1;
            mutated = true;
        }
    }

    if !no_img_slim && raw_len >= IMG_SLIM_MIN_BYTES {
        let max_px = if up_path.contains("/messages") || raw_path.starts_with("/anthropic") {
            1568
        } else {
            2048
        };
        walk_and_slim_images(&mut val, max_px, &mut img_slimmed, &mut img_saved);
        if img_slimmed > 0 {
            mutated = true;
        }
    }

    if mutated {
        if let Ok(out) = serde_json::to_vec(&val) {
            return (out, normalized, img_slimmed, img_saved);
        }
    }
    (raw_body, 0, 0, 0)
}

fn bind_listener(host: &str, port: u16) -> std::io::Result<TcpListener> {
    let ip: IpAddr = host
        .parse()
        .unwrap_or(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    let addr = SocketAddr::new(ip, port);
    let sock = match ip {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    sock.set_reuseaddr(true)?;
    sock.bind(addr)?;
    sock.listen(128)
}

pub async fn serve(state: Arc<AppState>) -> std::io::Result<()> {
    let listener = bind_listener(&state.cfg.host, state.cfg.accel_port)?;
    state.log.info(
        "ai_accel",
        format!(
            "listening on {}:{} (upstream_proxy={}, auto_gzip={})",
            state.cfg.host,
            state.cfg.accel_port,
            state
                .accel
                .proxy_addr
                .as_ref()
                .map(|(h, p)| format!("{}:{}", h, p))
                .unwrap_or_else(|| "direct".to_string()),
            state.accel.auto_gzip
        ),
    );
    let mut rx = state.shutdown_rx.clone();
    loop {
        tokio::select! {
            _ = rx.changed() => {
                if *rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_client(stream, st).await;
                        });
                    }
                    Err(e) => {
                        state.log.warn("ai_accel", format!("accept error: {}", e));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn write_json(stream: &mut TcpStream, status: u16, reason: &str, val: &Value) {
    let mut body = serde_json::to_vec_pretty(val).unwrap_or_else(|_| b"{}".to_vec());
    body.push(b'\n');
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
}

async fn read_line_buf<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    timeout: Duration,
) -> Result<Option<Vec<u8>>, ()> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find_crlf(buf) {
            return Ok(Some(buf.split_to(pos + 2).to_vec()));
        }
        if buf.len() > 65536 {
            return Err(());
        }
        match tokio::time::timeout(timeout, reader.read(&mut tmp)).await {
            Ok(Ok(0)) => return if buf.is_empty() { Ok(None) } else { Err(()) },
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            _ => return Err(()),
        }
    }
}

async fn read_exact_buf<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    mut need: usize,
    timeout: Duration,
) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(need.min(1024 * 1024));
    while need > 0 {
        if !buf.is_empty() {
            let take = need.min(buf.len());
            out.extend_from_slice(&buf.split_to(take));
            need -= take;
            continue;
        }
        let mut tmp = vec![0u8; need.min(65536)];
        match tokio::time::timeout(timeout, reader.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(()),
            Ok(Ok(n)) => {
                out.extend_from_slice(&tmp[..n]);
                need -= n;
            }
        }
    }
    Ok(out)
}

async fn read_chunked_body_buf<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    timeout: Duration,
) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        let Some(line) = read_line_buf(reader, buf, timeout).await? else {
            return Err(());
        };
        let size_s = std::str::from_utf8(line.split(|&b| b == b';').next().unwrap_or(b""))
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_s, 16).map_err(|_| ())?;
        if chunk_len == 0 {
            while let Some(tr) = read_line_buf(reader, buf, timeout).await? {
                if tr == b"\r\n" {
                    break;
                }
            }
            return Ok(out);
        }
        out.extend_from_slice(&read_exact_buf(reader, buf, chunk_len, timeout).await?);
        if read_exact_buf(reader, buf, 2, timeout).await? != b"\r\n" {
            return Err(());
        }
    }
}

struct ParsedRespHead {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    is_chunked: bool,
    content_len: Option<usize>,
    will_close: bool,
    is_sse: bool,
}

fn has_no_body(method: &str, status: u16) -> bool {
    method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
}

async fn send_and_read_head(
    pc: &mut PooledConn,
    method: &str,
    up_path: &str,
    headers: &[(String, String)],
    payload: &[u8],
) -> Result<ParsedRespHead, String> {
    let mut req = format!("{} {} HTTP/1.1\r\n", method, up_path);
    for (k, v) in headers {
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    req.push_str("\r\n");

    tokio::time::timeout(CONNECT_TIMEOUT, pc.stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "upstream write head timeout".to_string())?
        .map_err(|e| format!("upstream write head err: {}", e))?;
    if !payload.is_empty() {
        tokio::time::timeout(Duration::from_secs(300), pc.stream.write_all(payload))
            .await
            .map_err(|_| "upstream write body timeout".to_string())?
            .map_err(|e| format!("upstream write body err: {}", e))?;
    }
    pc.stream
        .flush()
        .await
        .map_err(|e| format!("upstream flush err: {}", e))?;

    let mut tmp = [0u8; 8192];
    while find_header_end(&pc.read_buf).is_none() {
        let n = tokio::time::timeout(STREAM_READ_TIMEOUT, pc.stream.read(&mut tmp))
            .await
            .map_err(|_| "upstream read head timeout".to_string())?
            .map_err(|e| format!("upstream read head err: {}", e))?;
        if n == 0 {
            return Err("upstream closed before response headers".to_string());
        }
        pc.read_buf.extend_from_slice(&tmp[..n]);
        if pc.read_buf.len() > 131072 {
            return Err("upstream response headers too large".to_string());
        }
    }

    let sep = find_header_end(&pc.read_buf).unwrap();
    let head_bytes = pc.read_buf.split_to(sep + 4);

    let mut hdr_slots = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut hdr_slots);
    match resp.parse(&head_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err("failed to parse upstream HTTP response".to_string()),
    }

    let status = resp.code.unwrap_or(0);
    let reason = resp.reason.unwrap_or("").to_string();
    let version_minor = resp.version.unwrap_or(1);

    let mut out_headers = Vec::new();
    let mut is_chunked = false;
    let mut content_len = None;
    let mut conn_hdr = String::new();
    let mut ctype = String::new();

    for h in resp.headers.iter() {
        let name = h.name.to_string();
        let val = String::from_utf8_lossy(h.value).into_owned();
        let nl = name.to_ascii_lowercase();
        if nl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        } else if nl == "content-length" {
            content_len = val.trim().parse().ok();
        } else if nl == "connection" {
            conn_hdr.push_str(&val.to_ascii_lowercase());
            conn_hdr.push(',');
        } else if nl == "content-type" {
            ctype = val.to_ascii_lowercase();
        }
        out_headers.push((name, val));
    }

    let will_close = if conn_hdr.contains("close") {
        true
    } else if version_minor == 0 {
        !conn_hdr.contains("keep-alive")
    } else {
        !is_chunked && content_len.is_none() && !has_no_body(method, status)
    };

    Ok(ParsedRespHead {
        status,
        reason,
        headers: out_headers,
        is_chunked,
        content_len,
        will_close,
        is_sse: status == 200 && ctype.contains("text/event-stream"),
    })
}

async fn write_client_chunk(client: &mut TcpStream, data: &[u8]) -> Result<(), ()> {
    if data.is_empty() {
        return Ok(());
    }
    client
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await
        .map_err(|_| ())?;
    client.write_all(data).await.map_err(|_| ())?;
    client.write_all(b"\r\n").await.map_err(|_| ())?;
    client.flush().await.map_err(|_| ())
}

async fn stream_sse_with_heartbeat(
    pc: &mut PooledConn,
    head: &ParsedRespHead,
    client: &mut TcpStream,
    accel: &AiAccelState,
    host: &str,
) -> bool {
    let heartbeat = b": kuroshio-keepalive\n\n";
    let res: Result<bool, ()> = async {
        let mut tmp = [0u8; 8192];
        if head.is_chunked {
            loop {
                let line = loop {
                    if let Some(pos) = find_crlf(&pc.read_buf) {
                        break pc.read_buf.split_to(pos + 2).to_vec();
                    }
                    match tokio::time::timeout(SSE_HEARTBEAT_INTERVAL, pc.stream.read(&mut tmp))
                        .await
                    {
                        Err(_) => {
                            write_client_chunk(client, heartbeat).await?;
                            accel.stats.sse_pings.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Ok(0)) | Ok(Err(_)) => return Ok(false),
                        Ok(Ok(n)) => pc.read_buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let size_s = std::str::from_utf8(line.split(|&b| b == b';').next().unwrap_or(b""))
                    .unwrap_or("")
                    .trim();
                let Ok(mut remain) = usize::from_str_radix(size_s, 16) else {
                    return Ok(false);
                };
                if remain == 0 {
                    loop {
                        match read_line_buf(&mut pc.stream, &mut pc.read_buf, Duration::from_secs(5))
                            .await
                        {
                            Ok(Some(tr)) if tr == b"\r\n" => break,
                            Ok(Some(_)) => continue,
                            _ => return Ok(false),
                        }
                    }
                    return Ok(true);
                }
                while remain > 0 {
                    if !pc.read_buf.is_empty() {
                        let take = remain.min(pc.read_buf.len());
                        let slice = pc.read_buf.split_to(take);
                        write_client_chunk(client, &slice).await?;
                        remain -= take;
                        continue;
                    }
                    let want = remain.min(tmp.len());
                    match tokio::time::timeout(
                        SSE_HEARTBEAT_INTERVAL,
                        pc.stream.read(&mut tmp[..want]),
                    )
                    .await
                    {
                        Err(_) => {
                            write_client_chunk(client, heartbeat).await?;
                            accel.stats.sse_pings.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Ok(0)) | Ok(Err(_)) => return Ok(false),
                        Ok(Ok(n)) => {
                            write_client_chunk(client, &tmp[..n]).await?;
                            remain -= n;
                        }
                    }
                }
                if read_exact_buf(&mut pc.stream, &mut pc.read_buf, 2, Duration::from_secs(10))
                    .await
                    .is_err()
                {
                    return Ok(false);
                }
            }
        } else if let Some(mut remain) = head.content_len {
            while remain > 0 {
                if !pc.read_buf.is_empty() {
                    let take = remain.min(pc.read_buf.len());
                    let slice = pc.read_buf.split_to(take);
                    write_client_chunk(client, &slice).await?;
                    remain -= take;
                    continue;
                }
                let want = remain.min(tmp.len());
                match tokio::time::timeout(
                    SSE_HEARTBEAT_INTERVAL,
                    pc.stream.read(&mut tmp[..want]),
                )
                .await
                {
                    Err(_) => {
                        write_client_chunk(client, heartbeat).await?;
                        accel.stats.sse_pings.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Ok(0)) | Ok(Err(_)) => return Ok(false),
                    Ok(Ok(n)) => {
                        write_client_chunk(client, &tmp[..n]).await?;
                        remain -= n;
                    }
                }
            }
            Ok(true)
        } else {
            if !pc.read_buf.is_empty() {
                let slice = pc.read_buf.split();
                write_client_chunk(client, &slice).await?;
            }
            loop {
                match tokio::time::timeout(SSE_HEARTBEAT_INTERVAL, pc.stream.read(&mut tmp)).await {
                    Err(_) => {
                        write_client_chunk(client, heartbeat).await?;
                        accel.stats.sse_pings.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Ok(0)) => return Ok(true),
                    Ok(Err(_)) => return Ok(false),
                    Ok(Ok(n)) => write_client_chunk(client, &tmp[..n]).await?,
                }
            }
        }
    }
    .await;

    match res {
        Ok(true) => client.write_all(b"0\r\n\r\n").await.is_ok() && client.flush().await.is_ok(),
        Ok(false) => {
            accel
                .log
                .warn("ai_accel", format!("Upstream SSE stream interrupted for {}", host));
            accel.stats.errors.fetch_add(1, Ordering::Relaxed);
            false
        }
        Err(_) => false,
    }
}

async fn handle_client(mut client: TcpStream, state: Arc<AppState>) {
    tune_tcp_stream(&client);
    let accel = &state.accel;
    let mut cbuf = BytesMut::with_capacity(8192);
    let mut tmp = [0u8; 8192];

    loop {
        while find_header_end(&cbuf).is_none() {
            match tokio::time::timeout(Duration::from_secs(60), client.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                Ok(Ok(n)) => {
                    cbuf.extend_from_slice(&tmp[..n]);
                    if cbuf.len() > 131072 {
                        return;
                    }
                }
            }
        }
        let sep = find_header_end(&cbuf).unwrap();
        let head_bytes = cbuf.split_to(sep + 4);
        let mut hdr_slots = [httparse::EMPTY_HEADER; 128];
        let mut req = httparse::Request::new(&mut hdr_slots);
        match req.parse(&head_bytes) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return,
        }
        let method = req.method.unwrap_or("GET").to_ascii_uppercase();
        let raw_path = req.path.unwrap_or("/").to_string();
        let mut client_close = req.version.unwrap_or(1) == 0;

        let mut req_headers = Vec::new();
        let mut is_chunked = false;
        let mut content_len: usize = 0;
        let mut ctype = String::new();
        let mut no_img_slim = false;
        let mut req_gzip_hdr = false;
        let mut already_encoded = false;

        for h in req.headers.iter() {
            let k = h.name.to_string();
            let v = String::from_utf8_lossy(h.value).into_owned();
            let kl = k.to_ascii_lowercase();
            if kl == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if kl == "content-length" {
                content_len = v.trim().parse().unwrap_or(0);
            } else if kl == "content-type" {
                ctype = v.to_ascii_lowercase();
            } else if kl == "x-kuroshio-no-img-slim" && v.trim() == "1" {
                no_img_slim = true;
            } else if kl == "x-kuroshio-gzip-req" && v.trim() == "1" {
                req_gzip_hdr = true;
            } else if kl == "content-encoding" && !v.trim().is_empty() {
                already_encoded = true;
            } else if kl == "connection" {
                let vl = v.to_ascii_lowercase();
                if vl.contains("close") {
                    client_close = true;
                } else if vl.contains("keep-alive") {
                    client_close = false;
                }
            }
            req_headers.push((k, v));
        }

        if method == "GET" && raw_path.split('?').next() == Some("/__ai_accel_status") {
            let st = accel.status_value(&state.cfg.host, state.cfg.accel_port);
            write_json(&mut client, 200, "OK", &st).await;
            return;
        }

        let Some((host, port, up_path)) = resolve_route(&raw_path, &accel.route_aliases) else {
            write_json(
                &mut client,
                400,
                "Bad Request",
                &json!({"ok": false, "error": "Invalid route; use /anthropic/..., /openai/..., or /https/<host>/..."}),
            )
            .await;
            return;
        };

        let raw_body = if is_chunked {
            match read_chunked_body_buf(&mut client, &mut cbuf, Duration::from_secs(120)).await {
                Ok(b) => b,
                Err(_) => return,
            }
        } else if content_len > 0 {
            match read_exact_buf(&mut client, &mut cbuf, content_len, Duration::from_secs(120))
                .await
            {
                Ok(b) => b,
                Err(_) => return,
            }
        } else {
            Vec::new()
        };

        accel.stats.requests.fetch_add(1, Ordering::Relaxed);

        let body_to_send = if ctype.contains("application/json")
            && !already_encoded
            && !raw_body.is_empty()
            && raw_body.len() <= MAX_JSON_TRANSFORM_BYTES
        {
            let rp = raw_path.clone();
            let up = up_path.clone();
            match tokio::task::spawn_blocking(move || {
                transform_json_payload(raw_body, &rp, &up, no_img_slim)
            })
            .await
            {
                Ok((out, norm, slim, saved)) => {
                    if norm > 0 {
                        accel.stats.prompt_cache_normalized.fetch_add(norm, Ordering::Relaxed);
                    }
                    if slim > 0 {
                        accel.stats.img_slimmed.fetch_add(slim, Ordering::Relaxed);
                        accel.stats.img_bytes_saved.fetch_add(saved, Ordering::Relaxed);
                    }
                    out
                }
                Err(_) => return,
            }
        } else {
            raw_body
        };

        let mut fwd_headers: Vec<(String, String)> = Vec::with_capacity(req_headers.len() + 4);
        for (k, v) in req_headers {
            let kl = k.to_ascii_lowercase();
            if HOP_BY_HOP.contains(&kl.as_str())
                || kl == "host"
                || kl == "content-length"
                || kl == "x-kuroshio-no-img-slim"
                || kl == "x-kuroshio-gzip-req"
            {
                continue;
            }
            fwd_headers.push((k, v));
        }
        fwd_headers.push((
            "Host".to_string(),
            if port == 443 {
                host.clone()
            } else {
                format!("{}:{}", host, port)
            },
        ));
        fwd_headers.push(("Connection".to_string(), "keep-alive".to_string()));

        let mut used_gzip = false;
        let mut send_payload = body_to_send.clone();
        if (req_gzip_hdr || accel.auto_gzip)
            && !already_encoded
            && body_to_send.len() >= GZIP_MIN_BYTES
            && !accel.no_gzip_hosts.lock().contains(&host)
        {
            let mut enc = GzEncoder::new(Vec::new(), Compression::new(5));
            if enc.write_all(&body_to_send).is_ok() {
                if let Ok(gz) = enc.finish() {
                    if gz.len() < (body_to_send.len() * 85) / 100 {
                        accel.stats.gzip_requests.fetch_add(1, Ordering::Relaxed);
                        accel
                            .stats
                            .gzip_bytes_saved
                            .fetch_add((body_to_send.len() - gz.len()) as u64, Ordering::Relaxed);
                        send_payload = gz;
                        used_gzip = true;
                        fwd_headers.push(("Content-Encoding".to_string(), "gzip".to_string()));
                    }
                }
            }
        }
        if !send_payload.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            fwd_headers.push(("Content-Length".to_string(), send_payload.len().to_string()));
        }

        let mut attempt_res: Option<(PooledConn, ParsedRespHead)> = None;
        for attempt in 0..2 {
            let (mut pc, was_reused) = match accel.acquire(&host, port).await {
                Ok(v) => v,
                Err(e) => {
                    accel
                        .log
                        .warn("ai_accel", format!("Upstream {}:{} error: {}", host, port, e));
                    break;
                }
            };
            if was_reused {
                accel.stats.reused_connections.fetch_add(1, Ordering::Relaxed);
            } else {
                accel.stats.new_connections.fetch_add(1, Ordering::Relaxed);
            }
            match send_and_read_head(&mut pc, &method, &up_path, &fwd_headers, &send_payload).await {
                Ok(head) => {
                    if used_gzip && matches!(head.status, 400 | 415 | 422) {
                        drop(pc);
                        accel.no_gzip_hosts.lock().insert(host.clone());
                        accel.stats.gzip_fallbacks.fetch_add(1, Ordering::Relaxed);
                        let mut plain_hdrs: Vec<(String, String)> = fwd_headers
                            .iter()
                            .filter(|(k, _)| {
                                !k.eq_ignore_ascii_case("content-encoding")
                                    && !k.eq_ignore_ascii_case("content-length")
                            })
                            .cloned()
                            .collect();
                        plain_hdrs.push(("Content-Length".to_string(), body_to_send.len().to_string()));
                        if let Ok((mut pc2, reused2)) = accel.acquire(&host, port).await {
                            if reused2 {
                                accel.stats.reused_connections.fetch_add(1, Ordering::Relaxed);
                            } else {
                                accel.stats.new_connections.fetch_add(1, Ordering::Relaxed);
                            }
                            if let Ok(head2) = send_and_read_head(
                                &mut pc2,
                                &method,
                                &up_path,
                                &plain_hdrs,
                                &body_to_send,
                            )
                            .await
                            {
                                attempt_res = Some((pc2, head2));
                            }
                        }
                        break;
                    }
                    attempt_res = Some((pc, head));
                    break;
                }
                Err(e) => {
                    drop(pc);
                    if was_reused && attempt == 0 {
                        continue;
                    }
                    accel
                        .log
                        .warn("ai_accel", format!("Upstream {}:{} error: {}", host, port, e));
                    break;
                }
            }
        }

        let Some((mut pc, head)) = attempt_res else {
            accel.stats.errors.fetch_add(1, Ordering::Relaxed);
            write_json(
                &mut client,
                502,
                "Bad Gateway",
                &json!({"ok": false, "error": format!("Upstream request to {} failed", host)}),
            )
            .await;
            return;
        };

        let reason = if head.reason.is_empty() {
            "OK"
        } else {
            head.reason.as_str()
        };

        if head.is_sse {
            accel.stats.sse_streams.fetch_add(1, Ordering::Relaxed);
            let mut resp_head = format!("HTTP/1.1 {} {}\r\n", head.status, reason);
            for (k, v) in &head.headers {
                let kl = k.to_ascii_lowercase();
                if HOP_BY_HOP.contains(&kl.as_str()) || kl == "content-length" {
                    continue;
                }
                resp_head.push_str(&format!("{}: {}\r\n", k, v));
            }
            resp_head.push_str("Transfer-Encoding: chunked\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\n");
            if client_close {
                resp_head.push_str("Connection: close\r\n");
            }
            resp_head.push_str("\r\n");
            if client.write_all(resp_head.as_bytes()).await.is_err() {
                return;
            }
            let sse_ok = stream_sse_with_heartbeat(&mut pc, &head, &mut client, accel, &host).await;
            if sse_ok && !head.will_close {
                accel.release(&host, port, pc).await;
            } else if !sse_ok {
                return;
            }
        } else {
            let body_res: Result<Vec<u8>, ()> = if has_no_body(&method, head.status) {
                Ok(Vec::new())
            } else if head.is_chunked {
                read_chunked_body_buf(&mut pc.stream, &mut pc.read_buf, STREAM_READ_TIMEOUT).await
            } else if let Some(n) = head.content_len {
                read_exact_buf(&mut pc.stream, &mut pc.read_buf, n, STREAM_READ_TIMEOUT).await
            } else {
                let mut out = pc.read_buf.split().to_vec();
                let mut rtmp = [0u8; 16384];
                loop {
                    match tokio::time::timeout(STREAM_READ_TIMEOUT, pc.stream.read(&mut rtmp)).await
                    {
                        Ok(Ok(0)) => break Ok(out),
                        Ok(Ok(n)) => out.extend_from_slice(&rtmp[..n]),
                        _ => break Err(()),
                    }
                }
            };
            let Ok(resp_body) = body_res else {
                accel.stats.errors.fetch_add(1, Ordering::Relaxed);
                write_json(
                    &mut client,
                    502,
                    "Bad Gateway",
                    &json!({"ok": false, "error": format!("Upstream body read from {} failed", host)}),
                )
                .await;
                return;
            };
            let mut resp_head = format!("HTTP/1.1 {} {}\r\n", head.status, reason);
            for (k, v) in &head.headers {
                let kl = k.to_ascii_lowercase();
                if HOP_BY_HOP.contains(&kl.as_str()) || kl == "content-length" {
                    continue;
                }
                resp_head.push_str(&format!("{}: {}\r\n", k, v));
            }
            resp_head.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
            if client_close {
                resp_head.push_str("Connection: close\r\n");
            }
            resp_head.push_str("\r\n");
            let write_ok = client.write_all(resp_head.as_bytes()).await.is_ok()
                && (method == "HEAD" || resp_body.is_empty() || client.write_all(&resp_body).await.is_ok())
                && client.flush().await.is_ok();
            if write_ok && !head.will_close {
                accel.release(&host, port, pc).await;
            }
            if !write_ok {
                return;
            }
        }

        if client_close {
            return;
        }
        if cbuf.is_empty() {
            cbuf.advance(0);
        }
    }
}
