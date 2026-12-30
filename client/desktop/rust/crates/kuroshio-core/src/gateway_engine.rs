//! 跨平台智能代理网关（:7898）+ AI 热连接池加速网关（:7899）+ 异构逃生竞速（:7895）。
//! 100% 基于 tokio + socket2 + reqwest，零 libc 平台硬耦合。

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use url::Url;

use crate::config::PortConfig;
use crate::platform::configure_tcp_keepalive;

const HEDGE_DELAY_MS: u64 = 1800;

const AI_HEDGE_SUFFIXES: &[&str] = &[
    "googleapis.com",
    "antigravity.google",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "openai.com",
    "chatgpt.com",
    "cursor.com",
    "cursor.sh",
    "githubcopilot.com",
    "openrouter.ai",
];

#[derive(Clone, Debug, Serialize)]
pub struct GatewayStatsSnapshot {
    pub running: bool,
    pub smart_port: u16,
    pub ai_accel_port: u16,
    pub hedge_port: u16,
    pub smart_active: u64,
    pub smart_total: u64,
    pub ai_active: u64,
    pub ai_total: u64,
    pub hedge_wins: u64,
    pub errors: u64,
    pub uptime_sec: u64,
}

#[derive(Default)]
struct Counters {
    smart_active: AtomicU64,
    smart_total: AtomicU64,
    ai_active: AtomicU64,
    ai_total: AtomicU64,
    hedge_wins: AtomicU64,
    errors: AtomicU64,
}

pub struct GatewayEngine {
    running: AtomicBool,
    counters: Arc<Counters>,
    started_at: Instant,
    ports: parking_lot::RwLock<PortConfig>,
    shutdown_tx: parking_lot::Mutex<Option<watch::Sender<bool>>>,
}

impl Default for GatewayEngine {
    fn default() -> Self {
        Self::new(PortConfig::default())
    }
}

impl GatewayEngine {
    pub fn new(ports: PortConfig) -> Self {
        Self {
            running: AtomicBool::new(false),
            counters: Arc::new(Counters::default()),
            started_at: Instant::now(),
            ports: parking_lot::RwLock::new(ports),
            shutdown_tx: parking_lot::Mutex::new(None),
        }
    }

    pub fn snapshot(&self) -> GatewayStatsSnapshot {
        let ports = self.ports.read().clone();
        GatewayStatsSnapshot {
            running: self.running.load(Ordering::Relaxed),
            smart_port: ports.smart_port,
            ai_accel_port: ports.ai_accel_port,
            hedge_port: ports.hedge_port,
            smart_active: self.counters.smart_active.load(Ordering::Relaxed),
            smart_total: self.counters.smart_total.load(Ordering::Relaxed),
            ai_active: self.counters.ai_active.load(Ordering::Relaxed),
            ai_total: self.counters.ai_total.load(Ordering::Relaxed),
            hedge_wins: self.counters.hedge_wins.load(Ordering::Relaxed),
            errors: self.counters.errors.load(Ordering::Relaxed),
            uptime_sec: self.started_at.elapsed().as_secs(),
        }
    }

    pub async fn start(&self, ports: PortConfig) -> Result<(), String> {
        self.stop();
        *self.ports.write() = ports.clone();
        let (tx, rx) = watch::channel(false);
        *self.shutdown_tx.lock() = Some(tx);

        let smart_listener = TcpListener::bind(("127.0.0.1", ports.smart_port))
            .await
            .map_err(|e| format!("绑定智能代理端口 :{} 失败: {}", ports.smart_port, e))?;
        let ai_listener = TcpListener::bind(("127.0.0.1", ports.ai_accel_port))
            .await
            .map_err(|e| format!("绑定 AI 热池端口 :{} 失败: {}", ports.ai_accel_port, e))?;

        let proxy_url = format!("http://127.0.0.1:{}", ports.mixed_port);
        let accel_client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(&proxy_url).map_err(|e| e.to_string())?)
            .pool_idle_timeout(Duration::from_secs(55))
            .pool_max_idle_per_host(8)
            .tcp_keepalive(Duration::from_secs(15))
            .tcp_keepalive_interval(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;

        self.running.store(true, Ordering::Relaxed);

        let c_smart = Arc::clone(&self.counters);
        let mut rx_smart = rx.clone();
        let p_smart = ports.clone();
        let started_smart = self.started_at;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx_smart.changed() => {
                        if *rx_smart.borrow() { break; }
                    }
                    accept_res = smart_listener.accept() => {
                        let Ok((stream, _)) = accept_res else { break; };
                        configure_tcp_keepalive(&stream);
                        let counters = Arc::clone(&c_smart);
                        let ps = p_smart.clone();
                        tokio::spawn(async move {
                            counters.smart_active.fetch_add(1, Ordering::Relaxed);
                            counters.smart_total.fetch_add(1, Ordering::Relaxed);
                            let res = handle_smart_conn(stream, ps, Arc::clone(&counters), started_smart).await;
                            if res.is_err() {
                                counters.errors.fetch_add(1, Ordering::Relaxed);
                            }
                            counters.smart_active.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                }
            }
        });

        let c_ai = Arc::clone(&self.counters);
        let mut rx_ai = rx;
        let p_ai = ports;
        let started_ai = self.started_at;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx_ai.changed() => {
                        if *rx_ai.borrow() { break; }
                    }
                    accept_res = ai_listener.accept() => {
                        let Ok((stream, _)) = accept_res else { break; };
                        configure_tcp_keepalive(&stream);
                        let counters = Arc::clone(&c_ai);
                        let client = accel_client.clone();
                        let pa = p_ai.clone();
                        tokio::spawn(async move {
                            counters.ai_active.fetch_add(1, Ordering::Relaxed);
                            counters.ai_total.fetch_add(1, Ordering::Relaxed);
                            let res = handle_accel_conn(stream, client, pa, Arc::clone(&counters), started_ai).await;
                            if res.is_err() {
                                counters.errors.fetch_add(1, Ordering::Relaxed);
                            }
                            counters.ai_active.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                }
            }
        });

        Ok(())
    }

    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(true);
        }
        self.running.store(false, Ordering::Relaxed);
    }
}

pub fn is_private_or_local_host(host: &str) -> bool {
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if bare == "localhost" || bare.ends_with(".local") || bare.ends_with(".lan") || bare.ends_with(".internal") {
        return true;
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
        };
    }
    false
}

pub fn is_ai_hedge_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    AI_HEDGE_SUFFIXES
        .iter()
        .any(|suf| h == *suf || h.ends_with(&format!(".{}", suf)))
}

/// 解析 `:7899` AI 热池加速路径（拒绝私网 IP / 非法主机，防 SSRF）。
pub fn parse_accel_target(path_and_query: &str) -> Result<String, String> {
    let raw = path_and_query.trim();
    if !raw.starts_with('/') {
        return Err("路径须以 / 开头".to_string());
    }
    let mapped = if let Some(rest) = raw.strip_prefix("/https/") {
        format!("https://{}", rest)
    } else if let Some(rest) = raw.strip_prefix("/openai/") {
        format!("https://api.openai.com/{}", rest)
    } else if let Some(rest) = raw.strip_prefix("/anthropic/") {
        format!("https://api.anthropic.com/{}", rest)
    } else if let Some(rest) = raw.strip_prefix("/claude/") {
        format!("https://api.anthropic.com/{}", rest)
    } else if let Some(rest) = raw.strip_prefix("/gemini/") {
        format!("https://generativelanguage.googleapis.com/{}", rest)
    } else if let Some(rest) = raw.strip_prefix("/openrouter/") {
        format!("https://openrouter.ai/api/{}", rest)
    } else {
        return Err(format!("不支持的加速路径前缀: {}", raw));
    };
    let parsed = Url::parse(&mapped).map_err(|e| format!("目标 URL 非法: {}", e))?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("AI 加速网关仅允许无 userinfo 的 https:// 目标".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "目标缺少主机名".to_string())?;
    if is_private_or_local_host(host) {
        return Err(format!("拒绝访问本地或私网地址: {}", host));
    }
    Ok(parsed.to_string())
}

fn split_host_port(target: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p_str)) = target.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            return (h.trim_matches(|c| c == '[' || c == ']').to_string(), p);
        }
    }
    (target.trim_matches(|c| c == '[' || c == ']').to_string(), default_port)
}

async fn connect_via_http_proxy(proxy_port: u16, target: &str) -> Result<TcpStream, String> {
    let mut upstream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .map_err(|e| e.to_string())?;
    configure_tcp_keepalive(&upstream);
    let req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: keep-alive\r\n\r\n",
        target, target
    );
    upstream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(&mut upstream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .map_err(|e| e.to_string())?;
    if !status_line.contains(" 200") {
        return Err(format!("上游 CONNECT 失败: {}", status_line.trim()));
    }
    loop {
        let mut hdr = String::new();
        let n = reader.read_line(&mut hdr).await.map_err(|e| e.to_string())?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }
    Ok(upstream)
}

async fn handle_smart_conn(
    stream: TcpStream,
    ports: PortConfig,
    counters: Arc<Counters>,
    started_at: Instant,
) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader
        .read_line(&mut req_line)
        .await
        .map_err(|e| e.to_string())?
        == 0
    {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        headers.push(line);
    }

    if method.eq_ignore_ascii_case("GET") && target.starts_with("/__kuroshio_gateway/overview") {
        let mut client = reader.into_inner();
        let body = serde_json::to_vec(&json!({
            "ok": true,
            "smart_port": ports.smart_port,
            "ai_accel_port": ports.ai_accel_port,
            "hedge_port": ports.hedge_port,
            "active_connections": counters.smart_active.load(Ordering::Relaxed),
            "total_requests": counters.smart_total.load(Ordering::Relaxed),
            "hedge_wins": counters.hedge_wins.load(Ordering::Relaxed),
            "uptime_sec": started_at.elapsed().as_secs(),
        }))
        .unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        client.write_all(resp.as_bytes()).await.map_err(|e| e.to_string())?;
        client.write_all(&body).await.map_err(|e| e.to_string())?;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443);
        let upstream = if is_private_or_local_host(&host) {
            let s = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| e.to_string())?;
            configure_tcp_keepalive(&s);
            s
        } else if is_ai_hedge_host(&host) && ports.hedge_port > 0 {
            let target_s = format!("{}:{}", host, port);
            let t_primary = target_s.clone();
            let t_hedge = target_s.clone();
            let primary = tokio::time::timeout(
                Duration::from_millis(HEDGE_DELAY_MS),
                connect_via_http_proxy(ports.mixed_port, &t_primary),
            )
            .await;
            match primary {
                Ok(Ok(s)) => s,
                _ => {
                    let s = connect_via_http_proxy(ports.hedge_port, &t_hedge).await?;
                    counters.hedge_wins.fetch_add(1, Ordering::Relaxed);
                    s
                }
            }
        } else {
            connect_via_http_proxy(ports.mixed_port, &format!("{}:{}", host, port)).await?
        };

        let mut client = reader.into_inner();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let mut up = upstream;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
        return Ok(());
    }

    // 普通 HTTP 代理转发至内置 Mihomo
    let mut body = Vec::new();
    if content_len > 0 && content_len <= 16 * 1024 * 1024 {
        body.resize(content_len, 0);
        reader.read_exact(&mut body).await.map_err(|e| e.to_string())?;
    }
    let mut up = TcpStream::connect(("127.0.0.1", ports.mixed_port))
        .await
        .map_err(|e| e.to_string())?;
    configure_tcp_keepalive(&up);
    up.write_all(req_line.as_bytes()).await.map_err(|e| e.to_string())?;
    for h in headers {
        up.write_all(h.as_bytes()).await.map_err(|e| e.to_string())?;
    }
    up.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
    if !body.is_empty() {
        up.write_all(&body).await.map_err(|e| e.to_string())?;
    }
    let mut client = reader.into_inner();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    Ok(())
}

async fn handle_accel_conn(
    stream: TcpStream,
    client: reqwest::Client,
    ports: PortConfig,
    counters: Arc<Counters>,
    started_at: Instant,
) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader
        .read_line(&mut req_line)
        .await
        .map_err(|e| e.to_string())?
        == 0
    {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method_str = parts[0].to_uppercase();
    let path = parts[1];

    let mut req_headers = Vec::new();
    let mut content_len: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kn = k.trim();
            let kv = v.trim();
            if kn.eq_ignore_ascii_case("content-length") {
                content_len = kv.parse().unwrap_or(0);
            }
            let low = kn.to_ascii_lowercase();
            if !matches!(
                low.as_str(),
                "host" | "connection" | "keep-alive" | "transfer-encoding" | "proxy-connection"
            ) {
                req_headers.push((kn.to_string(), kv.to_string()));
            }
        }
    }

    if path.starts_with("/__kuroshio_accel/health") {
        let mut sock = reader.into_inner();
        let body = serde_json::to_vec(&json!({
            "ok": true,
            "ai_accel_port": ports.ai_accel_port,
            "active_connections": counters.ai_active.load(Ordering::Relaxed),
            "total_requests": counters.ai_total.load(Ordering::Relaxed),
            "uptime_sec": started_at.elapsed().as_secs(),
        }))
        .unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await.map_err(|e| e.to_string())?;
        sock.write_all(&body).await.map_err(|e| e.to_string())?;
        return Ok(());
    }

    let target_url = match parse_accel_target(path) {
        Ok(u) => u,
        Err(err) => {
            let mut sock = reader.into_inner();
            let body = serde_json::to_vec(&json!({ "ok": false, "error": err })).unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(&body).await;
            return Ok(());
        }
    };

    let mut body = Vec::new();
    if content_len > 0 && content_len <= 32 * 1024 * 1024 {
        body.resize(content_len, 0);
        reader.read_exact(&mut body).await.map_err(|e| e.to_string())?;
    }

    let method = reqwest::Method::from_bytes(method_str.as_bytes()).map_err(|e| e.to_string())?;
    let mut rb = client.request(method, &target_url);
    for (k, v) in req_headers {
        rb = rb.header(&k, &v);
    }
    if !body.is_empty() {
        rb = rb.body(body);
    }

    let mut resp = rb.send().await.map_err(|e| e.to_string())?;
    let mut sock = reader.into_inner();
    let status = resp.status();
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("OK")
    );
    for (k, v) in resp.headers() {
        let low = k.as_str().to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "transfer-encoding" | "content-length" | "connection" | "keep-alive"
        ) {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            head.push_str(&format!("{}: {}\r\n", k.as_str(), vs));
        }
    }
    head.push_str("\r\n");
    sock.write_all(head.as_bytes()).await.map_err(|e| e.to_string())?;

    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if chunk.is_empty() {
            continue;
        }
        let sz = format!("{:X}\r\n", chunk.len());
        sock.write_all(sz.as_bytes()).await.map_err(|e| e.to_string())?;
        sock.write_all(&chunk).await.map_err(|e| e.to_string())?;
        sock.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
        sock.flush().await.map_err(|e| e.to_string())?;
    }
    sock.write_all(b"0\r\n\r\n").await.map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::find_available_loopback_port;

    #[test]
    fn accel_target_maps_aliases_and_blocks_ssrf() {
        assert_eq!(
            parse_accel_target("/openai/v1/chat/completions").unwrap(),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            parse_accel_target("/https/api.example.invalid/v1/models").unwrap(),
            "https://api.example.invalid/v1/models"
        );
        assert!(parse_accel_target("/https/127.0.0.1/secret").is_err());
        assert!(parse_accel_target("/https/169.254.169.254/latest").is_err());
        assert!(parse_accel_target("/https/user:pass@api.example.invalid/x").is_err());
        assert!(is_ai_hedge_host("daily-cloudcode-pa.googleapis.com"));
        assert!(!is_ai_hedge_host("video.example.invalid"));
    }

    #[tokio::test]
    async fn gateway_serves_overview_and_accel_health() {
        let smart_p = find_available_loopback_port(0).unwrap();
        let ai_p = find_available_loopback_port(0).unwrap();
        let ports = PortConfig {
            mixed_port: 17897,
            smart_port: smart_p,
            ai_accel_port: ai_p,
            hedge_port: 0,
            controller_port: 19090,
        };
        let eng = GatewayEngine::new(ports.clone());
        eng.start(ports).await.unwrap();

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let ov = client
            .get(format!("http://127.0.0.1:{}/__kuroshio_gateway/overview", smart_p))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        assert_eq!(ov["ok"], true);
        assert_eq!(ov["smart_port"], smart_p);

        let health = client
            .get(format!("http://127.0.0.1:{}/__kuroshio_accel/health", ai_p))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        assert_eq!(health["ok"], true);

        eng.stop();
    }
}
