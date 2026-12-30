//! 跨平台智能代理网关（:7898）+ AI 热连接池加速网关（:7899）+ 异构逃生竞速（:7895）。
//! 100% 基于 tokio + socket2 + reqwest，零 libc 平台硬耦合。

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use url::Url;

use crate::config::PortConfig;
use crate::platform::configure_tcp_keepalive;

const HEDGE_DELAY_MS: u64 = 1350;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CLIENT_HELLO_BYTES: usize = 64 * 1024;
const COPY_BUF_SIZE: usize = 128 * 1024;
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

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
            .tcp_nodelay(true)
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

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_http_head(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<Option<(String, Vec<u8>)>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let leftover = buf[pos + 4..].to_vec();
            return Ok(Some((head, leftover)));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("HTTP 请求头超出大小上限".to_string());
        }
        match tokio::time::timeout(timeout, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Ok(None),
        }
    }
}

async fn read_exact_with_leftover(
    stream: &mut TcpStream,
    mut leftover: Vec<u8>,
    content_len: usize,
) -> Result<Vec<u8>, String> {
    if content_len == 0 {
        return Ok(Vec::new());
    }
    if leftover.len() >= content_len {
        leftover.truncate(content_len);
        return Ok(leftover);
    }
    let need = content_len - leftover.len();
    leftover.resize(content_len, 0);
    let start = content_len - need;
    stream
        .read_exact(&mut leftover[start..])
        .await
        .map_err(|e| e.to_string())?;
    Ok(leftover)
}

async fn read_initial_client_payload(
    c_r: &mut OwnedReadHalf,
    mut buf: Vec<u8>,
    timeout: Duration,
) -> Option<Vec<u8>> {
    if buf.is_empty() {
        let mut first = vec![0u8; MAX_CLIENT_HELLO_BYTES];
        match tokio::time::timeout(timeout, c_r.read(&mut first)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return None,
            Err(_) => return Some(Vec::new()),
            Ok(Ok(n)) => {
                first.truncate(n);
                buf = first;
            }
        }
    }
    if buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
        let rec_len = (5 + u16::from_be_bytes([buf[3], buf[4]]) as usize).min(MAX_CLIENT_HELLO_BYTES);
        while buf.len() < rec_len {
            let need = rec_len - buf.len();
            let mut more = vec![0u8; need];
            match tokio::time::timeout(Duration::from_millis(200), c_r.read(&mut more)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(m)) => buf.extend_from_slice(&more[..m]),
            }
        }
    }
    Some(buf)
}

async fn copy_one_way(mut r: OwnedReadHalf, mut w: OwnedWriteHalf) {
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if w.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = w.shutdown().await;
}

async fn pipe_bidirectional(
    c_r: OwnedReadHalf,
    c_w: OwnedWriteHalf,
    u_r: OwnedReadHalf,
    u_w: OwnedWriteHalf,
) {
    let mut t1 = tokio::spawn(copy_one_way(c_r, u_w));
    let mut t2 = tokio::spawn(copy_one_way(u_r, c_w));
    tokio::select! {
        _ = &mut t1 => {
            let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut t2).await;
            t2.abort();
        }
        _ = &mut t2 => {
            let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut t1).await;
            t1.abort();
        }
    }
}

async fn connect_via_http_proxy(
    proxy_port: u16,
    target: &str,
) -> Result<(OwnedReadHalf, OwnedWriteHalf, Vec<u8>), String> {
    let upstream = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", proxy_port)),
    )
    .await
    .map_err(|_| format!("连接上游代理 :{} 超时", proxy_port))?
    .map_err(|e| e.to_string())?;
    configure_tcp_keepalive(&upstream);
    let (mut u_r, mut u_w) = upstream.into_split();
    let req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: keep-alive\r\n\r\n",
        target, target
    );
    u_w.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut rbuf = Vec::with_capacity(512);
    let mut tmp = [0u8; 4096];
    let sep = loop {
        if let Some(pos) = find_header_end(&rbuf) {
            break pos;
        }
        if rbuf.len() > 8192 {
            return Err("上游 CONNECT 响应头过长".to_string());
        }
        match tokio::time::timeout(Duration::from_secs(15), u_r.read(&mut tmp)).await {
            Ok(Ok(0)) => return Err("上游 CONNECT 连接提前关闭".to_string()),
            Ok(Ok(n)) => rbuf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("上游 CONNECT 响应超时".to_string()),
        }
    };
    let status_line = String::from_utf8_lossy(&rbuf[..sep])
        .split("\r\n")
        .next()
        .unwrap_or("")
        .to_string();
    if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
        return Err(format!("上游 CONNECT 失败: {}", status_line.trim()));
    }
    let extra = rbuf[sep + 4..].to_vec();
    Ok((u_r, u_w, extra))
}

async fn read_first_up(u_r: &mut OwnedReadHalf, fb_timeout: Duration) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; 65536];
    match tokio::time::timeout(fb_timeout, u_r.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            Ok(buf)
        }
        Ok(Ok(_)) => Err("上游首字节返回 EOF".to_string()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("等待上游首字节超时".to_string()),
    }
}

async fn dial_hedge_leg(
    proxy_port: u16,
    target: String,
    initial_buf: Vec<u8>,
    fb_timeout: Duration,
) -> Result<(OwnedReadHalf, OwnedWriteHalf, Vec<u8>), String> {
    let (mut u_r, mut u_w, extra) = connect_via_http_proxy(proxy_port, &target).await?;
    if !initial_buf.is_empty() {
        u_w.write_all(&initial_buf)
            .await
            .map_err(|e| e.to_string())?;
    }
    let first_up = if !extra.is_empty() {
        extra
    } else {
        read_first_up(&mut u_r, fb_timeout).await?
    };
    Ok((u_r, u_w, first_up))
}

async fn handle_smart_conn(
    mut stream: TcpStream,
    ports: PortConfig,
    counters: Arc<Counters>,
    started_at: Instant,
) -> Result<(), String> {
    let Some((raw_head, leftover)) = read_http_head(&mut stream, Duration::from_secs(15)).await?
    else {
        return Ok(());
    };
    let mut lines = raw_head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(());
    };
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        headers.push(line.to_string());
    }

    if method.eq_ignore_ascii_case("GET") && target.starts_with("/__kuroshio_gateway/overview") {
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
        stream.write_all(resp.as_bytes()).await.map_err(|e| e.to_string())?;
        stream.write_all(&body).await.map_err(|e| e.to_string())?;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443);
        let target_s = if host.contains(':') {
            format!("[{}]:{}", host, port)
        } else {
            format!("{}:{}", host, port)
        };
        // 立即返回 200 建立流水线，消除串行等待上游 CONNECT 的额外 RTT
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let (mut c_r, mut c_w) = stream.into_split();

        if is_private_or_local_host(&host) || !host.contains('.') {
            let (d_res, init_opt) = tokio::join!(
                tokio::time::timeout(
                    Duration::from_secs(5),
                    TcpStream::connect((host.as_str(), port))
                ),
                read_initial_client_payload(&mut c_r, leftover, Duration::from_millis(100))
            );
            let direct = d_res
                .map_err(|_| format!("直连 {} 超时", target_s))?
                .map_err(|e| e.to_string())?;
            configure_tcp_keepalive(&direct);
            let Some(init_buf) = init_opt else {
                return Ok(());
            };
            let (u_r, mut u_w) = direct.into_split();
            if !init_buf.is_empty() {
                u_w.write_all(&init_buf).await.map_err(|e| e.to_string())?;
            }
            pipe_bidirectional(c_r, c_w, u_r, u_w).await;
            return Ok(());
        }

        if is_ai_hedge_host(&host) && ports.hedge_port > 0 {
            let Some(init_buf) =
                read_initial_client_payload(&mut c_r, leftover, Duration::from_millis(100)).await
            else {
                return Ok(());
            };
            if init_buf.first() == Some(&0x16) {
                let fb_timeout = Duration::from_secs(15);
                let mut primary_fut = Box::pin(dial_hedge_leg(
                    ports.mixed_port,
                    target_s.clone(),
                    init_buf.clone(),
                    fb_timeout,
                ));
                let winner = tokio::select! {
                    p_res = &mut primary_fut => {
                        match p_res {
                            Ok(leg) => Ok((leg, false)),
                            Err(_) => {
                                dial_hedge_leg(ports.hedge_port, target_s, init_buf, fb_timeout)
                                    .await
                                    .map(|leg| (leg, true))
                            }
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(HEDGE_DELAY_MS)) => {
                        let mut hedge_fut = Box::pin(dial_hedge_leg(
                            ports.hedge_port,
                            target_s,
                            init_buf,
                            fb_timeout,
                        ));
                        tokio::select! {
                            p_res = &mut primary_fut => {
                                match p_res {
                                    Ok(leg) => Ok((leg, false)),
                                    Err(_) => hedge_fut.await.map(|leg| (leg, true)),
                                }
                            }
                            h_res = &mut hedge_fut => {
                                match h_res {
                                    Ok(leg) => Ok((leg, true)),
                                    Err(_) => primary_fut.await.map(|leg| (leg, false)),
                                }
                            }
                        }
                    }
                };
                let ((u_r, u_w, first_up), hedge_won) = winner?;
                if hedge_won {
                    counters.hedge_wins.fetch_add(1, Ordering::Relaxed);
                }
                c_w.write_all(&first_up).await.map_err(|e| e.to_string())?;
                pipe_bidirectional(c_r, c_w, u_r, u_w).await;
                return Ok(());
            }

            let (u_r, mut u_w, extra) = connect_via_http_proxy(ports.mixed_port, &target_s).await?;
            if !init_buf.is_empty() {
                u_w.write_all(&init_buf).await.map_err(|e| e.to_string())?;
            }
            if !extra.is_empty() {
                c_w.write_all(&extra).await.map_err(|e| e.to_string())?;
            }
            pipe_bidirectional(c_r, c_w, u_r, u_w).await;
            return Ok(());
        }

        let (u_r, mut u_w, extra) = connect_via_http_proxy(ports.mixed_port, &target_s).await?;
        if !leftover.is_empty() {
            u_w.write_all(&leftover).await.map_err(|e| e.to_string())?;
        }
        if !extra.is_empty() {
            c_w.write_all(&extra).await.map_err(|e| e.to_string())?;
        }
        pipe_bidirectional(c_r, c_w, u_r, u_w).await;
        return Ok(());
    }

    // 普通 HTTP 代理转发至内置 Mihomo（完整保留 leftover 字节）
    let body = if content_len > 0 && content_len <= 16 * 1024 * 1024 {
        read_exact_with_leftover(&mut stream, leftover, content_len).await?
    } else {
        leftover
    };
    let mut up = TcpStream::connect(("127.0.0.1", ports.mixed_port))
        .await
        .map_err(|e| e.to_string())?;
    configure_tcp_keepalive(&up);
    up.write_all(req_line.as_bytes()).await.map_err(|e| e.to_string())?;
    up.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
    for h in headers {
        up.write_all(h.as_bytes()).await.map_err(|e| e.to_string())?;
        up.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
    }
    up.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
    if !body.is_empty() {
        up.write_all(&body).await.map_err(|e| e.to_string())?;
    }
    let (c_r, c_w) = stream.into_split();
    let (u_r, u_w) = up.into_split();
    pipe_bidirectional(c_r, c_w, u_r, u_w).await;
    Ok(())
}

async fn handle_accel_conn(
    mut stream: TcpStream,
    client: reqwest::Client,
    ports: PortConfig,
    counters: Arc<Counters>,
    started_at: Instant,
) -> Result<(), String> {
    let Some((raw_head, leftover)) = read_http_head(&mut stream, Duration::from_secs(15)).await?
    else {
        return Ok(());
    };
    let mut lines = raw_head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(());
    };
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method_str = parts[0].to_uppercase();
    let path = parts[1];

    let mut req_headers = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if line.is_empty() {
            continue;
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
        stream.write_all(resp.as_bytes()).await.map_err(|e| e.to_string())?;
        stream.write_all(&body).await.map_err(|e| e.to_string())?;
        return Ok(());
    }

    let target_url = match parse_accel_target(path) {
        Ok(u) => u,
        Err(err) => {
            let body = serde_json::to_vec(&json!({ "ok": false, "error": err })).unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            return Ok(());
        }
    };

    let body = if content_len > 0 && content_len <= 32 * 1024 * 1024 {
        read_exact_with_leftover(&mut stream, leftover, content_len).await?
    } else {
        Vec::new()
    };

    let method = reqwest::Method::from_bytes(method_str.as_bytes()).map_err(|e| e.to_string())?;
    let mut rb = client.request(method, &target_url);
    for (k, v) in req_headers {
        rb = rb.header(&k, &v);
    }
    if !body.is_empty() {
        rb = rb.body(body);
    }

    let mut resp = rb.send().await.map_err(|e| e.to_string())?;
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
    stream.write_all(head.as_bytes()).await.map_err(|e| e.to_string())?;

    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if chunk.is_empty() {
            continue;
        }
        let sz = format!("{:X}\r\n", chunk.len());
        stream.write_all(sz.as_bytes()).await.map_err(|e| e.to_string())?;
        stream.write_all(&chunk).await.map_err(|e| e.to_string())?;
        stream.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
    }
    stream.write_all(b"0\r\n\r\n").await.map_err(|e| e.to_string())?;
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

    async fn spawn_mock_connect_proxy(
        reply_payload: Option<&'static [u8]>,
        stall_after_connect: bool,
    ) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else {
                return Vec::new();
            };
            let Some((_, leftover)) = read_http_head(&mut s, Duration::from_secs(5))
                .await
                .unwrap()
            else {
                return Vec::new();
            };
            let _ = s
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let mut got = leftover;
            let mut tmp = [0u8; 4096];
            if stall_after_connect {
                let _ = tokio::time::timeout(Duration::from_secs(4), s.read(&mut tmp)).await;
                tokio::time::sleep(Duration::from_secs(4)).await;
                return got;
            }
            if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await {
                if n > 0 {
                    got.extend_from_slice(&tmp[..n]);
                }
            }
            if let Some(payload) = reply_payload {
                let _ = s.write_all(payload).await;
            }
            got
        });
        (port, handle)
    }

    #[tokio::test]
    async fn connect_preserves_leftover_bytes() {
        let (mock_port, srv) = spawn_mock_connect_proxy(Some(b"pong-ok"), false).await;
        let smart_p = find_available_loopback_port(0).unwrap();
        let ai_p = find_available_loopback_port(0).unwrap();
        let ports = PortConfig {
            mixed_port: mock_port,
            smart_port: smart_p,
            ai_accel_port: ai_p,
            hedge_port: 0,
            controller_port: 19090,
        };
        let eng = GatewayEngine::new(ports.clone());
        eng.start(ports).await.unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", smart_p)).await.unwrap();
        // 将 CONNECT 请求与后续载荷合并在同一次 write 中发送，验证不丢字节
        c.write_all(b"CONNECT non-ai.example.invalid:443 HTTP/1.1\r\nHost: non-ai.example.invalid:443\r\n\r\nHELLO-LEFTOVER")
            .await
            .unwrap();
        let Some((_, mut cli_left)) = read_http_head(&mut c, Duration::from_secs(3))
            .await
            .unwrap()
        else {
            panic!("missing CONNECT 200");
        };
        if cli_left.len() < 7 {
            let mut rest = vec![0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(2), c.read(&mut rest))
                .await
                .unwrap()
                .unwrap();
            cli_left.extend_from_slice(&rest[..n]);
        }
        assert_eq!(&cli_left, b"pong-ok");
        let received = srv.await.unwrap();
        assert_eq!(received, b"HELLO-LEFTOVER");
        eng.stop();
    }

    #[tokio::test]
    async fn hedged_ai_race_triggers_on_stalled_primary_and_skips_on_fast_primary() {
        // 构造合法的最小 TLS ClientHello 记录头（type=0x16, version=0x0303, len=5）
        let fake_client_hello = b"\x16\x03\x03\x00\x05hello";

        // 场景 A：主路秒回 200 但不回 ServerHello，逃生端口在 ~1.35s 胜出
        let (primary_p, _p_srv) = spawn_mock_connect_proxy(None, true).await;
        let (hedge_p, h_srv) =
            spawn_mock_connect_proxy(Some(b"\x16\x03\x03ok-hedge"), false).await;
        let smart_p = find_available_loopback_port(0).unwrap();
        let ai_p = find_available_loopback_port(0).unwrap();
        let ports = PortConfig {
            mixed_port: primary_p,
            smart_port: smart_p,
            ai_accel_port: ai_p,
            hedge_port: hedge_p,
            controller_port: 19090,
        };
        let eng = GatewayEngine::new(ports.clone());
        eng.start(ports).await.unwrap();

        let t0 = Instant::now();
        let mut c = TcpStream::connect(("127.0.0.1", smart_p)).await.unwrap();
        c.write_all(b"CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:443\r\n\r\n")
            .await
            .unwrap();
        let Some((_, _)) = read_http_head(&mut c, Duration::from_secs(2))
            .await
            .unwrap()
        else {
            panic!("missing 200");
        };
        c.write_all(fake_client_hello).await.unwrap();
        let mut resp = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(4), c.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(&resp[..n], b"\x16\x03\x03ok-hedge");
        assert!(elapsed >= Duration::from_millis(1200) && elapsed < Duration::from_secs(4));
        assert_eq!(eng.snapshot().hedge_wins, 1);
        assert_eq!(h_srv.await.unwrap(), fake_client_hello);

        // 场景 B：主路立即回 ServerHello，不触发逃生
        let (fast_p, _fast_srv) =
            spawn_mock_connect_proxy(Some(b"\x16\x03\x03ok-primary"), false).await;
        let (unused_hedge_p, _unused_srv) =
            spawn_mock_connect_proxy(Some(b"\x16\x03\x03should-not-win"), false).await;
        let smart_p2 = find_available_loopback_port(0).unwrap();
        let ai_p2 = find_available_loopback_port(0).unwrap();
        let ports2 = PortConfig {
            mixed_port: fast_p,
            smart_port: smart_p2,
            ai_accel_port: ai_p2,
            hedge_port: unused_hedge_p,
            controller_port: 19090,
        };
        let eng2 = GatewayEngine::new(ports2.clone());
        eng2.start(ports2).await.unwrap();
        let mut c2 = TcpStream::connect(("127.0.0.1", smart_p2)).await.unwrap();
        c2.write_all(b"CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:443\r\n\r\n")
            .await
            .unwrap();
        let _ = read_http_head(&mut c2, Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        c2.write_all(fake_client_hello).await.unwrap();
        let mut resp2 = vec![0u8; 64];
        let n2 = tokio::time::timeout(Duration::from_secs(2), c2.read(&mut resp2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resp2[..n2], b"\x16\x03\x03ok-primary");
        assert_eq!(eng2.snapshot().hedge_wins, 0);

        eng.stop();
        eng2.stop();
    }
}
