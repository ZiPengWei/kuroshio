use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use regex::Regex;
use rustls_pki_types::ServerName;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::{
    build_insecure_tls_config, expand_home, find_header_end, format_host_port, ip_in_cidr,
    is_private_ip, is_tcp_port_open, parse_host_port, tune_tcp_stream, AppState, LogHub,
    RuntimeConfig,
};

const NEVER_BYPASS_AS_DOMESTIC: &[&str] = &[
    ".googleapis.cn",
    ".gstatic.cn",
    ".google.cn",
    ".googlecnapps.cn",
    ".googledownloads.cn",
    ".gvt1-cn.com",
    ".gvt2-cn.com",
];

const STATIC_BYPASS_SUFFIXES: &[&str] = &[
    "localhost",
    ".local",
    ".lan",
    ".internal",
    ".home.arpa",
    ".cn",
    ".qq.com",
    ".wechat.com",
    ".weixin.qq.com",
    ".dingtalk.com",
    ".aliyun.com",
    ".aliyuncs.com",
    ".alibabacloud.com",
    ".feishu.cn",
    ".feishucdn.com",
    ".doubao.com",
    ".bytedance.com",
    ".baidu.com",
    ".taobao.com",
    ".tmall.com",
    ".alipay.com",
    ".jd.com",
    ".163.com",
    ".126.net",
    ".bilibili.com",
    ".hdslb.com",
    ".xiaohongshu.com",
];

const NEVER_DIRECT_SUFFIXES: &[&str] = &[
    ".googleapis.com",
    ".google.com",
    ".antigravity.google",
    ".google.dev",
    ".ai.dev",
    ".deepmind.google",
    ".labs.google",
    ".notebooklm.google",
    ".anthropic.com",
    ".claude.ai",
    ".claude.com",
    ".claudeusercontent.com",
    ".openai.com",
    ".chatgpt.com",
    ".oaistatic.com",
    ".oaiusercontent.com",
    ".sora.com",
    ".x.ai",
    ".grok.com",
    ".openrouter.ai",
    ".perplexity.ai",
    ".pplx.ai",
    ".cursor.sh",
    ".cursor.com",
    ".cursorapi.com",
    ".cursor-cdn.com",
    ".codeium.com",
    ".windsurf.com",
    ".githubcopilot.com",
    ".groq.com",
    ".mistral.ai",
    ".cohere.com",
    ".together.ai",
    ".fireworks.ai",
    ".cerebras.ai",
    ".huggingface.co",
    ".hf.co",
];

const LEARNED_AI_RULESET_REL: &[&str] = &[
    "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/ruleset/kuroshio-ai-landing.yaml",
    "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/ruleset/kuroshio-ai-relay.yaml",
];

const PROBE_TARGETS: &[(&str, u16)] = &[("cp.cloudflare.com", 443), ("www.gstatic.com", 443)];

const ORIGIN_HEADER_HINTS: &[&[u8]] = &[
    b"date:",
    b"server:",
    b"content-type:",
    b"content-length:",
    b"location:",
    b"via:",
    b"cf-ray:",
    b"x-request-id:",
];

const MAX_BUFFER_BYTES: usize = 65536;
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(3600);
const PORT_CLOSED_COOLDOWN: Duration = Duration::from_millis(1500);
const PROXY_UNHEALTHY_COOLDOWN: Duration = Duration::from_secs(10);
const HOST_DIRECT_TTL: Duration = Duration::from_secs(120);
const SCUTIL_CACHE_TTL: Duration = Duration::from_secs(15);
const LEARNED_AI_CACHE_TTL: Duration = Duration::from_secs(60);

struct LearnedAiCache {
    hosts: HashSet<String>,
    loaded_at: Option<Instant>,
}

#[derive(Default)]
struct ProxyStats {
    proxied: AtomicU64,
    hedged_wins: AtomicU64,
    direct_bypass: AtomicU64,
    fallback_direct: AtomicU64,
    failed: AtomicU64,
    ai_proxied: AtomicU64,
    ai_active: AtomicU64,
}

struct AiActiveGuard<'a>(Option<&'a AtomicU64>);

impl<'a> AiActiveGuard<'a> {
    fn new(counter: &'a AtomicU64, is_ai: bool) -> Self {
        if is_ai {
            counter.fetch_add(1, Ordering::Relaxed);
            Self(Some(counter))
        } else {
            Self(None)
        }
    }
}

impl Drop for AiActiveGuard<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.0 {
            c.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CircuitState {
    Healthy,
    PortClosed,
    ProxyUnhealthy,
    HalfOpen,
}

impl CircuitState {
    fn as_str(self) -> &'static str {
        match self {
            CircuitState::Healthy => "healthy",
            CircuitState::PortClosed => "port_closed",
            CircuitState::ProxyUnhealthy => "proxy_unhealthy",
            CircuitState::HalfOpen => "half_open",
        }
    }
}

struct InnerState {
    circuit: CircuitState,
    open_until: Option<Instant>,
    host_direct_cache: HashMap<String, Instant>,
    consecutive_probe_failures: u32,
    last_probe_at: Option<Instant>,
    cached_upstream: Option<(String, u16)>,
    cached_exceptions: Vec<String>,
    scutil_last_at: Option<Instant>,
}

pub struct UpstreamManager {
    listen_host: String,
    listen_port: u16,
    fixed_upstream: Option<(String, u16)>,
    candidate_ports: Vec<u16>,
    hedged_upstream: Option<(String, u16)>,
    hedge_delay: Duration,
    extra_no_proxy: Vec<String>,
    base_domain: String,
    log: Arc<LogHub>,
    inner: Mutex<InnerState>,
    scutil_lock: AsyncMutex<()>,
    probe_running: AtomicBool,
    stats: ProxyStats,
    started_at: Instant,
    learned_cache: Mutex<LearnedAiCache>,
    insecure_tls: Arc<rustls::ClientConfig>,
}

impl UpstreamManager {
    pub fn new(cfg: &RuntimeConfig, log: Arc<LogHub>) -> Self {
        let candidate_ports: Vec<u16> = cfg
            .client
            .upstream_ports
            .iter()
            .copied()
            .filter(|&p| p != cfg.smart_port && p > 0)
            .collect();
        let fallback_port = candidate_ports.first().copied().unwrap_or(7897);
        let initial_up = cfg
            .fixed_upstream
            .clone()
            .unwrap_or_else(|| ("127.0.0.1".to_string(), fallback_port));
        Self {
            listen_host: cfg.host.clone(),
            listen_port: cfg.smart_port,
            fixed_upstream: cfg.fixed_upstream.clone(),
            candidate_ports: if candidate_ports.is_empty() {
                vec![7897, 7890]
            } else {
                candidate_ports
            },
            hedged_upstream: cfg.hedge_addr.clone(),
            hedge_delay: Duration::from_secs_f64(cfg.hedge_delay_sec.max(0.1)),
            extra_no_proxy: cfg.client.extra_no_proxy.clone(),
            base_domain: cfg.client.base_domain.trim().trim_start_matches('.').to_ascii_lowercase(),
            log,
            inner: Mutex::new(InnerState {
                circuit: CircuitState::Healthy,
                open_until: None,
                host_direct_cache: HashMap::new(),
                consecutive_probe_failures: 0,
                last_probe_at: None,
                cached_upstream: Some(initial_up),
                cached_exceptions: Vec::new(),
                scutil_last_at: None,
            }),
            scutil_lock: AsyncMutex::new(()),
            probe_running: AtomicBool::new(false),
            stats: ProxyStats::default(),
            started_at: Instant::now(),
            learned_cache: Mutex::new(LearnedAiCache {
                hosts: HashSet::new(),
                loaded_at: None,
            }),
            insecure_tls: build_insecure_tls_config(),
        }
    }

    fn is_self_target(&self, host: &str, port: u16) -> bool {
        if port != self.listen_port {
            return false;
        }
        let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        h == "127.0.0.1"
            || h == "localhost"
            || h == "::1"
            || h == self.listen_host.to_ascii_lowercase()
    }

    fn is_learned_ai_host(&self, normalized_host: &str) -> bool {
        let mut cache = self.learned_cache.lock();
        let fresh = cache
            .loaded_at
            .map(|t| t.elapsed() < LEARNED_AI_CACHE_TTL)
            .unwrap_or(false);
        if !fresh {
            let mut set = HashSet::new();
            for rel in LEARNED_AI_RULESET_REL {
                let p = expand_home(rel);
                if let Ok(txt) = fs::read_to_string(&p) {
                    for ln in txt.lines() {
                        let s = ln.trim();
                        if let Some(rest) = s.strip_prefix("- ") {
                            let dom = rest
                                .trim()
                                .trim_matches(|c| c == '"' || c == '\'')
                                .trim_start_matches("+.")
                                .to_ascii_lowercase();
                            if !dom.is_empty() && !dom.ends_with(".local") && dom.contains('.') {
                                set.insert(dom);
                            }
                        }
                    }
                }
            }
            cache.hosts = set;
            cache.loaded_at = Some(Instant::now());
        }
        cache.hosts.iter().any(|d| {
            normalized_host == d || normalized_host.ends_with(&format!(".{}", d))
        })
    }

    fn is_hedged_ai_host(&self, host: &str) -> bool {
        let h = normalize_host(host);
        if h.is_empty() {
            return false;
        }
        if is_never_direct_host(&h) {
            return true;
        }
        self.is_learned_ai_host(&h)
    }

    pub async fn refresh_discovery(&self) -> (Option<(String, u16)>, Vec<String>) {
        if let Some(ref fixed) = self.fixed_upstream {
            let exc = self.inner.lock().cached_exceptions.clone();
            return (Some(fixed.clone()), exc);
        }
        {
            let st = self.inner.lock();
            if let (Some(ts), Some(ref up)) = (st.scutil_last_at, &st.cached_upstream) {
                if ts.elapsed() < SCUTIL_CACHE_TTL {
                    return (Some(up.clone()), st.cached_exceptions.clone());
                }
            }
        }
        let _guard = self.scutil_lock.lock().await;
        {
            let st = self.inner.lock();
            if let (Some(ts), Some(ref up)) = (st.scutil_last_at, &st.cached_upstream) {
                if ts.elapsed() < SCUTIL_CACHE_TTL {
                    return (Some(up.clone()), st.cached_exceptions.clone());
                }
            }
        }

        let mut upstream: Option<(String, u16)> = None;
        let mut exceptions: Vec<String> = Vec::new();

        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_millis(1500),
            tokio::process::Command::new("/usr/sbin/scutil")
                .arg("--proxy")
                .output(),
        )
        .await
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut kv: HashMap<String, String> = HashMap::new();
            let mut in_exc = false;
            let re_exc = Regex::new(r"^\d+\s*:\s*(.+)$").unwrap();
            let re_kv = Regex::new(r"^([A-Za-z0-9_]+)\s*:\s*(.+)$").unwrap();
            for line in text.lines() {
                let s = line.trim();
                if s.starts_with("ExceptionsList") {
                    in_exc = true;
                    continue;
                }
                if in_exc {
                    if s == "}" {
                        in_exc = false;
                        continue;
                    }
                    if let Some(cap) = re_exc.captures(s) {
                        exceptions.push(cap[1].trim().to_string());
                    }
                    continue;
                }
                if let Some(cap) = re_kv.captures(s) {
                    kv.insert(cap[1].to_string(), cap[2].trim().to_string());
                }
            }
            if kv.get("HTTPEnable").map(|v| v == "1").unwrap_or(false) {
                if let (Some(h), Some(ps)) = (kv.get("HTTPProxy"), kv.get("HTTPPort")) {
                    if let Ok(p) = ps.parse::<u16>() {
                        if !self.is_self_target(h, p) {
                            upstream = Some((h.clone(), p));
                        }
                    }
                }
            } else if kv.get("HTTPSEnable").map(|v| v == "1").unwrap_or(false) {
                if let (Some(h), Some(ps)) = (kv.get("HTTPSProxy"), kv.get("HTTPSPort")) {
                    if let Ok(p) = ps.parse::<u16>() {
                        if !self.is_self_target(h, p) {
                            upstream = Some((h.clone(), p));
                        }
                    }
                }
            }
        }

        if upstream.is_none() {
            for &p in &self.candidate_ports {
                if self.is_self_target("127.0.0.1", p) {
                    continue;
                }
                if is_tcp_port_open("127.0.0.1", p, 120).await {
                    upstream = Some(("127.0.0.1".to_string(), p));
                    break;
                }
            }
            if upstream.is_none() {
                upstream = Some(("127.0.0.1".to_string(), self.candidate_ports[0]));
            }
        }

        let mut st = self.inner.lock();
        st.cached_upstream = upstream.clone();
        st.cached_exceptions = exceptions.clone();
        st.scutil_last_at = Some(Instant::now());
        (upstream, exceptions)
    }

    async fn decide_route(&self, host: &str) -> (bool, &'static str, Option<(String, u16)>) {
        let (upstream, mut exceptions) = self.refresh_discovery().await;
        exceptions.extend(self.extra_no_proxy.iter().cloned());
        if should_bypass_host(host, &exceptions, &self.base_domain) {
            return (false, "bypass", upstream);
        }
        let now = Instant::now();
        let host_key = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        let mut st = self.inner.lock();
        if let Some(&exp) = st.host_direct_cache.get(&host_key) {
            if now < exp {
                return (false, "host_cached_direct", upstream);
            }
            st.host_direct_cache.remove(&host_key);
        }
        match st.circuit {
            CircuitState::Healthy => (true, "healthy", upstream),
            CircuitState::ProxyUnhealthy if is_never_direct_host(&host_key) => {
                (true, "healthy", upstream)
            }
            CircuitState::PortClosed | CircuitState::ProxyUnhealthy => {
                if st.open_until.map(|u| now < u).unwrap_or(false) {
                    (false, st.circuit.as_str(), upstream)
                } else {
                    st.circuit = CircuitState::HalfOpen;
                    (true, "half_open", upstream)
                }
            }
            CircuitState::HalfOpen => (true, "half_open", upstream),
        }
    }

    fn record_upstream_success(&self) {
        let mut st = self.inner.lock();
        st.consecutive_probe_failures = 0;
        if st.circuit != CircuitState::Healthy {
            let prev = st.circuit.as_str();
            st.circuit = CircuitState::Healthy;
            st.open_until = None;
            st.host_direct_cache.clear();
            drop(st);
            self.log
                .info("smart_proxy", format!("Upstream recovered: {} -> healthy", prev));
        }
    }

    fn record_port_closed(&self) {
        let mut st = self.inner.lock();
        let changed = st.circuit != CircuitState::PortClosed;
        let prev = st.circuit.as_str();
        st.circuit = CircuitState::PortClosed;
        st.open_until = Some(Instant::now() + PORT_CLOSED_COOLDOWN);
        drop(st);
        if changed {
            self.log
                .warn("smart_proxy", format!("Upstream port closed: {} -> port_closed", prev));
        }
    }

    fn record_fallback_direct_success(
        self: &Arc<Self>,
        host: &str,
        effective_state: &str,
        upstream: Option<(String, u16)>,
    ) {
        let now = Instant::now();
        let host_key = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        let mut log_half_open = false;
        {
            let mut st = self.inner.lock();
            if st.host_direct_cache.len() > 500 {
                st.host_direct_cache.retain(|_, &mut v| v > now);
            }
            st.host_direct_cache.insert(host_key, now + HOST_DIRECT_TTL);
            if effective_state == "half_open" {
                if st.circuit != CircuitState::ProxyUnhealthy {
                    log_half_open = true;
                }
                st.circuit = CircuitState::ProxyUnhealthy;
                st.open_until = Some(now + PROXY_UNHEALTHY_COOLDOWN);
            }
        }
        if log_half_open {
            self.log.warn(
                "smart_proxy",
                "Half-open trial failed; upstream remains proxy_unhealthy",
            );
        }
        if let Some(up) = upstream {
            self.schedule_probe(up);
        }
    }

    fn schedule_probe(self: &Arc<Self>, upstream: (String, u16)) {
        {
            let mut st = self.inner.lock();
            if st
                .last_probe_at
                .map(|t| t.elapsed() < Duration::from_secs(2))
                .unwrap_or(false)
            {
                return;
            }
            if self
                .probe_running
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            st.last_probe_at = Some(Instant::now());
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let res = probe_upstream(&upstream, me.insecure_tls.clone()).await;
            match res {
                "port_closed" => {
                    me.inner.lock().consecutive_probe_failures = 0;
                    me.record_port_closed();
                }
                "unhealthy" => {
                    let mut should_log = false;
                    let fails;
                    {
                        let mut st = me.inner.lock();
                        st.consecutive_probe_failures += 1;
                        fails = st.consecutive_probe_failures;
                        if fails >= 2 {
                            if st.circuit != CircuitState::ProxyUnhealthy {
                                should_log = true;
                            }
                            st.circuit = CircuitState::ProxyUnhealthy;
                            st.open_until = Some(Instant::now() + PROXY_UNHEALTHY_COOLDOWN);
                        }
                    }
                    if should_log {
                        me.log.warn(
                            "smart_proxy",
                            format!(
                                "Upstream probe failed {} times consecutively -> proxy_unhealthy (cooldown 10s)",
                                fails
                            ),
                        );
                    }
                }
                "healthy" => {
                    let was_unhealthy = {
                        let mut st = me.inner.lock();
                        st.consecutive_probe_failures = 0;
                        st.circuit != CircuitState::Healthy
                    };
                    if was_unhealthy {
                        me.record_upstream_success();
                    }
                }
                _ => {}
            }
            me.probe_running.store(false, Ordering::SeqCst);
        });
    }

    pub async fn reset_on_network_change(&self) -> Value {
        let cleared = {
            let mut st = self.inner.lock();
            let c = st.host_direct_cache.len();
            st.host_direct_cache.clear();
            st.consecutive_probe_failures = 0;
            st.scutil_last_at = None;
            c
        };
        let (upstream, _) = self.refresh_discovery().await;
        if let Some((ref h, p)) = upstream {
            if is_tcp_port_open(h, p, 250).await {
                let mut st = self.inner.lock();
                st.circuit = CircuitState::Healthy;
                st.open_until = None;
            }
        }
        let state_str = self.inner.lock().circuit.as_str();
        let up_str = upstream.as_ref().map(|(h, p)| format_host_port(h, *p));
        self.log.info(
            "smart_proxy",
            format!(
                "Network change reset: cleared={} state={} upstream={}",
                cleared,
                state_str,
                up_str.as_deref().unwrap_or("none")
            ),
        );
        json!({
            "ok": true,
            "cleared_direct_hosts": cleared,
            "upstream": up_str,
            "upstream_state": state_str,
        })
    }

    pub async fn status_value(&self) -> Value {
        let (upstream, _) = self.refresh_discovery().await;
        let now = Instant::now();
        let (effective_state, cooldown_rem, mut direct_hosts) = {
            let st = self.inner.lock();
            let hosts: Vec<String> = st
                .host_direct_cache
                .iter()
                .filter(|(_, &exp)| exp > now)
                .map(|(k, _)| k.clone())
                .collect();
            let mut eff = st.circuit;
            let mut rem = 0.0;
            if matches!(eff, CircuitState::PortClosed | CircuitState::ProxyUnhealthy) {
                if let Some(until) = st.open_until {
                    if now >= until {
                        eff = CircuitState::HalfOpen;
                    } else {
                        rem = ((until - now).as_secs_f64() * 100.0).round() / 100.0;
                    }
                } else {
                    eff = CircuitState::HalfOpen;
                }
            }
            (eff.as_str(), rem, hosts)
        };
        direct_hosts.sort();
        json!({
            "mode": "auto",
            "listen": format!("{}:{}", self.listen_host, self.listen_port),
            "upstream": upstream.as_ref().map(|(h, p)| format_host_port(h, *p)),
            "upstream_state": effective_state,
            "cooldown_remaining_sec": cooldown_rem,
            "uptime_sec": (self.started_at.elapsed().as_secs_f64() * 10.0).round() / 10.0,
            "stats": {
                "proxied": self.stats.proxied.load(Ordering::Relaxed),
                "hedged_wins": self.stats.hedged_wins.load(Ordering::Relaxed),
                "direct_bypass": self.stats.direct_bypass.load(Ordering::Relaxed),
                "fallback_direct": self.stats.fallback_direct.load(Ordering::Relaxed),
                "failed": self.stats.failed.load(Ordering::Relaxed),
                "ai_proxied": self.stats.ai_proxied.load(Ordering::Relaxed),
                "ai_active": self.stats.ai_active.load(Ordering::Relaxed),
            },
            "direct_cached_hosts": direct_hosts,
        })
    }
}

fn normalize_host(host: &str) -> String {
    host.trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn matches_any_suffix(h: &str, suffixes: &[&str]) -> bool {
    for &suf in suffixes {
        if let Some(bare) = suf.strip_prefix('.') {
            if h == bare || h.ends_with(suf) {
                return true;
            }
        } else if h == suf {
            return true;
        }
    }
    false
}

fn is_never_direct_host(host: &str) -> bool {
    let h = normalize_host(host);
    !h.is_empty() && matches_any_suffix(&h, NEVER_DIRECT_SUFFIXES)
}

fn should_bypass_host(host: &str, extra_exceptions: &[String], base_domain: &str) -> bool {
    let h = normalize_host(host);
    if h.is_empty() || h == "localhost" {
        return true;
    }
    if !base_domain.is_empty() && (h == base_domain || h.ends_with(&format!(".{}", base_domain))) {
        return true;
    }
    if matches_any_suffix(&h, NEVER_BYPASS_AS_DOMESTIC) {
        return false;
    }
    let ip_opt = h.parse::<IpAddr>().ok();
    if let Some(ip) = ip_opt {
        if is_private_ip(ip) {
            return true;
        }
    } else if !h.contains('.') {
        return true;
    }
    if matches_any_suffix(&h, STATIC_BYPASS_SUFFIXES) {
        return true;
    }
    for raw in extra_exceptions {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "<local>" {
            if !h.contains('.') && ip_opt.is_none() {
                return true;
            }
            continue;
        }
        if entry.contains('/') {
            if let Some(ip) = ip_opt {
                if ip_in_cidr(ip, &entry) {
                    return true;
                }
            }
            continue;
        }
        if let Some(dom) = entry.strip_prefix("*.") {
            if h == dom || h.ends_with(&format!(".{}", dom)) {
                return true;
            }
            continue;
        }
        if let Some(bare) = entry.strip_prefix('.') {
            if h == bare || h.ends_with(&entry) {
                return true;
            }
            continue;
        }
        if h == entry {
            return true;
        }
    }
    false
}

fn is_bare_proxy_502(header_bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(header_bytes);
    let mut lines = text.split("\r\n");
    let Some(first) = lines.next() else {
        return false;
    };
    if !first.contains(" 502 ") && !first.ends_with(" 502") {
        return false;
    }
    for ln in lines {
        let low = ln.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        for hint in ORIGIN_HEADER_HINTS {
            if low.as_bytes().starts_with(hint) {
                return false;
            }
        }
    }
    true
}

async fn probe_upstream(upstream: &(String, u16), tls_cfg: Arc<rustls::ClientConfig>) -> &'static str {
    let addr = format_host_port(&upstream.0, upstream.1);
    let connector = TlsConnector::from(tls_cfg);
    for &(target_host, target_port) in PROBE_TARGETS {
        let stream =
            match tokio::time::timeout(Duration::from_millis(600), TcpStream::connect(&addr)).await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => return "port_closed",
                _ => return "unhealthy",
            };
        let ok = tokio::time::timeout(Duration::from_millis(4500), async {
            let mut s = stream;
            let req = format!(
                "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
                target_host, target_port, target_host, target_port
            );
            s.write_all(req.as_bytes()).await.ok()?;
            let mut buf = Vec::with_capacity(512);
            let mut tmp = [0u8; 512];
            while find_header_end(&buf).is_none() && buf.len() < 4096 {
                let n = s.read(&mut tmp).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let first = buf.split(|&b| b == b'\r').next()?;
            if !first.windows(5).any(|w| w == b" 200 ") {
                return None;
            }
            let sni = ServerName::try_from(target_host.to_string()).ok()?;
            let mut tls = connector.connect(sni, s).await.ok()?;
            let head_req = format!(
                "HEAD /generate_204 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                target_host
            );
            tls.write_all(head_req.as_bytes()).await.ok()?;
            let mut rbuf = [0u8; 256];
            let n = tls.read(&mut rbuf).await.ok()?;
            if n >= 5 && &rbuf[..5] == b"HTTP/" {
                Some(())
            } else {
                None
            }
        })
        .await;
        if matches!(ok, Ok(Some(()))) {
            return "healthy";
        }
    }
    "unhealthy"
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
    sock.listen(256)
}

pub async fn serve(state: Arc<AppState>) -> std::io::Result<()> {
    let listener = bind_listener(&state.cfg.host, state.cfg.smart_port)?;
    state.log.info(
        "smart_proxy",
        format!(
            "listening on {}:{} (fixed_upstream={}, hedged_upstream={}, hedge_delay={:.2}s)",
            state.cfg.host,
            state.cfg.smart_port,
            state
                .cfg
                .fixed_upstream
                .as_ref()
                .map(|(h, p)| format_host_port(h, *p))
                .unwrap_or_else(|| "auto".to_string()),
            state
                .cfg
                .hedge_addr
                .as_ref()
                .map(|(h, p)| format_host_port(h, *p))
                .unwrap_or_else(|| "disabled".to_string()),
            state.cfg.hedge_delay_sec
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
                        state.log.warn("smart_proxy", format!("accept error: {}", e));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn copy_one_way(mut r: OwnedReadHalf, mut w: OwnedWriteHalf) {
    let mut buf = vec![0u8; 131072];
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

async fn handle_client(stream: TcpStream, state: Arc<AppState>) {
    tune_tcp_stream(&stream);
    let (mut c_r, c_w) = stream.into_split();
    let mut first = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(15), c_r.read(&mut first)).await {
        Ok(Ok(1)) => {}
        _ => return,
    }
    if first[0] == 0x05 {
        handle_socks5(c_r, c_w, state).await;
    } else {
        handle_http(first[0], c_r, c_w, state).await;
    }
}

async fn handle_socks5(mut c_r: OwnedReadHalf, mut c_w: OwnedWriteHalf, state: Arc<AppState>) {
    let res: Result<(String, u16), ()> = async {
        let mut nm = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), c_r.read_exact(&mut nm))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        let mut methods = vec![0u8; nm[0] as usize];
        tokio::time::timeout(Duration::from_secs(5), c_r.read_exact(&mut methods))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if !methods.contains(&0x00) {
            let _ = c_w.write_all(&[0x05, 0xff]).await;
            return Err(());
        }
        c_w.write_all(&[0x05, 0x00]).await.map_err(|_| ())?;

        let mut hdr = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), c_r.read_exact(&mut hdr))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if hdr[0] != 0x05 || hdr[1] != 0x01 {
            let _ = c_w
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(());
        }
        let host = match hdr[3] {
            0x01 => {
                let mut b = [0u8; 4];
                tokio::time::timeout(Duration::from_secs(5), c_r.read_exact(&mut b))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                Ipv4Addr::from(b).to_string()
            }
            0x03 => {
                let mut dl = [0u8; 1];
                tokio::time::timeout(Duration::from_secs(5), c_r.read_exact(&mut dl))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                let mut d = vec![0u8; dl[0] as usize];
                tokio::time::timeout(Duration::from_secs(5), c_r.read_exact(&mut d))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                String::from_utf8_lossy(&d).into_owned()
            }
            0x04 => {
                let mut b = [0u8; 16];
                tokio::time::timeout(Duration::from_secs(5), c_r.read_exact(&mut b))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                Ipv6Addr::from(b).to_string()
            }
            _ => {
                let _ = c_w
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(());
            }
        };
        let mut pb = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), c_r.read_exact(&mut pb))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        Ok((host, u16::from_be_bytes(pb)))
    }
    .await;

    let Ok((host, port)) = res else { return };
    if state.smart.is_self_target(&host, port) {
        let _ = c_w
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }
    if c_w
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .is_err()
    {
        return;
    }
    handle_tunnel(host, port, c_r, c_w, Vec::new(), state).await;
}

async fn send_json_response(c_w: &mut OwnedWriteHalf, status: u16, reason: &str, val: &Value) {
    let mut payload = serde_json::to_vec_pretty(val).unwrap_or_else(|_| b"{}".to_vec());
    payload.push(b'\n');
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        payload.len()
    );
    let _ = c_w.write_all(head.as_bytes()).await;
    let _ = c_w.write_all(&payload).await;
}

fn match_local_endpoint<'a>(target: &'a str, listen_port: u16) -> Option<&'a str> {
    if target.starts_with('/') {
        Some(target.split('?').next().unwrap_or(target))
    } else if target.starts_with("http://") || target.starts_with("https://") {
        let needle = format!(":{}/", listen_port);
        let idx = target.find(&needle)?;
        let rest = &target[idx + needle.len() - 1..];
        Some(rest.split('?').next().unwrap_or(rest))
    } else {
        None
    }
}

async fn handle_http(
    first_byte: u8,
    mut c_r: OwnedReadHalf,
    mut c_w: OwnedWriteHalf,
    state: Arc<AppState>,
) {
    let mut buf = Vec::with_capacity(4096);
    buf.push(first_byte);
    let mut tmp = [0u8; 8192];
    while find_header_end(&buf).is_none() {
        match tokio::time::timeout(Duration::from_secs(15), c_r.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > MAX_BUFFER_BYTES {
                    let _ = c_w
                        .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }
            }
        }
    }
    let sep = find_header_end(&buf).unwrap();
    let raw_head = String::from_utf8_lossy(&buf[..sep]).into_owned();
    let leftover = buf[sep + 4..].to_vec();

    let mut lines = raw_head.split("\r\n");
    let Some(req_line) = lines.next() else { return };
    let mut parts = req_line.splitn(3, ' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        return;
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut host_header = String::new();
    for ln in lines {
        if let Some((k, v)) = ln.split_once(':') {
            let ks = k.trim().to_string();
            let vs = v.trim().to_string();
            if ks.eq_ignore_ascii_case("host") {
                host_header = vs.clone();
            }
            headers.push((ks, vs));
        }
    }

    let method_up = method.to_ascii_uppercase();
    if let Some(ep) = match_local_endpoint(target, state.cfg.smart_port) {
        match (method_up.as_str(), ep) {
            ("GET" | "POST", "/__smart_proxy_reset") => {
                let res = state.smart.reset_on_network_change().await;
                send_json_response(&mut c_w, 200, "OK", &res).await;
                return;
            }
            ("GET", "/__smart_proxy_status") => {
                let res = state.smart.status_value().await;
                send_json_response(&mut c_w, 200, "OK", &res).await;
                return;
            }
            ("GET", "/__kuroshio_gateway/overview") => {
                let res = state.build_overview().await;
                send_json_response(&mut c_w, 200, "OK", &res).await;
                return;
            }
            ("POST", "/__kuroshio_gateway/action/flush") => {
                let ns = crate::net_guard::query_network_state().await;
                crate::net_guard::heal_after_switch(&state, "app-action-flush", ns).await;
                send_json_response(
                    &mut c_w,
                    200,
                    "OK",
                    &json!({"ok": true, "message": "已刷新代理状态并清理旧连接"}),
                )
                .await;
                return;
            }
            ("POST", "/__kuroshio_gateway/action/sync-isp") => {
                let started = crate::net_guard::trigger_isp_sync_async(
                    Arc::clone(&state),
                    "app-action-sync",
                    true,
                );
                let msg = if started {
                    "已触发 ISP 订阅同步与 CF 实测优选"
                } else {
                    "同步任务正在进行中"
                };
                send_json_response(
                    &mut c_w,
                    200,
                    "OK",
                    &json!({"ok": true, "started": started, "message": msg}),
                )
                .await;
                return;
            }
            ("POST", "/__kuroshio_gateway/action/fix-zero-tun") => {
                let res = crate::net_guard::fix_zero_tun_now(&state).await;
                send_json_response(&mut c_w, 200, "OK", &res).await;
                return;
            }
            ("POST", "/__kuroshio_gateway/action/toggle-tun") => {
                let res = crate::net_guard::toggle_tun_mode(&state).await;
                send_json_response(&mut c_w, 200, "OK", &res).await;
                return;
            }
            ("POST", "/__kuroshio_gateway/action/tun-on") => {
                let res = crate::net_guard::set_tun_mode(&state, true).await;
                send_json_response(&mut c_w, 200, "OK", &res).await;
                return;
            }
            ("POST", "/__kuroshio_gateway/action/tun-off") => {
                let res = crate::net_guard::set_tun_mode(&state, false).await;
                send_json_response(&mut c_w, 200, "OK", &res).await;
                return;
            }
            ("GET", "/__kuroshio_gateway/rules/learned-bulk.yaml") => {
                let yaml = state.guard.render_learned_bulk_yaml();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/yaml; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                    yaml.len(),
                    yaml
                );
                let _ = c_w.write_all(resp.as_bytes()).await;
                return;
            }
            _ => {}
        }
    }

    if method_up == "CONNECT" {
        let Some((host, port)) = parse_host_port(target, 443) else {
            let _ = c_w
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return;
        };
        if state.smart.is_self_target(&host, port) {
            let _ = c_w
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 13\r\nConnection: close\r\n\r\nLoop Detected")
                .await;
            return;
        }
        if c_w
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        handle_tunnel(host, port, c_r, c_w, leftover, state).await;
        return;
    }

    handle_plain_http(
        &method_up,
        target,
        version,
        &headers,
        &host_header,
        leftover,
        c_r,
        c_w,
        state,
    )
    .await;
}

async fn read_initial_client_payload(c_r: &mut OwnedReadHalf, timeout: Duration) -> Option<Vec<u8>> {
    let mut first = vec![0u8; MAX_BUFFER_BYTES];
    let n = match tokio::time::timeout(timeout, c_r.read(&mut first)).await {
        Ok(Ok(0)) | Ok(Err(_)) => return None,
        Err(_) => return Some(Vec::new()),
        Ok(Ok(n)) => n,
    };
    first.truncate(n);
    if first.len() >= 5 && first[0] == 0x16 && first[1] == 0x03 {
        let rec_len = 5 + u16::from_be_bytes([first[3], first[4]]) as usize;
        if rec_len <= MAX_BUFFER_BYTES {
            while first.len() < rec_len {
                let need = rec_len - first.len();
                let mut more = vec![0u8; need];
                match tokio::time::timeout(Duration::from_millis(200), c_r.read(&mut more)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(m)) => first.extend_from_slice(&more[..m]),
                }
            }
        }
    }
    Some(first)
}

enum ConnectErr {
    Refused,
    Other,
}

async fn open_proxy_connect(
    upstream: (String, u16),
    host: String,
    port: u16,
) -> Result<(OwnedReadHalf, OwnedWriteHalf, Vec<u8>), ConnectErr> {
    let addr = format_host_port(&upstream.0, upstream.1);
    let stream = match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&addr)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => return Err(ConnectErr::Refused),
        _ => return Err(ConnectErr::Other),
    };
    tune_tcp_stream(&stream);
    let (mut u_r, mut u_w) = stream.into_split();
    let authority = format_host_port(&host, port);
    let req = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", authority, authority);
    if u_w.write_all(req.as_bytes()).await.is_err() {
        return Err(ConnectErr::Other);
    }
    let mut rbuf = Vec::with_capacity(256);
    let mut tmp = [0u8; 4096];
    while find_header_end(&rbuf).is_none() {
        match tokio::time::timeout(Duration::from_secs(15), u_r.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(ConnectErr::Other),
            Ok(Ok(n)) => {
                rbuf.extend_from_slice(&tmp[..n]);
                if rbuf.len() > 8192 {
                    return Err(ConnectErr::Other);
                }
            }
        }
    }
    let sep = find_header_end(&rbuf).unwrap();
    let first_line = String::from_utf8_lossy(&rbuf[..sep])
        .split("\r\n")
        .next()
        .unwrap_or("")
        .to_string();
    if !first_line.contains(" 200 ") && !first_line.ends_with(" 200") {
        return Err(ConnectErr::Other);
    }
    Ok((u_r, u_w, rbuf[sep + 4..].to_vec()))
}

async fn read_first_up(u_r: &mut OwnedReadHalf, fb_timeout: Duration) -> Result<Vec<u8>, ()> {
    let mut buf = vec![0u8; 65536];
    match tokio::time::timeout(fb_timeout, u_r.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            Ok(buf)
        }
        _ => Err(()),
    }
}

async fn dial_hedge_leg(
    upstream: (String, u16),
    host: String,
    port: u16,
    initial_buf: Vec<u8>,
    fb_timeout: Duration,
) -> Result<(OwnedReadHalf, OwnedWriteHalf, Vec<u8>), ()> {
    let (mut u_r, mut u_w, extra) = open_proxy_connect(upstream, host, port).await.map_err(|_| ())?;
    if !initial_buf.is_empty() && u_w.write_all(&initial_buf).await.is_err() {
        return Err(());
    }
    let first_up = if !extra.is_empty() {
        extra
    } else {
        read_first_up(&mut u_r, fb_timeout).await?
    };
    Ok((u_r, u_w, first_up))
}

fn first_byte_timeout_for(effective_state: &str, initial_buf: &[u8], port: u16) -> Duration {
    if effective_state == "half_open" {
        Duration::from_secs(6)
    } else if initial_buf.first() == Some(&0x16) || matches!(port, 443 | 8443 | 10443 | 11443) {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(8)
    }
}

async fn handle_tunnel(
    host: String,
    port: u16,
    mut c_r: OwnedReadHalf,
    mut c_w: OwnedWriteHalf,
    prefetched: Vec<u8>,
    state: Arc<AppState>,
) {
    let mgr = &state.smart;
    let (use_proxy, effective_state, upstream) = mgr.decide_route(&host).await;
    let phys_iface = state.guard.active_physical_iface();

    if effective_state == "bypass" {
        let (d_res, init_opt) = if prefetched.is_empty() {
            tokio::join!(
                tokio::time::timeout(
                    Duration::from_secs(5),
                    crate::connect_direct_tcp(&host, port, phys_iface.as_deref())
                ),
                read_initial_client_payload(&mut c_r, Duration::from_millis(50))
            )
        } else {
            (
                tokio::time::timeout(
                    Duration::from_secs(5),
                    crate::connect_direct_tcp(&host, port, phys_iface.as_deref())
                )
                .await,
                Some(prefetched),
            )
        };
        let Ok(Ok(d_stream)) = d_res else {
            mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(init_buf) = init_opt else { return };
        tune_tcp_stream(&d_stream);
        let (d_r, mut d_w) = d_stream.into_split();
        if !init_buf.is_empty() && d_w.write_all(&init_buf).await.is_err() {
            mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        mgr.stats.direct_bypass.fetch_add(1, Ordering::Relaxed);
        pipe_bidirectional(c_r, c_w, d_r, d_w).await;
        return;
    }

    let mut upstream_failed = false;
    let mut upstream_refused = false;
    let mut initial_buf_opt: Option<Vec<u8>> = if prefetched.is_empty() {
        None
    } else {
        Some(prefetched)
    };

    if use_proxy {
        if let Some(ref up) = upstream {
            let conn_fut = open_proxy_connect(up.clone(), host.clone(), port);
            let conn_res = if initial_buf_opt.is_none() {
                let (cr, ir) = tokio::join!(
                    conn_fut,
                    read_initial_client_payload(&mut c_r, Duration::from_millis(50))
                );
                let Some(ib) = ir else { return };
                initial_buf_opt = Some(ib);
                cr
            } else {
                conn_fut.await
            };

            match conn_res {
                Err(ConnectErr::Refused) => {
                    upstream_failed = true;
                    upstream_refused = true;
                    mgr.record_port_closed();
                }
                Err(ConnectErr::Other) => upstream_failed = true,
                Ok((mut u_r, mut u_w, mut extra_up)) => {
                    let mut initial_buf = initial_buf_opt.take().unwrap_or_default();
                    let fb_timeout = first_byte_timeout_for(effective_state, &initial_buf, port);
                    let mut proceed = true;

                    if initial_buf.is_empty() && extra_up.is_empty() {
                        let mut u_tmp = vec![0u8; 65536];
                        tokio::select! {
                            c_res = read_initial_client_payload(&mut c_r, fb_timeout) => {
                                match c_res {
                                    None => return,
                                    Some(v) if v.is_empty() => {
                                        mgr.record_upstream_success();
                                        mgr.stats.proxied.fetch_add(1, Ordering::Relaxed);
                                        let is_ai = mgr.is_hedged_ai_host(&host);
                                        if is_ai {
                                            mgr.stats.ai_proxied.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let _ai_guard = AiActiveGuard::new(&mgr.stats.ai_active, is_ai);
                                        pipe_bidirectional(c_r, c_w, u_r, u_w).await;
                                        return;
                                    }
                                    Some(v) => initial_buf = v,
                                }
                            }
                            u_res = tokio::time::timeout(fb_timeout, u_r.read(&mut u_tmp)) => {
                                match u_res {
                                    Ok(Ok(n)) if n > 0 => {
                                        u_tmp.truncate(n);
                                        extra_up = u_tmp;
                                    }
                                    Err(_) => {
                                        mgr.record_upstream_success();
                                        mgr.stats.proxied.fetch_add(1, Ordering::Relaxed);
                                        let is_ai = mgr.is_hedged_ai_host(&host);
                                        if is_ai {
                                            mgr.stats.ai_proxied.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let _ai_guard = AiActiveGuard::new(&mgr.stats.ai_active, is_ai);
                                        pipe_bidirectional(c_r, c_w, u_r, u_w).await;
                                        return;
                                    }
                                    _ => {
                                        upstream_failed = true;
                                        proceed = false;
                                    }
                                }
                            }
                        }
                    }

                    if proceed && !initial_buf.is_empty() && u_w.write_all(&initial_buf).await.is_err()
                    {
                        upstream_failed = true;
                        proceed = false;
                    }

                    if proceed {
                        let fb_timeout =
                            first_byte_timeout_for(effective_state, &initial_buf, port);
                        let can_hedge = extra_up.is_empty()
                            && mgr.hedged_upstream.as_ref().map(|h| h != up).unwrap_or(false)
                            && mgr.is_hedged_ai_host(&host)
                            && initial_buf.len() >= 2
                            && initial_buf[0] == 0x16
                            && initial_buf[1] == 0x03;

                        let first_up_res: Result<(OwnedReadHalf, OwnedWriteHalf, Vec<u8>), ()> =
                            if !extra_up.is_empty() {
                                Ok((u_r, u_w, extra_up))
                            } else if can_hedge {
                                let hedge_up = mgr.hedged_upstream.clone().unwrap();
                                let mut leg1 = tokio::spawn(async move {
                                    let r = read_first_up(&mut u_r, fb_timeout).await;
                                    (u_r, u_w, r)
                                });
                                match tokio::time::timeout(mgr.hedge_delay, &mut leg1).await {
                                    Ok(Ok((r1, w1, Ok(data)))) => Ok((r1, w1, data)),
                                    Ok(_) => {
                                        match dial_hedge_leg(
                                            hedge_up.clone(),
                                            host.clone(),
                                            port,
                                            initial_buf.clone(),
                                            fb_timeout,
                                        )
                                        .await
                                        {
                                            Ok(win) => {
                                                mgr.stats
                                                    .hedged_wins
                                                    .fetch_add(1, Ordering::Relaxed);
                                                mgr.log.info(
                                                    "smart_proxy",
                                                    format!(
                                                        "Hedged AI escape won (fast-failover) via {} for {}:{}",
                                                        format_host_port(&hedge_up.0, hedge_up.1),
                                                        host,
                                                        port
                                                    ),
                                                );
                                                Ok(win)
                                            }
                                            Err(_) => Err(()),
                                        }
                                    }
                                    Err(_) => {
                                        let mut leg2 = tokio::spawn(dial_hedge_leg(
                                            hedge_up.clone(),
                                            host.clone(),
                                            port,
                                            initial_buf.clone(),
                                            fb_timeout,
                                        ));
                                        let mut leg1_done = false;
                                        let mut leg2_done = false;
                                        let mut winner = Err(());
                                        while !leg1_done || !leg2_done {
                                            tokio::select! {
                                                r1 = &mut leg1, if !leg1_done => {
                                                    leg1_done = true;
                                                    if let Ok((r, w, Ok(data))) = r1 {
                                                        leg2.abort();
                                                        winner = Ok((r, w, data));
                                                        break;
                                                    }
                                                }
                                                r2 = &mut leg2, if !leg2_done => {
                                                    leg2_done = true;
                                                    if let Ok(Ok(win)) = r2 {
                                                        leg1.abort();
                                                        mgr.stats.hedged_wins.fetch_add(1, Ordering::Relaxed);
                                                        mgr.log.info(
                                                            "smart_proxy",
                                                            format!(
                                                                "Hedged AI escape won (>{:.2}s) via {} for {}:{}",
                                                                mgr.hedge_delay.as_secs_f64(),
                                                                format_host_port(&hedge_up.0, hedge_up.1),
                                                                host,
                                                                port
                                                            ),
                                                        );
                                                        winner = Ok(win);
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        winner
                                    }
                                }
                            } else {
                                match read_first_up(&mut u_r, fb_timeout).await {
                                    Ok(data) => Ok((u_r, u_w, data)),
                                    Err(_) => Err(()),
                                }
                            };

                        match first_up_res {
                            Ok((win_r, win_w, first_up)) => {
                                mgr.record_upstream_success();
                                mgr.stats.proxied.fetch_add(1, Ordering::Relaxed);
                                let is_ai = mgr.is_hedged_ai_host(&host);
                                if is_ai {
                                    mgr.stats.ai_proxied.fetch_add(1, Ordering::Relaxed);
                                }
                                let _ai_guard = AiActiveGuard::new(&mgr.stats.ai_active, is_ai);
                                if c_w.write_all(&first_up).await.is_ok() {
                                    pipe_bidirectional(c_r, c_w, win_r, win_w).await;
                                }
                                return;
                            }
                            Err(_) => upstream_failed = true,
                        }
                    }
                    initial_buf_opt = Some(initial_buf);
                }
            }
        }
    }

    let initial_buf = match initial_buf_opt {
        Some(v) => v,
        None => match read_initial_client_payload(&mut c_r, Duration::from_millis(50)).await {
            Some(v) => v,
            None => return,
        },
    };

    let is_ai_host = mgr.is_hedged_ai_host(&host);
    if is_never_direct_host(&host)
        || (is_ai_host && !upstream_refused && effective_state != "port_closed")
    {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let Ok(Ok(d_stream)) = tokio::time::timeout(
        Duration::from_secs(5),
        crate::connect_direct_tcp(&host, port, phys_iface.as_deref()),
    )
    .await
    else {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        return;
    };
    tune_tcp_stream(&d_stream);
    let (mut d_r, mut d_w) = d_stream.into_split();
    if !initial_buf.is_empty() && d_w.write_all(&initial_buf).await.is_err() {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if upstream_failed && !initial_buf.is_empty() {
        let mut fbuf = vec![0u8; 65536];
        match tokio::time::timeout(Duration::from_secs(5), d_r.read(&mut fbuf)).await {
            Ok(Ok(n)) if n > 0 => {
                if c_w.write_all(&fbuf[..n]).await.is_err() {
                    return;
                }
            }
            _ => {
                mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        mgr.stats.fallback_direct.fetch_add(1, Ordering::Relaxed);
        if !upstream_refused && !is_ai_host {
            mgr.record_fallback_direct_success(&host, effective_state, upstream);
        }
    } else {
        mgr.stats.fallback_direct.fetch_add(1, Ordering::Relaxed);
        if upstream_failed && !upstream_refused && !is_ai_host {
            mgr.record_fallback_direct_success(&host, effective_state, upstream);
        }
    }
    pipe_bidirectional(c_r, c_w, d_r, d_w).await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_plain_http(
    method: &str,
    target: &str,
    version: &str,
    headers: &[(String, String)],
    host_header: &str,
    leftover: Vec<u8>,
    mut c_r: OwnedReadHalf,
    mut c_w: OwnedWriteHalf,
    state: Arc<AppState>,
) {
    let mgr = &state.smart;
    let (host, port, origin_path, proxy_target) =
        if target.starts_with("http://") || target.starts_with("https://") {
            let Ok(parsed) = Url::parse(target) else {
                let _ = c_w
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            };
            let Some(h) = parsed.host_str() else {
                let _ = c_w
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            };
            let p = parsed
                .port()
                .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
            let mut op = parsed.path().to_string();
            if op.is_empty() {
                op.push('/');
            }
            if let Some(q) = parsed.query() {
                op.push('?');
                op.push_str(q);
            }
            (
                h.trim_matches(|c| c == '[' || c == ']').to_string(),
                p,
                op,
                target.to_string(),
            )
        } else {
            let Some((h, p)) = parse_host_port(host_header, 80) else {
                let _ = c_w
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            };
            let op = if target.starts_with('/') {
                target.to_string()
            } else {
                format!("/{}", target)
            };
            let hp = if p == 80 {
                h.clone()
            } else {
                format_host_port(&h, p)
            };
            (h, p, op.clone(), format!("http://{}{}", hp, op))
        };

    if mgr.is_self_target(&host, port) {
        let _ = c_w
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 13\r\nConnection: close\r\n\r\nLoop Detected")
            .await;
        return;
    }

    let mut content_length: usize = 0;
    let mut is_chunked = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            content_length = v.parse().unwrap_or(0);
        } else if k.eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    let can_buffer = !is_chunked && content_length <= MAX_BUFFER_BYTES;
    let body = if can_buffer && content_length > 0 {
        let mut b = leftover;
        while b.len() < content_length {
            let mut tmp = vec![0u8; content_length - b.len()];
            match tokio::time::timeout(Duration::from_secs(10), c_r.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => b.extend_from_slice(&tmp[..n]),
                _ => return,
            }
        }
        b.truncate(content_length);
        b
    } else if !can_buffer {
        leftover
    } else {
        Vec::new()
    };

    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let def_host = if port == 80 {
        host.clone()
    } else {
        format_host_port(&host, port)
    };
    let mut proxy_head = format!("{} {} {}\r\n", method, proxy_target, version);
    let mut direct_head = format!("{} {} {}\r\n", method, origin_path, version);
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("proxy-connection") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        proxy_head.push_str(&format!("{}: {}\r\n", k, v));
        if !k.eq_ignore_ascii_case("proxy-authorization") {
            direct_head.push_str(&format!("{}: {}\r\n", k, v));
        }
    }
    if !has_host {
        proxy_head.push_str(&format!("Host: {}\r\n", def_host));
        direct_head.push_str(&format!("Host: {}\r\n", def_host));
    }
    proxy_head.push_str("Connection: close\r\n\r\n");
    direct_head.push_str("Connection: close\r\n\r\n");

    let (use_proxy, effective_state, upstream) = mgr.decide_route(&host).await;
    let phys_iface = state.guard.active_physical_iface();
    if effective_state == "bypass" {
        send_plain_direct(
            mgr,
            &host,
            port,
            direct_head.as_bytes(),
            &body,
            can_buffer,
            c_r,
            c_w,
            true,
            phys_iface.as_deref(),
        )
        .await;
        return;
    }

    let mut upstream_failed = false;
    let mut upstream_refused = false;
    if use_proxy {
        if let Some(ref up) = upstream {
            let addr = format_host_port(&up.0, up.1);
            match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&addr)).await {
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
                    upstream_failed = true;
                    upstream_refused = true;
                    mgr.record_port_closed();
                }
                Ok(Ok(u_stream)) => {
                    tune_tcp_stream(&u_stream);
                    let (mut u_r, mut u_w) = u_stream.into_split();
                    let write_ok = u_w.write_all(proxy_head.as_bytes()).await.is_ok()
                        && u_w.write_all(&body).await.is_ok();
                    if write_ok {
                        if !can_buffer {
                            mgr.stats.proxied.fetch_add(1, Ordering::Relaxed);
                            let is_ai = mgr.is_hedged_ai_host(&host);
                            if is_ai {
                                mgr.stats.ai_proxied.fetch_add(1, Ordering::Relaxed);
                            }
                            let _ai_guard = AiActiveGuard::new(&mgr.stats.ai_active, is_ai);
                            pipe_bidirectional(c_r, c_w, u_r, u_w).await;
                            return;
                        }
                        let hdr_timeout = if effective_state == "half_open" {
                            Duration::from_secs(10)
                        } else {
                            Duration::from_secs(600)
                        };
                        let mut rbuf = Vec::with_capacity(4096);
                        let mut tmp = [0u8; 65536];
                        let mut read_ok = true;
                        while find_header_end(&rbuf).is_none() && rbuf.len() <= MAX_BUFFER_BYTES {
                            match tokio::time::timeout(hdr_timeout, u_r.read(&mut tmp)).await {
                                Ok(Ok(0)) => break,
                                Ok(Ok(n)) => rbuf.extend_from_slice(&tmp[..n]),
                                _ => {
                                    read_ok = false;
                                    break;
                                }
                            }
                        }
                        if read_ok && !rbuf.is_empty() {
                            let head_slice = match find_header_end(&rbuf) {
                                Some(sep) => &rbuf[..sep],
                                None => &rbuf[..],
                            };
                            if !is_bare_proxy_502(head_slice) {
                                mgr.record_upstream_success();
                                mgr.stats.proxied.fetch_add(1, Ordering::Relaxed);
                                let is_ai = mgr.is_hedged_ai_host(&host);
                                if is_ai {
                                    mgr.stats.ai_proxied.fetch_add(1, Ordering::Relaxed);
                                }
                                let _ai_guard = AiActiveGuard::new(&mgr.stats.ai_active, is_ai);
                                if c_w.write_all(&rbuf).await.is_ok() {
                                    copy_one_way(u_r, c_w).await;
                                }
                                return;
                            }
                        }
                    }
                    upstream_failed = true;
                }
                _ => upstream_failed = true,
            }
        }
    }

    let is_ai_host = mgr.is_hedged_ai_host(&host);
    if is_never_direct_host(&host)
        || (is_ai_host && !upstream_refused && effective_state != "port_closed")
    {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        let _ = c_w
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 31\r\nConnection: close\r\n\r\nUpstream proxy failed (AI host)")
            .await;
        return;
    }

    let ok = send_plain_direct(
        mgr,
        &host,
        port,
        direct_head.as_bytes(),
        &body,
        can_buffer,
        c_r,
        c_w,
        false,
        phys_iface.as_deref(),
    )
    .await;
    if ok && upstream_failed && !upstream_refused && !is_ai_host {
        mgr.record_fallback_direct_success(&host, effective_state, upstream);
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_plain_direct(
    mgr: &UpstreamManager,
    host: &str,
    port: u16,
    direct_head: &[u8],
    body: &[u8],
    can_buffer: bool,
    c_r: OwnedReadHalf,
    mut c_w: OwnedWriteHalf,
    is_bypass: bool,
    physical_iface: Option<&str>,
) -> bool {
    let Ok(Ok(d_stream)) = tokio::time::timeout(
        Duration::from_secs(5),
        crate::connect_direct_tcp(host, port, physical_iface),
    )
    .await
    else {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        let _ = c_w
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 23\r\nConnection: close\r\n\r\nProxy and direct failed")
            .await;
        return false;
    };
    tune_tcp_stream(&d_stream);
    let (mut d_r, mut d_w) = d_stream.into_split();
    if d_w.write_all(direct_head).await.is_err() || d_w.write_all(body).await.is_err() {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if !can_buffer {
        if is_bypass {
            mgr.stats.direct_bypass.fetch_add(1, Ordering::Relaxed);
        } else {
            mgr.stats.fallback_direct.fetch_add(1, Ordering::Relaxed);
        }
        pipe_bidirectional(c_r, c_w, d_r, d_w).await;
        return true;
    }
    let mut fbuf = vec![0u8; 65536];
    match tokio::time::timeout(Duration::from_secs(10), d_r.read(&mut fbuf)).await {
        Ok(Ok(n)) if n > 0 => {
            if is_bypass {
                mgr.stats.direct_bypass.fetch_add(1, Ordering::Relaxed);
            } else {
                mgr.stats.fallback_direct.fetch_add(1, Ordering::Relaxed);
            }
            if c_w.write_all(&fbuf[..n]).await.is_ok() {
                copy_one_way(d_r, c_w).await;
            }
            true
        }
        _ => {
            mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
            let _ = c_w
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 23\r\nConnection: close\r\n\r\nProxy and direct failed")
                .await;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_cn_domains_never_bypass_as_domestic() {
        for host in [
            "services.googleapis.cn",
            "googlecnapps.cn",
            "dl.googlecnapps.cn",
            "googledownloads.cn",
            "gvt1-cn.com",
            "gvt2-cn.com",
        ] {
            assert!(
                !should_bypass_host(host, &[], ""),
                "expected {} not to bypass as domestic",
                host
            );
        }
        assert!(should_bypass_host("www.tapd.cn", &[], ""));
    }
}
