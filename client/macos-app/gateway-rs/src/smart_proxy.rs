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

use crate::mihomo::{self, mihomo_request};
use crate::{
    build_insecure_tls_config, expand_home, find_header_end, format_host_port, ip_in_cidr,
    is_private_ip, is_tcp_port_open, parse_host_port, tune_tcp_stream, AppState, LogHub,
    RuntimeConfig,
};

const LOCAL_BYPASS_SUFFIXES: &[&str] = &[
    "localhost",
    ".local",
    ".lan",
    ".internal",
    ".home.arpa",
];

const CLASH_RUNTIME_CANDIDATES: &[&str] = &[
    "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
    "~/.config/mihomo/config.yaml",
];

const MAX_RULESET_LOAD_COUNT: u64 = 5000;
const SUB_RULES_CACHE_TTL: Duration = Duration::from_secs(30);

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RuleTarget {
    DirectOrReject,
    AiGroup,
    OtherProxy,
}

#[derive(Debug)]
enum RuleMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidr(String),
    DomainSet(HashSet<String>),
}

#[derive(Debug)]
struct CompiledSubRule {
    matcher: RuleMatcher,
    target: RuleTarget,
}

#[derive(Clone, Debug)]
struct SubscriptionRuleSnapshot {
    loaded: bool,
    loaded_at: Option<Instant>,
    mode: String,
    hedge_listener_open: bool,
    rules: Arc<Vec<CompiledSubRule>>,
    ai_rule_count: usize,
}

impl Default for SubscriptionRuleSnapshot {
    fn default() -> Self {
        Self {
            loaded: false,
            loaded_at: None,
            mode: "rule".to_string(),
            hedge_listener_open: false,
            rules: Arc::new(Vec::new()),
            ai_rule_count: 0,
        }
    }
}

impl SubscriptionRuleSnapshot {
    fn evaluate_host(&self, host: &str) -> RuleTarget {
        if self.mode == "direct" {
            return RuleTarget::DirectOrReject;
        }
        let h = normalize_host(host);
        if h.is_empty() {
            return RuleTarget::DirectOrReject;
        }
        let ip_opt = h.parse::<IpAddr>().ok();
        for rule in self.rules.iter() {
            let matched = match &rule.matcher {
                RuleMatcher::Domain(d) => h == *d,
                RuleMatcher::DomainSuffix(s) => h == *s || h.ends_with(&format!(".{}", s)),
                RuleMatcher::DomainKeyword(kw) => !kw.is_empty() && h.contains(kw.as_str()),
                RuleMatcher::IpCidr(cidr) => ip_opt.map(|ip| ip_in_cidr(ip, cidr)).unwrap_or(false),
                RuleMatcher::DomainSet(set) => domain_matches_set(&h, set),
            };
            if matched {
                return rule.target;
            }
        }
        RuleTarget::OtherProxy
    }
}

fn domain_matches_set(host: &str, set: &HashSet<String>) -> bool {
    if set.contains(host) {
        return true;
    }
    let mut rest = host;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        if !rest.contains('.') && !set.contains(rest) {
            break;
        }
        if set.contains(rest) {
            return true;
        }
    }
    false
}

fn classify_proxy_target(proxy: &str) -> RuleTarget {
    let p = proxy.trim();
    let up = p.to_ascii_uppercase();
    if matches!(up.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS") {
        return RuleTarget::DirectOrReject;
    }
    let low = p.to_ascii_lowercase();
    for hint in [
        "ai 服务",
        "ai 零丢包",
        "ai 异构",
        "ai 中转",
        "openai",
        "claude",
        "gemini",
        "chatgpt",
        "anthropic",
        "aigc",
    ] {
        if low.contains(hint) {
            return RuleTarget::AiGroup;
        }
    }
    if low
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == "ai")
    {
        return RuleTarget::AiGroup;
    }
    RuleTarget::OtherProxy
}

fn parse_rule_provider_paths(yaml_txt: &str, base_dir: &std::path::Path) -> HashMap<String, std::path::PathBuf> {
    let mut out = HashMap::new();
    let mut in_providers = false;
    let mut cur_name: Option<String> = None;
    let mut name_indent: Option<usize> = None;

    for raw in yaml_txt.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if indent == 0 {
            if trimmed == "rule-providers:" || trimmed.starts_with("rule-providers:") {
                in_providers = true;
                cur_name = None;
                name_indent = None;
            } else if in_providers {
                break;
            }
            continue;
        }
        if !in_providers {
            continue;
        }
        if trimmed.ends_with(':') && !trimmed.contains(' ') {
            let key = trimmed
                .trim_end_matches(':')
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
            if name_indent.is_none() || name_indent == Some(indent) {
                name_indent = Some(indent);
                cur_name = Some(key);
                continue;
            }
        }
        if let Some(ref name) = cur_name {
            if let Some(rest) = trimmed.strip_prefix("path:") {
                let p_raw = rest.trim().trim_matches(|c| c == '"' || c == '\'');
                if !p_raw.is_empty() {
                    let pb = std::path::PathBuf::from(p_raw);
                    let full = if pb.is_absolute() {
                        pb
                    } else {
                        base_dir.join(pb)
                    };
                    out.insert(name.clone(), full);
                }
            }
        }
    }
    out
}

fn load_domain_ruleset_file(path: &std::path::Path) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(txt) = fs::read_to_string(path) else {
        return set;
    };
    for ln in txt.lines() {
        let s = ln.trim();
        let Some(rest) = s.strip_prefix("- ") else {
            continue;
        };
        let dom = rest
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .trim_start_matches("+.")
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !dom.is_empty() && dom.contains('.') && !dom.ends_with(".local") {
            set.insert(dom);
        }
    }
    set
}

fn compile_subscription_snapshot(
    mode: &str,
    hedge_listener_open: bool,
    rules_json: &Value,
    providers_json: Option<&Value>,
    provider_paths: &HashMap<String, std::path::PathBuf>,
) -> SubscriptionRuleSnapshot {
    let norm_mode = {
        let m = mode.trim().to_ascii_lowercase();
        if m.is_empty() { "rule".to_string() } else { m }
    };
    let mut provider_meta: HashMap<String, (String, u64)> = HashMap::new();
    if let Some(pmap) = providers_json
        .and_then(|v| v.get("providers"))
        .and_then(|v| v.as_object())
    {
        for (name, info) in pmap {
            let behavior = info
                .get("behavior")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let count = info.get("ruleCount").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
            provider_meta.insert(name.clone(), (behavior, count));
        }
    }

    let mut rules = Vec::new();
    let mut ai_rule_count = 0usize;
    let mut loaded_sets: HashMap<String, HashSet<String>> = HashMap::new();

    if let Some(arr) = rules_json.get("rules").and_then(|v| v.as_array()) {
        for item in arr {
            let rtype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let payload = item.get("payload").and_then(|v| v.as_str()).unwrap_or("").trim();
            let proxy = item.get("proxy").and_then(|v| v.as_str()).unwrap_or("");
            if payload.is_empty() {
                continue;
            }
            let target = classify_proxy_target(proxy);
            let matcher = match rtype {
                "Domain" => Some(RuleMatcher::Domain(normalize_host(payload))),
                "DomainSuffix" => Some(RuleMatcher::DomainSuffix(
                    normalize_host(payload).trim_start_matches('.').to_string(),
                )),
                "DomainKeyword" => Some(RuleMatcher::DomainKeyword(payload.to_ascii_lowercase())),
                "IPCIDR" | "IPCIDR6" => Some(RuleMatcher::IpCidr(payload.to_string())),
                "RuleSet" => {
                    if !matches!(target, RuleTarget::AiGroup | RuleTarget::DirectOrReject) {
                        None
                    } else {
                        let meta_ok = provider_meta
                            .get(payload)
                            .map(|(beh, cnt)| beh == "domain" && *cnt <= MAX_RULESET_LOAD_COUNT)
                            .unwrap_or(false);
                        if !meta_ok {
                            None
                        } else {
                            let set = loaded_sets
                                .entry(payload.to_string())
                                .or_insert_with(|| {
                                    provider_paths
                                        .get(payload)
                                        .map(|p| load_domain_ruleset_file(p))
                                        .unwrap_or_default()
                                })
                                .clone();
                            if set.is_empty() {
                                None
                            } else {
                                Some(RuleMatcher::DomainSet(set))
                            }
                        }
                    }
                }
                _ => None,
            };
            if let Some(m) = matcher {
                if target == RuleTarget::AiGroup {
                    ai_rule_count += 1;
                }
                rules.push(CompiledSubRule { matcher: m, target });
            }
        }
    }

    SubscriptionRuleSnapshot {
        loaded: true,
        loaded_at: Some(Instant::now()),
        mode: norm_mode,
        hedge_listener_open,
        rules: Arc::new(rules),
        ai_rule_count,
    }
}

fn load_provider_paths_from_disk() -> HashMap<String, std::path::PathBuf> {
    for rel in CLASH_RUNTIME_CANDIDATES {
        let p = expand_home(rel);
        if let Ok(txt) = fs::read_to_string(&p) {
            if let Some(dir) = p.parent() {
                let paths = parse_rule_provider_paths(&txt, dir);
                if !paths.is_empty() {
                    return paths;
                }
            }
        }
    }
    HashMap::new()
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
    remembered_upstream: Option<(String, u16)>,
    scutil_last_at: Option<Instant>,
}

const AI_FAILURE_LOG_COOLDOWN: Duration = Duration::from_secs(10);
const NON_AI_FAILURE_SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

struct FailureLogState {
    ai_last_logged: HashMap<String, Instant>,
    non_ai_window_start: Instant,
    non_ai_total: u64,
    non_ai_by_key: HashMap<(String, String), u64>,
}

impl Default for FailureLogState {
    fn default() -> Self {
        Self {
            ai_last_logged: HashMap::new(),
            non_ai_window_start: Instant::now(),
            non_ai_total: 0,
            non_ai_by_key: HashMap::new(),
        }
    }
}

fn sanitize_failure_host(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .trim();
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(trimmed)
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let clean: String = host_only
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        .take(120)
        .collect();
    if clean.is_empty() {
        "unknown".to_string()
    } else {
        clean.to_ascii_lowercase()
    }
}

pub struct UpstreamManager {
    listen_host: String,
    listen_port: u16,
    fixed_upstream: Option<(String, u16)>,
    candidate_ports: Vec<u16>,
    hedged_upstream: Option<(String, u16)>,
    hedge_delay: Duration,
    log: Arc<LogHub>,
    inner: Mutex<InnerState>,
    scutil_lock: AsyncMutex<()>,
    probe_running: AtomicBool,
    rules_refresh_running: AtomicBool,
    stats: ProxyStats,
    failure_log: Mutex<FailureLogState>,
    started_at: Instant,
    sub_rules: Mutex<SubscriptionRuleSnapshot>,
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
            log,
            inner: Mutex::new(InnerState {
                circuit: CircuitState::Healthy,
                open_until: None,
                host_direct_cache: HashMap::new(),
                consecutive_probe_failures: 0,
                last_probe_at: None,
                cached_upstream: Some(initial_up),
                remembered_upstream: None,
                scutil_last_at: None,
            }),
            scutil_lock: AsyncMutex::new(()),
            probe_running: AtomicBool::new(false),
            rules_refresh_running: AtomicBool::new(false),
            stats: ProxyStats::default(),
            failure_log: Mutex::new(FailureLogState::default()),
            started_at: Instant::now(),
            sub_rules: Mutex::new(SubscriptionRuleSnapshot::default()),
            insecure_tls: build_insecure_tls_config(),
        }
    }

    fn record_failure(&self, stage: &str, host: &str, is_ai: bool) {
        let safe_host = sanitize_failure_host(host);
        let now = Instant::now();
        let mut emit_warn: Option<String> = None;
        let mut emit_summary: Option<String> = None;

        {
            let mut st = self.failure_log.lock();
            if is_ai {
                if st.ai_last_logged.len() > 128 {
                    st.ai_last_logged
                        .retain(|_, ts| now.duration_since(*ts) < NON_AI_FAILURE_SUMMARY_INTERVAL);
                }
                let allow = st
                    .ai_last_logged
                    .get(&safe_host)
                    .map(|ts| now.duration_since(*ts) >= AI_FAILURE_LOG_COOLDOWN)
                    .unwrap_or(true);
                if allow {
                    st.ai_last_logged.insert(safe_host.clone(), now);
                    emit_warn = Some(format!(
                        "AI connection failed: stage={} host={}",
                        stage, safe_host
                    ));
                }
            } else {
                st.non_ai_total += 1;
                *st.non_ai_by_key
                    .entry((stage.to_string(), safe_host))
                    .or_insert(0) += 1;
                if now.duration_since(st.non_ai_window_start) >= NON_AI_FAILURE_SUMMARY_INTERVAL {
                    let total = st.non_ai_total;
                    let mut top: Vec<((String, String), u64)> = st.non_ai_by_key.drain().collect();
                    st.non_ai_total = 0;
                    st.non_ai_window_start = now;
                    top.sort_by(|a, b| b.1.cmp(&a.1));
                    let detail = top
                        .into_iter()
                        .take(6)
                        .map(|((sg, h), cnt)| format!("{} {} x{}", sg, h, cnt))
                        .collect::<Vec<_>>()
                        .join(", ");
                    emit_summary = Some(format!(
                        "Connection failure summary (last 60s, total={}): {}",
                        total, detail
                    ));
                }
            }
        }

        if let Some(msg) = emit_warn {
            self.log.warn("smart_proxy", msg);
        }
        if let Some(msg) = emit_summary {
            self.log.info("smart_proxy", msg);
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

    fn is_hedge_target(&self, host: &str, port: u16) -> bool {
        let Some((ref hh, hp)) = self.hedged_upstream else {
            return false;
        };
        if port != hp {
            return false;
        }
        let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        let h_target = hh.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        h == h_target
            || (matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1")
                && matches!(h_target.as_str(), "127.0.0.1" | "localhost" | "::1"))
    }

    pub fn remember_upstream(&self, host: String, port: u16) {
        if port == 0 || self.is_self_target(&host, port) || self.is_hedge_target(&host, port) {
            return;
        }
        let mut st = self.inner.lock();
        st.remembered_upstream = Some((host, port));
    }

    pub fn current_upstream(&self) -> Option<(String, u16)> {
        let st = self.inner.lock();
        st.cached_upstream
            .clone()
            .or_else(|| st.remembered_upstream.clone())
    }

    pub fn invalidate_subscription_rules(&self) {
        self.sub_rules.lock().loaded_at = None;
    }

    pub async fn refresh_subscription_rules(&self) {
        let (cfg_res, rules_res, prov_res) = tokio::join!(
            mihomo_request("GET", "/configs", None, 1.5),
            mihomo_request("GET", "/rules", None, 2.0),
            mihomo_request("GET", "/providers/rules", None, 2.0),
        );
        let hedge_open = match &self.hedged_upstream {
            Some((h, p)) => is_tcp_port_open(h, *p, 150).await,
            None => false,
        };
        if rules_res.0 != 200 {
            let mut snap = self.sub_rules.lock();
            snap.hedge_listener_open = hedge_open;
            snap.loaded_at = Some(Instant::now());
            return;
        }
        let mode = if cfg_res.0 == 200 {
            serde_json::from_str::<Value>(&cfg_res.1)
                .ok()
                .and_then(|v| v.get("mode").and_then(|m| m.as_str()).map(|s| s.to_string()))
                .unwrap_or_else(|| "rule".to_string())
        } else {
            "rule".to_string()
        };
        let Ok(rules_json) = serde_json::from_str::<Value>(&rules_res.1) else {
            return;
        };
        let prov_json = if prov_res.0 == 200 {
            serde_json::from_str::<Value>(&prov_res.1).ok()
        } else {
            None
        };
        let provider_paths = load_provider_paths_from_disk();
        let next = compile_subscription_snapshot(
            &mode,
            hedge_open,
            &rules_json,
            prov_json.as_ref(),
            &provider_paths,
        );
        let prev_ai = self.sub_rules.lock().ai_rule_count;
        let prev_mode = self.sub_rules.lock().mode.clone();
        let changed = prev_ai != next.ai_rule_count || prev_mode != next.mode;
        let new_mode = next.mode.clone();
        let new_ai = next.ai_rule_count;
        let new_total = next.rules.len();
        *self.sub_rules.lock() = next;
        if changed {
            self.log.info(
                "smart_proxy",
                format!(
                    "Loaded subscription rules snapshot: mode={} rules={} ai_rules={} hedge_open={}",
                    new_mode, new_total, new_ai, hedge_open
                ),
            );
        }
    }

    fn maybe_spawn_rules_refresh(self: &Arc<Self>) {
        let stale = {
            let snap = self.sub_rules.lock();
            !snap.loaded
                || snap
                    .loaded_at
                    .map(|t| t.elapsed() >= SUB_RULES_CACHE_TTL)
                    .unwrap_or(true)
        };
        if !stale {
            return;
        }
        if self
            .rules_refresh_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            me.refresh_subscription_rules().await;
            me.rules_refresh_running.store(false, Ordering::SeqCst);
        });
    }

    fn is_ai_host_cached(&self, host: &str) -> bool {
        let snap = self.sub_rules.lock();
        snap.mode != "direct" && snap.evaluate_host(host) == RuleTarget::AiGroup
    }

    fn is_hedged_ai_host(self: &Arc<Self>, host: &str) -> bool {
        self.maybe_spawn_rules_refresh();
        self.is_ai_host_cached(host)
    }

    fn can_use_hedge_for(self: &Arc<Self>, host: &str, up: &(String, u16)) -> bool {
        if !self.hedged_upstream.as_ref().map(|h| h != up).unwrap_or(false) {
            return false;
        }
        self.maybe_spawn_rules_refresh();
        let snap = self.sub_rules.lock();
        snap.hedge_listener_open
            && snap.mode != "direct"
            && snap.evaluate_host(host) == RuleTarget::AiGroup
    }

    async fn read_scutil_system_proxy(&self) -> Option<(String, u16)> {
        let out = tokio::time::timeout(
            Duration::from_millis(1500),
            tokio::process::Command::new("/usr/sbin/scutil")
                .arg("--proxy")
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut kv: HashMap<String, String> = HashMap::new();
        let mut in_exc = false;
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
                    if p > 0 && !self.is_self_target(h, p) && !self.is_hedge_target(h, p) {
                        return Some((h.clone(), p));
                    }
                }
            }
        } else if kv.get("HTTPSEnable").map(|v| v == "1").unwrap_or(false) {
            if let (Some(h), Some(ps)) = (kv.get("HTTPSProxy"), kv.get("HTTPSPort")) {
                if let Ok(p) = ps.parse::<u16>() {
                    if p > 0 && !self.is_self_target(h, p) && !self.is_hedge_target(h, p) {
                        return Some((h.clone(), p));
                    }
                }
            }
        }
        None
    }

    pub async fn refresh_discovery(&self) -> Option<(String, u16)> {
        if let Some(ref fixed) = self.fixed_upstream {
            return Some(fixed.clone());
        }
        {
            let st = self.inner.lock();
            if st.circuit != CircuitState::PortClosed {
                if let (Some(ts), Some(ref up)) = (st.scutil_last_at, &st.cached_upstream) {
                    if ts.elapsed() < SCUTIL_CACHE_TTL {
                        return Some(up.clone());
                    }
                }
            }
        }
        let _guard = self.scutil_lock.lock().await;
        {
            let st = self.inner.lock();
            if st.circuit != CircuitState::PortClosed {
                if let (Some(ts), Some(ref up)) = (st.scutil_last_at, &st.cached_upstream) {
                    if ts.elapsed() < SCUTIL_CACHE_TTL {
                        return Some(up.clone());
                    }
                }
            }
        }

        let scutil_up = self.read_scutil_system_proxy().await;
        let live_mihomo_port = mihomo::query_live_proxy_port().await;
        let remembered = self.inner.lock().remembered_upstream.clone();
        let clash_ports = mihomo::read_clash_configured_ports();

        let mut upstream: Option<(String, u16)> = None;
        let mut live_found = false;

        // 1) 实时系统代理（非自身、非逃生端口且 TCP 可连）
        if let Some((h, p)) = scutil_up {
            if is_tcp_port_open(&h, p, 150).await {
                upstream = Some((h, p));
                live_found = true;
            }
        }

        // 2) 实时 Mihomo `/configs` 端口
        if upstream.is_none() {
            if let Some(p) = live_mihomo_port {
                if !self.is_self_target("127.0.0.1", p)
                    && !self.is_hedge_target("127.0.0.1", p)
                    && is_tcp_port_open("127.0.0.1", p, 120).await
                {
                    upstream = Some(("127.0.0.1".to_string(), p));
                    live_found = true;
                }
            }
        }

        // 3) 记住的上游端口（例如系统代理切至 smart_port 前捕获的非 Clash Verge 代理端口）
        if upstream.is_none() {
            if let Some((h, p)) = remembered.clone() {
                if !self.is_self_target(&h, p)
                    && !self.is_hedge_target(&h, p)
                    && is_tcp_port_open(&h, p, 120).await
                {
                    upstream = Some((h, p));
                    live_found = true;
                }
            }
        }

        // 4) 本地 Clash/Verge 配置端口 ∪ config.json upstream_ports
        if upstream.is_none() {
            let mut merged_ports = Vec::new();
            for p in clash_ports
                .iter()
                .copied()
                .chain(self.candidate_ports.iter().copied())
            {
                if p > 0
                    && !self.is_self_target("127.0.0.1", p)
                    && !self.is_hedge_target("127.0.0.1", p)
                    && !merged_ports.contains(&p)
                {
                    merged_ports.push(p);
                }
            }
            for p in merged_ports {
                if is_tcp_port_open("127.0.0.1", p, 120).await {
                    upstream = Some(("127.0.0.1".to_string(), p));
                    live_found = true;
                    break;
                }
            }
        }

        // 5) 全离线兜底（仅供 port_closed 展示预期目标）
        if upstream.is_none() {
            upstream = remembered
                .filter(|(h, p)| !self.is_self_target(h, *p) && !self.is_hedge_target(h, *p))
                .or_else(|| {
                    clash_ports
                        .into_iter()
                        .find(|&p| {
                            p > 0
                                && !self.is_self_target("127.0.0.1", p)
                                && !self.is_hedge_target("127.0.0.1", p)
                        })
                        .map(|p| ("127.0.0.1".to_string(), p))
                })
                .or_else(|| Some(("127.0.0.1".to_string(), self.candidate_ports[0])));
        }

        let mut changed_log: Option<String> = None;
        let mut recovered_from_closed = false;
        {
            let mut st = self.inner.lock();
            if live_found {
                let prev = st.cached_upstream.clone();
                if let Some(ref next_up) = upstream {
                    st.remembered_upstream = Some(next_up.clone());
                    if prev.as_ref() != Some(next_up) {
                        let old_s = prev
                            .as_ref()
                            .map(|(h, p)| format_host_port(h, *p))
                            .unwrap_or_else(|| "none".to_string());
                        changed_log = Some(format!(
                            "Discovered upstream proxy change: {} -> {}",
                            old_s,
                            format_host_port(&next_up.0, next_up.1)
                        ));
                    }
                }
                if st.circuit == CircuitState::PortClosed {
                    st.circuit = CircuitState::Healthy;
                    st.open_until = None;
                    st.consecutive_probe_failures = 0;
                    recovered_from_closed = true;
                }
            }
            st.cached_upstream = upstream.clone();
            st.scutil_last_at = Some(Instant::now());
        }
        if let Some(msg) = changed_log {
            self.log.info("smart_proxy", msg);
        }
        if recovered_from_closed {
            self.log
                .info("smart_proxy", "Upstream recovered: port_closed -> healthy");
        }
        upstream
    }

    async fn decide_route(self: &Arc<Self>, host: &str) -> (bool, &'static str, Option<(String, u16)>) {
        let upstream = self.refresh_discovery().await;
        if should_bypass_host(host) {
            return (false, "bypass", upstream);
        }
        let now = Instant::now();
        let host_key = normalize_host(host);
        let is_ai = self.is_hedged_ai_host(&host_key);
        let mut st = self.inner.lock();
        match st.circuit {
            CircuitState::Healthy => (true, "healthy", upstream),
            CircuitState::ProxyUnhealthy if is_ai => (true, "healthy", upstream),
            CircuitState::PortClosed | CircuitState::ProxyUnhealthy => {
                if let Some(&exp) = st.host_direct_cache.get(&host_key) {
                    if now < exp {
                        return (false, st.circuit.as_str(), upstream);
                    }
                    st.host_direct_cache.remove(&host_key);
                }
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
        st.scutil_last_at = None;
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
        let upstream = self.refresh_discovery().await;
        if let Some((ref h, p)) = upstream {
            if is_tcp_port_open(h, p, 250).await {
                let mut st = self.inner.lock();
                st.circuit = CircuitState::Healthy;
                st.open_until = None;
            }
        }
        self.invalidate_subscription_rules();
        self.refresh_subscription_rules().await;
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

    pub async fn status_value(self: &Arc<Self>) -> Value {
        let upstream = self.refresh_discovery().await;
        self.maybe_spawn_rules_refresh();
        let (sub_mode, sub_ai_rules, hedge_open) = {
            let s = self.sub_rules.lock();
            (s.mode.clone(), s.ai_rule_count, s.hedge_listener_open)
        };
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
            "mode": "subscription",
            "routing_mode": "subscription",
            "subscription_mode": sub_mode,
            "subscription_ai_rules": sub_ai_rules,
            "hedge_listener_open": hedge_open,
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

/// 仅放行本机回环、私网 IP、单标签内网名与 `.local/.lan/.internal/.home.arpa` 防自环；
/// 所有公网域名（含 `.cn` 与集群域名）一律交给上游 Mihomo 按当前激活订阅分流。
fn should_bypass_host(host: &str) -> bool {
    let h = normalize_host(host);
    if h.is_empty() || h == "localhost" {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_private_ip(ip);
    }
    if !h.contains('.') {
        return true;
    }
    matches_any_suffix(&h, LOCAL_BYPASS_SUFFIXES)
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
    state.smart.refresh_subscription_rules().await;
    state.log.info(
        "smart_proxy",
        format!(
            "listening on {}:{} (mode=subscription, fixed_upstream={}, hedged_upstream={}, hedge_delay={:.2}s)",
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
                if let Some(ext_name) = crate::net_guard::sync_isp_precheck_external(&state) {
                    send_json_response(
                        &mut c_w,
                        200,
                        "OK",
                        &json!({
                            "ok": true,
                            "started": false,
                            "message": format!("当前为外部订阅（{}），已自动暂停 Kuroshio 优选同步", ext_name),
                        }),
                    )
                    .await;
                    return;
                }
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
            ("GET", "/__kuroshio_gateway/update/status") => {
                let res = state.updater.status_json();
                send_json_response(&mut c_w, 200, "OK", &res).await;
                return;
            }
            ("POST", "/__kuroshio_gateway/action/check-update") => {
                let upd = crate::updater::check_for_updates(Arc::clone(&state), true).await;
                let ok = upd.state != "failed";
                let msg = if !upd.message.is_empty() {
                    upd.message.clone()
                } else if ok {
                    "已完成版本检查".to_string()
                } else {
                    upd.error.clone()
                };
                send_json_response(
                    &mut c_w,
                    200,
                    "OK",
                    &json!({
                        "ok": ok,
                        "message": msg,
                        "update": upd,
                    }),
                )
                .await;
                return;
            }
            ("POST", "/__kuroshio_gateway/action/install-update") => {
                let started = crate::updater::start_install_update_async(Arc::clone(&state));
                if started {
                    send_json_response(
                        &mut c_w,
                        202,
                        "Accepted",
                        &json!({
                            "ok": true,
                            "started": true,
                            "message": "已开始后台下载并校验更新…",
                        }),
                    )
                    .await;
                } else {
                    send_json_response(
                        &mut c_w,
                        409,
                        "Conflict",
                        &json!({
                            "ok": false,
                            "started": false,
                            "message": "更新任务正在进行中",
                        }),
                    )
                    .await;
                }
                return;
            }
            ("GET", "/__kuroshio_gateway/rules/learned-bulk.yaml") => {
                let extra_skip = state.learner.known_domains_snapshot();
                let yaml = state.guard.render_learned_bulk_yaml(&extra_skip);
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
            mgr.record_failure("bypass_connect", &host, mgr.is_hedged_ai_host(&host));
            return;
        };
        let Some(init_buf) = init_opt else { return };
        tune_tcp_stream(&d_stream);
        let (d_r, mut d_w) = d_stream.into_split();
        if !init_buf.is_empty() && d_w.write_all(&init_buf).await.is_err() {
            mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
            mgr.record_failure("bypass_write", &host, mgr.is_hedged_ai_host(&host));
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
                            && mgr.can_use_hedge_for(&host, up)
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
    // 订阅为唯一规则源：上游健康（未拒绝连接且熔断未打开）时，单站失败严禁静默绕过订阅切直连。
    let allow_direct_fallback =
        upstream_refused || matches!(effective_state, "port_closed" | "proxy_unhealthy");
    if !allow_direct_fallback
        || (is_ai_host && !upstream_refused && effective_state != "port_closed")
    {
        if upstream_failed && !upstream_refused {
            if let Some(up) = upstream {
                mgr.schedule_probe(up);
            }
        }
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        mgr.record_failure("upstream_tunnel", &host, is_ai_host);
        return;
    }

    let Ok(Ok(d_stream)) = tokio::time::timeout(
        Duration::from_secs(5),
        crate::connect_direct_tcp(&host, port, phys_iface.as_deref()),
    )
    .await
    else {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        mgr.record_failure("direct_fallback_connect", &host, is_ai_host);
        return;
    };
    tune_tcp_stream(&d_stream);
    let (mut d_r, mut d_w) = d_stream.into_split();
    if !initial_buf.is_empty() && d_w.write_all(&initial_buf).await.is_err() {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        mgr.record_failure("direct_fallback_write", &host, is_ai_host);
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
                mgr.record_failure("direct_fallback_read", &host, is_ai_host);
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
    let allow_direct_fallback =
        upstream_refused || matches!(effective_state, "port_closed" | "proxy_unhealthy");
    if !allow_direct_fallback
        || (is_ai_host && !upstream_refused && effective_state != "port_closed")
    {
        if upstream_failed && !upstream_refused {
            if let Some(up) = upstream {
                mgr.schedule_probe(up);
            }
        }
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        mgr.record_failure("plain_upstream", &host, is_ai_host);
        let msg = if is_ai_host {
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 31\r\nConnection: close\r\n\r\nUpstream proxy failed (AI host)".as_slice()
        } else {
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 21\r\nConnection: close\r\n\r\nUpstream proxy failed".as_slice()
        };
        let _ = c_w.write_all(msg).await;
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
        let stage = if is_bypass {
            "plain_bypass_connect"
        } else {
            "plain_direct_connect"
        };
        mgr.record_failure(stage, host, mgr.is_ai_host_cached(host));
        let _ = c_w
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 23\r\nConnection: close\r\n\r\nProxy and direct failed")
            .await;
        return false;
    };
    tune_tcp_stream(&d_stream);
    let (mut d_r, mut d_w) = d_stream.into_split();
    if d_w.write_all(direct_head).await.is_err() || d_w.write_all(body).await.is_err() {
        mgr.stats.failed.fetch_add(1, Ordering::Relaxed);
        let stage = if is_bypass {
            "plain_bypass_write"
        } else {
            "plain_direct_write"
        };
        mgr.record_failure(stage, host, mgr.is_ai_host_cached(host));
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
            let stage = if is_bypass {
                "plain_bypass_read"
            } else {
                "plain_direct_read"
            };
            mgr.record_failure(stage, host, mgr.is_ai_host_cached(host));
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
    fn only_local_and_private_hosts_bypass_subscription() {
        for bypass in [
            "localhost",
            "127.0.0.1",
            "::1",
            "192.168.1.10",
            "10.0.0.5",
            "172.16.0.9",
            "foo.local",
            "router.lan",
            "intranet",
        ] {
            assert!(should_bypass_host(bypass), "expected {} to bypass", bypass);
        }
        for sub_routed in [
            "www.tapd.cn",
            "www.baidu.com",
            "qq.com",
            "services.googleapis.cn",
            "edge.example.com",
            "api.openai.com",
            "github.com",
        ] {
            assert!(
                !should_bypass_host(sub_routed),
                "expected {} to follow subscription",
                sub_routed
            );
        }
    }

    #[test]
    fn subscription_rule_snapshot_respects_order_rulesets_and_direct_mode() {
        let dir = std::env::temp_dir().join(format!(
            "kuroshio-sub-rules-test-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let rs_file = dir.join("learned-ai.yaml");
        let _ = fs::write(&rs_file, "payload:\n  - '+.custom-ai.example.net'\n");

        let mut provider_paths = HashMap::new();
        provider_paths.insert("learned-ai-landing".to_string(), rs_file);

        let providers_json = json!({
            "providers": {
                "learned-ai-landing": { "behavior": "Domain", "ruleCount": 1 },
                "direct": { "behavior": "Domain", "ruleCount": 100000 }
            }
        });
        let rules_json = json!({
            "rules": [
                { "type": "DomainSuffix", "payload": "example.org", "proxy": "DIRECT" },
                { "type": "RuleSet", "payload": "learned-ai-landing", "proxy": "🤖 AI 服务" },
                { "type": "DomainSuffix", "payload": "cdn.hf.co", "proxy": "📺 视频与大流量分流" },
                { "type": "DomainSuffix", "payload": "hf.co", "proxy": "🤖 AI 服务" },
                { "type": "DomainSuffix", "payload": "openai.com", "proxy": "OpenAI" },
                { "type": "RuleSet", "payload": "direct", "proxy": "DIRECT" }
            ]
        });

        let snap = compile_subscription_snapshot(
            "rule",
            true,
            &rules_json,
            Some(&providers_json),
            &provider_paths,
        );
        assert_eq!(snap.evaluate_host("api.example.org"), RuleTarget::DirectOrReject);
        assert_eq!(snap.evaluate_host("sub.custom-ai.example.net"), RuleTarget::AiGroup);
        assert_eq!(snap.evaluate_host("cdn.hf.co"), RuleTarget::OtherProxy);
        assert_eq!(snap.evaluate_host("huggingface.co"), RuleTarget::OtherProxy);
        assert_eq!(snap.evaluate_host("api.hf.co"), RuleTarget::AiGroup);
        assert_eq!(snap.evaluate_host("api.openai.com"), RuleTarget::AiGroup);
        assert_eq!(snap.ai_rule_count, 3);

        let direct_snap = compile_subscription_snapshot(
            "direct",
            true,
            &rules_json,
            Some(&providers_json),
            &provider_paths,
        );
        assert_eq!(direct_snap.evaluate_host("api.openai.com"), RuleTarget::DirectOrReject);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_failure_rate_limits_ai_and_summarizes_non_ai_without_paths() {
        let log = Arc::new(LogHub::new(None));
        let cfg = RuntimeConfig {
            client: crate::ClientConfigFile::default(),
            host: "127.0.0.1".to_string(),
            smart_port: 7898,
            accel_port: 7899,
            hedge_addr: None,
            hedge_delay_sec: 1.0,
            fixed_upstream: None,
            parent_pid: None,
            auto_gzip: true,
            flush_once: false,
            no_log_file: true,
            no_gui_env: true,
        };
        let mgr = UpstreamManager::new(&cfg, log.clone());

        mgr.record_failure("upstream_tunnel", "API.Anthropic.com:443/v1/messages?token=secret", true);
        mgr.record_failure("upstream_tunnel", "api.anthropic.com", true);
        let entries = log.recent(10);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].level, "WARN");
        assert!(entries[0].message.contains("api.anthropic.com"));
        assert!(!entries[0].message.contains("secret"));
        assert!(!entries[0].message.contains("/v1/messages"));

        mgr.failure_log.lock().non_ai_window_start =
            Instant::now() - Duration::from_secs(61);
        mgr.record_failure("bypass_connect", "cdn.example.net:443/file?key=abc", false);
        let entries = log.recent(10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].level, "INFO");
        assert!(entries[1].message.contains("Connection failure summary (last 60s, total=1):"));
        assert!(entries[1].message.contains("bypass_connect cdn.example.net x1"));
        assert!(!entries[1].message.contains("abc"));
    }

    #[tokio::test]
    async fn remember_upstream_filters_self_and_hedge_and_recovers_port_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let custom_port = listener.local_addr().unwrap().port();
        let log = Arc::new(LogHub::new(None));
        let cfg = RuntimeConfig {
            client: crate::ClientConfigFile::default(),
            host: "127.0.0.1".to_string(),
            smart_port: 7898,
            accel_port: 7899,
            hedge_addr: Some(("127.0.0.1".to_string(), 7895)),
            hedge_delay_sec: 1.0,
            fixed_upstream: None,
            parent_pid: None,
            auto_gzip: true,
            flush_once: false,
            no_log_file: true,
            no_gui_env: true,
        };
        let mgr = UpstreamManager::new(&cfg, log);
        mgr.remember_upstream("127.0.0.1".to_string(), 7898);
        mgr.remember_upstream("127.0.0.1".to_string(), 7895);
        mgr.remember_upstream("127.0.0.1".to_string(), 0);
        assert_eq!(mgr.inner.lock().remembered_upstream, None);

        mgr.remember_upstream("127.0.0.1".to_string(), custom_port);
        assert_eq!(
            mgr.inner.lock().remembered_upstream,
            Some(("127.0.0.1".to_string(), custom_port))
        );
        // 标记 port_closed 后应清缓存并重新探测到 custom_port
        mgr.record_port_closed();
        assert!(mgr.inner.lock().scutil_last_at.is_none());
        let discovered = mgr.refresh_discovery().await;
        // 本机若存在活跃系统代理/Mihomo，则只验证返回值是合法非 self/hedge 端口
        if let Some((h, p)) = discovered {
            assert!(!mgr.is_self_target(&h, p));
            assert!(!mgr.is_hedge_target(&h, p));
            assert!(p > 0);
        } else {
            panic!("expected discovered upstream");
        }
        assert_eq!(mgr.inner.lock().circuit, CircuitState::Healthy);
        drop(listener);
    }
}
