use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use chrono::Local;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use url::Url;

use crate::mihomo::mihomo_request;
use crate::{
    atomic_write_bytes, expand_home, normalize_domain_bare, unix_now_secs, AppState,
    ClientConfigFile, LogHub,
};

const SIGNATURE_GROUP: &str = "🛡️ AI 零丢包自动容灾";
const PROFILE_CHECK_TTL: Duration = Duration::from_secs(5);
const NEGATIVE_CACHE_TTL_SEC: f64 = 7.0 * 86400.0;
const SEED_FAIL_COOLDOWN_SEC: f64 = 1800.0;

const RULE_PROVIDERS: &[&str] = &[
    "learned-ai-landing",
    "learned-ai-relay",
    "learned-ai-cf",
    "learned-ai-direct",
];

const RULESET_FILES: &[&str] = &[
    "kuroshio-ai-landing.yaml",
    "kuroshio-ai-relay.yaml",
    "kuroshio-ai-cf.yaml",
    "kuroshio-ai-direct.yaml",
];

const SKIP_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".internal",
    ".invalid",
    ".cn",
    ".schema.org",
    "schema.org",
    "json-schema.org",
    ".npmjs.org",
    "npmjs.org",
    ".w3.org",
    "w3.org",
    ".apache.org",
    "apache.org",
    ".openai.com",
    ".chatgpt.com",
    ".anthropic.com",
    ".claude.ai",
    ".claude.com",
    ".apple.com",
    ".icloud.com",
    ".mzstatic.com",
    ".cdn-apple.com",
    ".weixin.qq.com",
    ".qq.com",
    ".qpic.cn",
    ".wechat.com",
    ".dingtalk.com",
    ".feishu.cn",
    ".feishucdn.com",
    ".bytedance.com",
    ".byteimg.com",
    ".bilibili.com",
    ".hdslb.com",
    ".baidu.com",
    ".taobao.com",
    ".tmall.com",
    ".alicdn.com",
    ".jd.com",
    ".alipay.com",
    ".weibo.com",
    ".zhihu.com",
    ".163.com",
    ".126.net",
    ".127.net",
    ".netease.com",
    ".kugou.com",
    ".kuwo.cn",
    ".douban.com",
    ".xiaohongshu.com",
    ".xhscdn.com",
    ".mihoyo.com",
    ".hoyoverse.com",
    ".figma.com",
    ".doubleclick.net",
    ".googlesyndication.com",
    ".google-analytics.com",
    ".googletagmanager.com",
    ".gstatic.com",
    ".googleapis.com",
    ".google.com",
    ".youtube.com",
    ".ytimg.com",
    ".googlevideo.com",
    ".cloudflare.com",
    ".cloudflareinsights.com",
    ".jsdelivr.net",
    ".github.com",
    ".githubusercontent.com",
    ".githubassets.com",
    ".microsoft.com",
    ".windows.com",
    ".office.com",
    ".live.com",
    ".bing.com",
    ".steamcontent.com",
    ".steampowered.com",
    ".telegram.org",
    ".discord.com",
    ".slack.com",
    ".notion.so",
    ".zoom.us",
    ".netflix.com",
    ".spotify.com",
    ".x.com",
    ".twitter.com",
    ".twimg.com",
    ".instagram.com",
    ".facebook.com",
    ".fbcdn.net",
    ".tiktok.com",
    ".tiktokcdn.com",
    ".jetbrains.com",
    ".sentry.io",
    ".datadoghq.com",
];

const AI_HEADER_HINTS: &[&str] = &[
    "x-stainless-",
    "openai-organization",
    "openai-processing-ms",
    "openai-version",
    "anthropic-ratelimit",
    "anthropic-organization",
    "mcp-protocol-version",
    "x-oneapi-",
    "x-newapi-",
    "x-ratelimit-limit-tokens",
    "x-ratelimit-remaining-tokens",
    "cf-aig-",
];

const AI_JSON_ERROR_KEYWORDS: &[&str] = &[
    "api key",
    "api_key",
    "x-api-key",
    "authorization",
    "bearer",
    "invalid_api_key",
    "authentication_error",
    "invalid_request_error",
    "permission_error",
    "unauthorized",
    "missing auth",
    "token",
    "openai",
    "anthropic",
    "claude",
    "gemini",
    "quota",
    "rate_limit",
    "model",
    "密钥",
    "令牌",
    "鉴权",
];

const STRONG_AI_BODY_KEYWORDS: &[&str] = &[
    "openai",
    "anthropic",
    "claude",
    "gemini",
    "invalid_api_key",
    "api_key",
    "x-api-key",
    "oneapi",
    "newapi",
    "chatgpt",
    "chat_completion",
    "model",
    "密钥",
    "令牌",
];

const GEO_BLOCK_KEYWORDS: &[&str] = &[
    "unsupported_country",
    "country, region, or territory not supported",
    "location is not supported",
    "not available in your country",
    "just a moment...",
    "cf-chl-bypass",
    "attention required! | cloudflare",
];

fn neg_cache_path() -> PathBuf {
    expand_home("~/.local/state/kuroshio-ai-learner/negative_cache.json")
}

#[derive(Clone, Debug)]
struct LearnerConfig {
    cluster_id: String,
    console_urls: Vec<String>,
    bearer_token: String,
    proxy_url: String,
}

struct Candidate {
    host: String,
    process: String,
    explicit_seed: bool,
}

struct LearnerInner {
    configured: bool,
    profile_active: Option<bool>,
    profile_checked_at: Option<Instant>,
    profile_fail_streak: u32,
    known_domains: HashSet<String>,
    in_flight: HashSet<String>,
    last_updated_at: String,
    neg_cache: HashMap<String, f64>,
    seed_fail_cache: HashMap<String, f64>,
    seed_mtimes: HashMap<String, f64>,
}

pub struct LearnerState {
    log: Arc<LogHub>,
    inner: Mutex<LearnerInner>,
}

impl LearnerState {
    pub fn new(log: Arc<LogHub>) -> Self {
        Self {
            log,
            inner: Mutex::new(LearnerInner {
                configured: false,
                profile_active: None,
                profile_checked_at: None,
                profile_fail_streak: 0,
                known_domains: HashSet::new(),
                in_flight: HashSet::new(),
                last_updated_at: String::new(),
                neg_cache: HashMap::new(),
                seed_fail_cache: HashMap::new(),
                seed_mtimes: HashMap::new(),
            }),
        }
    }

    pub fn status_json(&self) -> Value {
        let g = self.inner.lock();
        json!({
            "configured": g.configured,
            "profile_active": g.profile_active.unwrap_or(false),
            "known_count": g.known_domains.len(),
            "in_flight_count": g.in_flight.len(),
            "last_updated_at": g.last_updated_at,
        })
    }

    pub fn known_domains_snapshot(&self) -> HashSet<String> {
        self.inner.lock().known_domains.clone()
    }

    fn save_neg_cache(&self) {
        let map = self.inner.lock().neg_cache.clone();
        if let Ok(bytes) = serde_json::to_vec_pretty(&map) {
            let _ = atomic_write_bytes(&neg_cache_path(), &bytes, 0o600);
        }
    }

    fn enqueue(
        &self,
        tx: &mpsc::Sender<Candidate>,
        host: String,
        process: String,
        explicit_seed: bool,
    ) {
        {
            let mut g = self.inner.lock();
            if g.in_flight.contains(&host) || g.known_domains.contains(&host) {
                return;
            }
            let now = unix_now_secs();
            if explicit_seed {
                if let Some(&ts) = g.seed_fail_cache.get(&host) {
                    if now - ts < SEED_FAIL_COOLDOWN_SEC {
                        return;
                    }
                }
            } else if let Some(&ts) = g.neg_cache.get(&host) {
                if now - ts < NEGATIVE_CACHE_TTL_SEC {
                    return;
                }
            }
            g.in_flight.insert(host.clone());
        }
        if tx
            .try_send(Candidate {
                host: host.clone(),
                process,
                explicit_seed,
            })
            .is_err()
        {
            self.inner.lock().in_flight.remove(&host);
        }
    }

    async fn is_profile_active(&self) -> bool {
        {
            let g = self.inner.lock();
            if let (Some(active), Some(ts)) = (g.profile_active, g.profile_checked_at) {
                if ts.elapsed() < PROFILE_CHECK_TTL {
                    return active;
                }
            }
        }
        let q = urlencoding::encode(SIGNATURE_GROUP);
        let (st, _) = mihomo_request("GET", &format!("/proxies/{}", q), None, 3.0).await;
        let (active, changed) = {
            let mut g = self.inner.lock();
            let prev = g.profile_active;
            let active = if st == 200 {
                g.profile_fail_streak = 0;
                true
            } else if st == 404 {
                g.profile_fail_streak = 0;
                false
            } else if st == 0 && prev == Some(true) {
                g.profile_fail_streak += 1;
                if g.profile_fail_streak < 3 {
                    g.profile_checked_at = Some(Instant::now());
                    return true;
                }
                false
            } else {
                false
            };
            g.profile_active = Some(active);
            g.profile_checked_at = Some(Instant::now());
            (active, prev != Some(active))
        };
        if changed {
            if active {
                self.log
                    .info("ai_learner", "Kuroshio Clash profile active; AI learner enabled");
            } else {
                self.log.info(
                    "ai_learner",
                    "Kuroshio Clash profile inactive (or Clash stopped); standing by",
                );
            }
        }
        active
    }
}

fn load_neg_cache() -> HashMap<String, f64> {
    let Ok(txt) = fs::read_to_string(neg_cache_path()) else {
        return HashMap::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&txt) else {
        return HashMap::new();
    };
    let now = unix_now_secs();
    let mut out = HashMap::new();
    if let Some(obj) = v.as_object() {
        for (k, val) in obj {
            if let Some(ts) = val.as_f64() {
                if now - ts < NEGATIVE_CACHE_TTL_SEC {
                    out.insert(k.clone(), ts);
                }
            }
        }
    }
    out
}

fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.contains("://") {
        let parsed = Url::parse(&s).ok()?;
        s = parsed.host_str()?.to_string();
    }
    s = s
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_matches('.')
        .to_string();
    if s.len() < 4 || s.len() > 190 || !s.contains('.') {
        return None;
    }
    if s.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(s)
}

pub fn collect_cluster_infra_hosts(client: &ClientConfigFile) -> (HashSet<String>, Vec<String>) {
    let mut exact_skip = HashSet::new();
    let mut prefix_set = HashSet::new();

    for c in client.all_clusters() {
        let base = normalize_domain_bare(&c.base_domain);
        if !base.is_empty() {
            exact_skip.insert(base.clone());
            prefix_set.insert(format!("v6.{}", base));
            prefix_set.insert(format!("relay.{}", base));
        }
        for raw_host in [&c.edge_host, &c.landing_host] {
            if let Some(h) = normalize_domain(raw_host) {
                prefix_set.insert(h);
            }
        }
        for raw_url in c.effective_console_urls() {
            if let Some(h) = normalize_domain(&raw_url) {
                prefix_set.insert(h);
            }
        }
        if let Some(h) = normalize_domain(&c.web_console_url) {
            prefix_set.insert(h);
        }
        for raw_url in [&c.sub_url_cf, &c.sub_url_direct] {
            if let Some(h) = normalize_domain(raw_url) {
                prefix_set.insert(h);
            }
        }
    }
    for raw_bypass in &client.extra_no_proxy {
        if let Some(h) = normalize_domain(raw_bypass) {
            prefix_set.insert(h);
        }
    }

    let mut prefix_skip: Vec<String> = prefix_set.into_iter().collect();
    prefix_skip.sort();
    (exact_skip, prefix_skip)
}

fn should_skip_domain(host: &str, exact_infra: &HashSet<String>, prefix_infra: &[String]) -> bool {
    if exact_infra.contains(host) {
        return true;
    }
    for infra in prefix_infra {
        if !infra.is_empty() && (host == infra || host.ends_with(&format!(".{}", infra))) {
            return true;
        }
    }
    for &suf in SKIP_SUFFIXES {
        if let Some(bare) = suf.strip_prefix('.') {
            if host == bare || host.ends_with(suf) {
                return true;
            }
        } else if host == suf {
            return true;
        }
    }
    false
}

fn escape_curl_cfg(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn load_domains_from_ruleset_dir(ruleset_dir: &Path) -> Vec<String> {
    let mut out = HashSet::new();
    for fname in RULESET_FILES {
        let Ok(txt) = fs::read_to_string(ruleset_dir.join(fname)) else {
            continue;
        };
        for ln in txt.lines() {
            let s = ln.trim();
            let Some(rest) = s.strip_prefix("- ") else {
                continue;
            };
            let dom_raw = rest
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .trim_start_matches("+.")
                .trim_start_matches('.');
            if let Some(dom) = normalize_domain(dom_raw) {
                if !dom.ends_with(".local") && !dom.ends_with(".invalid") {
                    out.insert(dom);
                }
            }
        }
    }
    let mut sorted: Vec<String> = out.into_iter().collect();
    sorted.sort();
    sorted
}

async fn fetch_known_domains_from_console(cfg: &LearnerConfig) -> Option<Vec<String>> {
    for base in &cfg.console_urls {
        let url = format!("{}/api/ai-routes/list", base);
        let c = format!(
            "url = \"{}\"\nrequest = \"GET\"\nmax-time = 6\nsilent\nshow-error\nheader = \"Authorization: Bearer {}\"\nheader = \"Accept: application/json\"\n",
            escape_curl_cfg(&url),
            escape_curl_cfg(&cfg.bearer_token),
        );
        if let Ok(mut child) = Command::new("/usr/bin/curl")
            .args(["-K", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(c.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }
            if let Ok(Ok(out)) =
                tokio::time::timeout(Duration::from_secs(8), child.wait_with_output()).await
            {
                if out.status.success() {
                    if let Ok(data) = serde_json::from_slice::<Value>(&out.stdout) {
                        if data.get("ok").and_then(|b| b.as_bool()) == Some(true) {
                            let mut domains = Vec::new();
                            if let Some(arr) = data.get("domains").and_then(|v| v.as_array()) {
                                for item in arr {
                                    if let Some(raw) = item.as_str() {
                                        if let Some(dom) = normalize_domain(raw) {
                                            domains.push(dom);
                                        }
                                    }
                                }
                            }
                            return Some(domains);
                        }
                    }
                }
            }
        }
    }
    None
}

fn apply_preloaded_domains(
    learner: &Arc<LearnerState>,
    active_cfg: &Arc<Mutex<Option<LearnerConfig>>>,
    cluster_id: &str,
    domains: &[String],
    source: &str,
) -> bool {
    let still_same = active_cfg
        .lock()
        .as_ref()
        .map(|c| c.cluster_id == cluster_id)
        .unwrap_or(false);
    if !still_same {
        learner.log.info(
            "ai_learner",
            format!(
                "Skipping preloaded AI domains from {} because active cluster changed",
                source
            ),
        );
        return false;
    }
    {
        let mut g = learner.inner.lock();
        for dom in domains {
            if let Some(norm) = normalize_domain(dom) {
                g.known_domains.insert(norm);
            }
        }
        if !domains.is_empty() || source == "console" {
            g.last_updated_at = Local::now().format("%H:%M:%S").to_string();
        }
    }
    learner.log.info(
        "ai_learner",
        format!(
            "Preloaded {} known AI domains from {} (cluster={})",
            domains.len(),
            source,
            cluster_id
        ),
    );
    true
}

async fn preload_known_domains(
    learner: &Arc<LearnerState>,
    active_cfg: &Arc<Mutex<Option<LearnerConfig>>>,
    cfg: &LearnerConfig,
) {
    let (domains, source) = match fetch_known_domains_from_console(cfg).await {
        Some(list) => (list, "console"),
        None => {
            let mut merged = Vec::new();
            for rs_dir in crate::mihomo::ordered_ruleset_dirs() {
                for dom in load_domains_from_ruleset_dir(&rs_dir) {
                    if !merged.contains(&dom) {
                        merged.push(dom);
                    }
                }
            }
            (merged, "ruleset")
        }
    };
    let _ = apply_preloaded_domains(learner, active_cfg, &cfg.cluster_id, &domains, source);
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

#[allow(clippy::too_many_arguments)]
fn build_report_payload(
    domain: &str,
    route: &str,
    rtt_ms: f64,
    process: &str,
    evidence: &str,
    winner_reason: &str,
    direct_ms: Option<f64>,
    proxy_ms: Option<f64>,
) -> Value {
    let mut bench = serde_json::Map::new();
    if let Some(d) = direct_ms {
        bench.insert("direct".to_string(), json!({ "rtt_ms": round1(d) }));
    }
    if let Some(p) = proxy_ms {
        bench.insert("landing_first".to_string(), json!({ "rtt_ms": round1(p) }));
    }
    json!({
        "domain": domain,
        "route": route,
        "rtt_ms": round1(rtt_ms),
        "process": process,
        "evidence": evidence,
        "winner_reason": winner_reason,
        "bench": Value::Object(bench),
    })
}

async fn report_route_to_console(cfg: &LearnerConfig, payload: &Value) -> Option<u64> {
    let tmp_body = std::env::temp_dir().join(format!(
        "kuroshio-lrn-{}-{}.json",
        std::process::id(),
        unix_now_secs().to_bits()
    ));
    let bytes = serde_json::to_vec(payload).ok()?;
    atomic_write_bytes(&tmp_body, &bytes, 0o600).ok()?;

    let mut accepted_count = None;
    for base in &cfg.console_urls {
        let url = format!("{}/api/ai-routes/report", base);
        let c = format!(
            "url = \"{}\"\nrequest = \"POST\"\nmax-time = 10\nsilent\nshow-error\nheader = \"Authorization: Bearer {}\"\nheader = \"Content-Type: application/json\"\nheader = \"Accept: application/json\"\ndata-binary = \"@{}\"\n",
            escape_curl_cfg(&url),
            escape_curl_cfg(&cfg.bearer_token),
            escape_curl_cfg(&tmp_body.to_string_lossy()),
        );
        if let Ok(mut child) = Command::new("/usr/bin/curl")
            .args(["-K", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(c.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }
            if let Ok(Ok(out)) =
                tokio::time::timeout(Duration::from_secs(12), child.wait_with_output()).await
            {
                if out.status.success() {
                    if let Ok(data) = serde_json::from_slice::<Value>(&out.stdout) {
                        if data.get("ok").and_then(|b| b.as_bool()) == Some(true) {
                            accepted_count =
                                Some(data.get("count").and_then(|n| n.as_u64()).unwrap_or(1));
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = fs::remove_file(tmp_body);
    accepted_count
}

fn parse_http_response(raw: &str) -> (u16, HashMap<String, String>, String) {
    let mut blocks: Vec<&str> = raw.split("\r\n\r\n").collect();
    if blocks.len() < 2 {
        blocks = raw.split("\n\n").collect();
    }
    let mut hdr_idx = None;
    for (i, blk) in blocks.iter().enumerate() {
        if blk.trim_start().starts_with("HTTP/") {
            hdr_idx = Some(i);
        }
    }
    let Some(idx) = hdr_idx else {
        return (0, HashMap::new(), String::new());
    };
    let hdr_blk = blocks[idx];
    let body = if idx + 1 < blocks.len() {
        blocks[idx + 1..].join("\r\n\r\n")
    } else {
        String::new()
    };
    let mut lines = hdr_blk.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers: HashMap<String, String> = HashMap::new();
    for ln in lines {
        if let Some((k, v)) = ln.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .and_modify(|e| {
                    e.push_str(", ");
                    e.push_str(v.trim());
                })
                .or_insert_with(|| v.trim().to_string());
        }
    }
    (status, headers, body)
}

async fn negative_control_same_response(host: &str, proxy_url: &str, status: u16, j: &Value) -> bool {
    let url = format!("https://{}/__kuroshio_404_probe", host);
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args(["-sS", "-i", "-k", "-m", "4", "-X", "GET", "-A", "OpenAI/Python 1.0"]);
    if !proxy_url.is_empty() {
        cmd.args(["-x", proxy_url]);
    }
    cmd.arg(&url).stdout(Stdio::piped()).stderr(Stdio::null());
    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(6), cmd.output()).await else {
        return false;
    };
    if !out.status.success() || out.stdout.is_empty() {
        return false;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let (nc_status, _, nc_body) = parse_http_response(&raw);
    if nc_status != status {
        return false;
    }
    let slice: String = nc_body.chars().take(4096).collect();
    let Ok(nc_j) = serde_json::from_str::<Value>(&slice) else {
        return false;
    };
    if !nc_j.is_object() {
        return false;
    }
    if nc_j == *j {
        return true;
    }
    for k in ["message", "error"] {
        if let (Some(a), Some(b)) = (j.get(k), nc_j.get(k)) {
            if a == b {
                return true;
            }
        }
    }
    false
}

async fn probe_ai_gateway(host: &str, proxy_url: &str) -> Option<(String, String)> {
    let probes: [(&str, &str, Option<&str>, &[&str]); 2] = [
        ("GET", "/v1/models", None, &[]),
        (
            "POST",
            "/v1/messages",
            Some("{}"),
            &[
                "-H",
                "Content-Type: application/json",
                "-H",
                "anthropic-version: 2023-06-01",
            ],
        ),
    ];
    for (method, path, body_data, extra) in probes {
        let url = format!("https://{}{}", host, path);
        let mut cmd = Command::new("/usr/bin/curl");
        cmd.args(["-sS", "-i", "-k", "-m", "5", "-X", method, "-A", "OpenAI/Python 1.0"]);
        if !proxy_url.is_empty() {
            cmd.args(["-x", proxy_url]);
        }
        cmd.args(extra);
        if let Some(bd) = body_data {
            cmd.args(["--data-binary", bd]);
        }
        cmd.arg(&url).stdout(Stdio::piped()).stderr(Stdio::null());
        let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(7), cmd.output()).await else {
            continue;
        };
        if !out.status.success() || out.stdout.is_empty() {
            continue;
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        let (status, hdrs, body) = parse_http_response(&raw);
        if status == 0 || matches!(status, 301 | 302 | 303 | 307 | 308) {
            continue;
        }
        let all_hdr_blob = hdrs
            .iter()
            .map(|(k, v)| format!("{}: {}", k, v))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();
        let matched: Vec<&str> = AI_HEADER_HINTS
            .iter()
            .copied()
            .filter(|h| all_hdr_blob.contains(h))
            .collect();
        let ctype = hdrs
            .get("content-type")
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();

        if !matched.is_empty() && matches!(status, 200 | 400 | 401 | 403 | 422 | 429) {
            return Some((path.to_string(), format!("HTTP {} {} (header)", status, path)));
        }

        if matches!(status, 200 | 401 | 403 | 422) && ctype.contains("application/json") {
            let slice8k: String = body.chars().take(8192).collect();
            if let Ok(j) = serde_json::from_str::<Value>(&slice8k) {
                if let Some(obj) = j.as_object() {
                    if obj.is_empty() {
                        continue;
                    }
                    let low_body = body.chars().take(1024).collect::<String>().to_ascii_lowercase();
                    if low_body.contains("<html")
                        || GEO_BLOCK_KEYWORDS.iter().any(|kw| low_body.contains(kw))
                    {
                        continue;
                    }
                    if status == 200
                        && obj.get("object").and_then(|v| v.as_str()) == Some("list")
                        && obj.get("data").map(|v| v.is_array()).unwrap_or(false)
                    {
                        return Some((path.to_string(), format!("HTTP 200 {} (models list)", path)));
                    }
                    if STRONG_AI_BODY_KEYWORDS.iter().any(|kw| low_body.contains(kw))
                        && !negative_control_same_response(host, proxy_url, status, &j).await
                    {
                        return Some((path.to_string(), format!("HTTP {} {} (AI JSON)", status, path)));
                    }
                    let is_struct_err = obj
                        .get("error")
                        .and_then(|e| e.as_object())
                        .map(|eo| ["type", "code", "message"].iter().any(|k| eo.contains_key(*k)))
                        .unwrap_or(false)
                        || obj.get("type").and_then(|v| v.as_str()) == Some("error");
                    if is_struct_err
                        && AI_JSON_ERROR_KEYWORDS.iter().any(|kw| low_body.contains(kw))
                        && !negative_control_same_response(host, proxy_url, status, &j).await
                    {
                        return Some((path.to_string(), format!("HTTP {} {} (error schema)", status, path)));
                    }
                }
            }
        }
    }
    None
}

async fn measure_tls_rtt_ms(url: &str, proxy: Option<&str>) -> Option<f64> {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-sS",
        "-k",
        "-m",
        "4",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code} %{time_appconnect} %{time_starttransfer}",
    ]);
    if let Some(p) = proxy {
        cmd.args(["-x", p]);
    } else {
        cmd.args(["--noproxy", "*"]);
    }
    cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::null());
    let out = tokio::time::timeout(Duration::from_secs(6), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = s.trim().split_whitespace().collect();
    if parts.len() < 3 {
        return None;
    }
    let code: u16 = parts[0].parse().ok()?;
    let tls_s: f64 = parts[1].parse().ok()?;
    let ttfb_s: f64 = parts[2].parse().ok()?;
    if code == 0 {
        return None;
    }
    let chosen_ms = if tls_s > 0.0 { tls_s * 1000.0 } else { ttfb_s * 1000.0 };
    Some((chosen_ms * 10.0).round() / 10.0)
}

async fn hot_reload_mihomo_rules(log: &Arc<LogHub>) {
    let mut reloaded = Vec::new();
    for &prov in RULE_PROVIDERS {
        let (st, _) =
            mihomo_request("PUT", &format!("/providers/rules/{}", prov), None, 5.0).await;
        if (200..300).contains(&st) {
            reloaded.push(prov);
        }
    }
    if !reloaded.is_empty() {
        log.info(
            "ai_learner",
            format!("Hot-reloaded Mihomo rule-providers: {}", reloaded.join(", ")),
        );
    }
}

fn file_mtime(path: &Path) -> Option<f64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs_f64())
}

fn extract_seed_hosts_from_text(
    txt: &str,
    exact_infra: &HashSet<String>,
    prefix_infra: &[String],
) -> Vec<String> {
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_ACCEL_URL: OnceLock<Regex> = OnceLock::new();
    let re_url = RE_URL.get_or_init(|| Regex::new(r"https?://([a-zA-Z0-9.-]+(?::\d+)?)").unwrap());
    let re_accel_url = RE_ACCEL_URL.get_or_init(|| {
        Regex::new(r"https?://(?:127\.0\.0\.1|localhost):\d+/https?/([a-zA-Z0-9.-]+(?::\d+)?)")
            .unwrap()
    });
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for ln in txt.lines() {
        let s = ln.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let up = s.to_ascii_uppercase();
        if up.contains("BASE_URL")
            || up.contains("API_URL")
            || up.contains("ENDPOINT")
            || up.contains("PROXY_URL")
        {
            for cap in re_accel_url.captures_iter(s) {
                if let Some(dom) = normalize_domain(&cap[1]) {
                    if !should_skip_domain(&dom, exact_infra, prefix_infra)
                        && seen.insert(dom.clone())
                    {
                        out.push(dom);
                    }
                }
            }
            for cap in re_url.captures_iter(s) {
                if let Some(dom) = normalize_domain(&cap[1]) {
                    if !should_skip_domain(&dom, exact_infra, prefix_infra)
                        && seen.insert(dom.clone())
                    {
                        out.push(dom);
                    }
                }
            }
        }
    }
    out
}

fn discover_local_env_seeds(
    learner: &Arc<LearnerState>,
    exact_infra: &HashSet<String>,
    prefix_infra: &[String],
) -> Vec<(String, String)> {
    let mut seeds = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    let sources = [
        (expand_home("~/.config/openai/codex-provider.env"), "codex-env"),
        (expand_home("~/.claude/settings.json"), "claude-env"),
        (expand_home("~/.codex/config.toml"), "codex-toml"),
    ];
    for (fp, tag) in sources {
        let Some(mt) = file_mtime(&fp) else {
            continue;
        };
        let key = fp.to_string_lossy().into_owned();
        if learner.inner.lock().seed_mtimes.get(&key).copied() == Some(mt) {
            continue;
        }
        if let Ok(txt) = fs::read_to_string(&fp) {
            for dom in extract_seed_hosts_from_text(&txt, exact_infra, prefix_infra) {
                if seen.insert((dom.clone(), tag.to_string())) {
                    seeds.push((dom, tag.to_string()));
                }
            }
            learner.inner.lock().seed_mtimes.insert(key, mt);
        }
    }
    seeds
}

async fn handle_candidate(
    learner: &Arc<LearnerState>,
    active_cfg: &Arc<Mutex<Option<LearnerConfig>>>,
    cfg: &LearnerConfig,
    cand: Candidate,
) {
    if !learner.is_profile_active().await {
        return;
    }
    let Some((probe_path, evidence)) = probe_ai_gateway(&cand.host, &cfg.proxy_url).await else {
        let now = unix_now_secs();
        let save = {
            let mut g = learner.inner.lock();
            if cand.explicit_seed {
                g.seed_fail_cache.insert(cand.host.clone(), now);
                false
            } else {
                g.neg_cache.insert(cand.host.clone(), now);
                true
            }
        };
        if save {
            learner.save_neg_cache();
        }
        return;
    };

    let url = format!("https://{}{}", cand.host, probe_path);
    let (direct_ms, proxy_ms) = tokio::join!(
        measure_tls_rtt_ms(&url, None),
        measure_tls_rtt_ms(&url, Some(&cfg.proxy_url)),
    );

    let (route, rtt_ms) = match (direct_ms, proxy_ms) {
        (Some(d), Some(p)) if d < 120.0 || (d < 250.0 && d + 50.0 < p) => ("direct", d),
        (Some(d), None) if d < 350.0 => ("direct", d),
        (_, Some(p)) => ("landing_first", p),
        (Some(d), None) => ("landing_first", d),
        (None, None) => ("landing_first", 0.0),
    };

    let still_same_cluster = active_cfg
        .lock()
        .as_ref()
        .map(|c| c.cluster_id == cfg.cluster_id)
        .unwrap_or(false);
    if !still_same_cluster || !learner.is_profile_active().await {
        learner.log.info(
            "ai_learner",
            format!(
                "Skipping AI route report for {} because active cluster changed",
                cand.host
            ),
        );
        return;
    }

    learner.log.info(
        "ai_learner",
        format!(
            "AI gateway confirmed: {} (proc={}, {}, direct={:?}ms, proxy={:?}ms) -> {}",
            cand.host, cand.process, evidence, direct_ms, proxy_ms, route
        ),
    );

    let winner_reason = match (direct_ms, proxy_ms) {
        (Some(d), Some(p)) => format!("proxy {:.1}ms vs direct {:.1}ms -> {}", p, d, route),
        (Some(d), None) => format!("direct {:.1}ms only -> {}", d, route),
        (None, Some(p)) => format!("proxy {:.1}ms only -> {}", p, route),
        (None, None) => format!("probe ok (no rtt) -> {}", route),
    };
    let payload = build_report_payload(
        &cand.host,
        route,
        rtt_ms,
        &cand.process,
        &evidence,
        &winner_reason,
        direct_ms,
        proxy_ms,
    );

    if let Some(_cnt) = report_route_to_console(cfg, &payload).await {
        let still_same_after_report = active_cfg
            .lock()
            .as_ref()
            .map(|c| c.cluster_id == cfg.cluster_id)
            .unwrap_or(false);
        if !still_same_after_report {
            learner.log.info(
                "ai_learner",
                format!(
                    "Ignoring post-report state update for {} because active cluster changed",
                    cand.host
                ),
            );
            return;
        }
        {
            let mut g = learner.inner.lock();
            g.known_domains.insert(cand.host.clone());
            g.last_updated_at = Local::now().format("%H:%M:%S").to_string();
        }
        if learner.is_profile_active().await {
            hot_reload_mihomo_rules(&learner.log).await;
        }
    } else {
        learner.log.warn(
            "ai_learner",
            format!("Failed to report learned AI route {} to Console", cand.host),
        );
    }
}

async fn poll_mihomo_connections(
    learner: &Arc<LearnerState>,
    exact_infra: &HashSet<String>,
    prefix_infra: &[String],
    tx: &mpsc::Sender<Candidate>,
) {
    if !learner.is_profile_active().await {
        return;
    }
    let (st, body) = mihomo_request("GET", "/connections", None, 2.5).await;
    if st != 200 || body.is_empty() {
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(&body) else {
        return;
    };
    let Some(conns) = v.get("connections").and_then(|c| c.as_array()) else {
        return;
    };
    for c in conns {
        let Some(md) = c.get("metadata") else {
            continue;
        };
        let raw_host = md.get("host").and_then(|v| v.as_str()).unwrap_or("");
        let dport = md
            .get("destinationPort")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            })
            .unwrap_or_default();
        if !matches!(dport.as_str(), "443" | "8443" | "2053" | "2083" | "2087" | "2096" | "") {
            continue;
        }
        let chains: Vec<&str> = c
            .get("chains")
            .and_then(|a| a.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        if chains.contains(&"🤖 AI 服务") {
            continue;
        }
        let rpay = c.get("rulePayload").and_then(|v| v.as_str()).unwrap_or("");
        let rule = c.get("rule").and_then(|v| v.as_str()).unwrap_or("");
        if rpay.starts_with("learned-ai-") || rule.eq_ignore_ascii_case("reject") {
            continue;
        }
        let Some(host) = normalize_domain(raw_host) else {
            continue;
        };
        if should_skip_domain(&host, exact_infra, prefix_infra) {
            continue;
        }
        let proc_name: String = md
            .get("process")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .trim()
            .chars()
            .take(40)
            .collect();
        learner.enqueue(tx, host, proc_name, false);
    }
}

fn build_learner_cfg_for_cluster(
    cluster: &crate::ClusterProfile,
    proxy_url: &str,
) -> Option<LearnerConfig> {
    let console_urls = cluster.effective_console_urls();
    let bearer_token = cluster.api_bearer_token.trim().to_string();
    if console_urls.is_empty() || bearer_token.is_empty() {
        return None;
    }
    Some(LearnerConfig {
        cluster_id: cluster.id.clone(),
        console_urls,
        bearer_token,
        proxy_url: proxy_url.to_string(),
    })
}

async fn resolve_learner_proxy_url(state: &Arc<AppState>) -> String {
    if let Some((host, port)) = state.smart.refresh_discovery().await {
        return format!("http://{}", crate::format_host_port(&host, port));
    }
    let fallback_port = state
        .cfg
        .client
        .upstream_ports
        .first()
        .copied()
        .unwrap_or(7897);
    format!("http://127.0.0.1:{}", fallback_port)
}

pub async fn run(state: Arc<AppState>) {
    let has_any_configured = state
        .cfg
        .client
        .all_clusters()
        .iter()
        .any(|c| !c.effective_console_urls().is_empty() && !c.api_bearer_token.trim().is_empty());
    if !has_any_configured || state.cfg.no_gui_env {
        state.log.info(
            "ai_learner",
            if state.cfg.no_gui_env {
                "standing by in isolated --no-gui-env mode"
            } else {
                "console_urls or api_bearer_token not configured for any cluster; standing by gracefully"
            },
        );
        let mut rx = state.shutdown_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        return;
    }

    let (exact_infra, prefix_infra) = collect_cluster_infra_hosts(&state.cfg.client);
    let active_cfg: Arc<Mutex<Option<LearnerConfig>>> = Arc::new(Mutex::new(None));

    {
        let mut g = state.learner.inner.lock();
        g.configured = true;
        g.neg_cache = load_neg_cache();
    }

    state
        .log
        .info("ai_learner", "started (multi-cluster out-of-band zero-blocking mode)");
    let (tx, rx_q) = mpsc::channel::<Candidate>(128);
    let shared_rx = Arc::new(AsyncMutex::new(rx_q));

    for _ in 0..2 {
        let l = Arc::clone(&state.learner);
        let ac = Arc::clone(&active_cfg);
        let q = Arc::clone(&shared_rx);
        let mut srx = state.shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                let item = tokio::select! {
                    _ = srx.changed() => {
                        if *srx.borrow() { break; }
                        continue;
                    }
                    res = async { q.lock().await.recv().await } => res,
                };
                let Some(cand) = item else { break };
                let host = cand.host.clone();
                let cfg_opt = ac.lock().clone();
                if let Some(cfg) = cfg_opt {
                    handle_candidate(&l, &ac, &cfg, cand).await;
                }
                l.inner.lock().in_flight.remove(&host);
            }
        });
    }

    let mut last_cluster_key = String::new();
    let mut last_seed_scan = Instant::now() - Duration::from_secs(60);
    let mut srx = state.shutdown_rx.clone();
    while !*srx.borrow() {
        let proxy_url = resolve_learner_proxy_url(&state).await;
        let res = state.guard.active_cluster_snapshot(&state.cfg.client);
        let (next_key, next_cfg, status_desc) = match res {
            crate::net_guard::ActiveClusterResolution::Matched { cluster, .. } => {
                let key = format!("matched:{}", cluster.id);
                let cfg_opt = build_learner_cfg_for_cluster(&cluster, &proxy_url);
                let desc = if cfg_opt.is_some() {
                    format!("switched to cluster {} ({})", cluster.label, cluster.base_domain)
                } else {
                    format!(
                        "paused on cluster {} ({}): missing console_urls or api_bearer_token",
                        cluster.label, cluster.base_domain
                    )
                };
                (key, cfg_opt, desc)
            }
            crate::net_guard::ActiveClusterResolution::ExternalProfile { profile_name, .. } => (
                format!("external:{}", profile_name),
                None,
                format!("paused for external Clash profile ({})", profile_name),
            ),
            crate::net_guard::ActiveClusterResolution::UnavailableFallback(opt) => {
                if let Some(cluster) = opt {
                    let key = format!("fallback:{}", cluster.id);
                    let cfg_opt = build_learner_cfg_for_cluster(&cluster, &proxy_url);
                    let desc = if cfg_opt.is_some() {
                        format!("fallback cluster {} ({})", cluster.label, cluster.base_domain)
                    } else {
                        format!("fallback cluster {} missing token; paused", cluster.label)
                    };
                    (key, cfg_opt, desc)
                } else {
                    ("fallback:none".to_string(), None, "no cluster available; paused".to_string())
                }
            }
        };

        if next_key != last_cluster_key {
            let preload_cfg = next_cfg.clone();
            let had_cfg = next_cfg.is_some();
            *active_cfg.lock() = next_cfg;
            {
                let mut g = state.learner.inner.lock();
                g.known_domains.clear();
                g.seed_mtimes.clear();
                g.seed_fail_cache.clear();
                g.profile_fail_streak = 0;
                if had_cfg {
                    g.profile_checked_at = None;
                } else {
                    g.profile_active = Some(false);
                    g.profile_checked_at = Some(Instant::now());
                }
            }
            last_seed_scan = Instant::now() - Duration::from_secs(60);
            last_cluster_key = next_key;
            state.log.info("ai_learner", format!("AI learner {}", status_desc));
            if let Some(cfg_to_preload) = preload_cfg {
                let l = Arc::clone(&state.learner);
                let ac = Arc::clone(&active_cfg);
                tokio::spawn(async move {
                    preload_known_domains(&l, &ac, &cfg_to_preload).await;
                });
            }
        } else if let Some(ref mut cur_cfg) = *active_cfg.lock() {
            if cur_cfg.proxy_url != proxy_url {
                let old_proxy = std::mem::replace(&mut cur_cfg.proxy_url, proxy_url.clone());
                state.log.info(
                    "ai_learner",
                    format!(
                        "AI learner updated upstream proxy: {} -> {}",
                        old_proxy, proxy_url
                    ),
                );
            }
        }

        if active_cfg.lock().is_some() {
            poll_mihomo_connections(&state.learner, &exact_infra, &prefix_infra, &tx).await;
            if last_seed_scan.elapsed() >= Duration::from_secs(15) {
                for (dom, tag) in
                    discover_local_env_seeds(&state.learner, &exact_infra, &prefix_infra)
                {
                    state.learner.enqueue(&tx, dom, tag, true);
                }
                last_seed_scan = Instant::now();
            }
        }
        tokio::select! {
            _ = srx.changed() => {
                if *srx.borrow() { break; }
            }
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
    state.log.info("ai_learner", "stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_domains_from_ruleset_dir_parses_and_skips_placeholders() {
        let dir = std::env::temp_dir().join(format!("kuroshio-rs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("kuroshio-ai-landing.yaml"),
            "payload:\n  - '+.api.example.com'\n  - '+.invalid.kuroshio.local'\n",
        )
        .unwrap();
        fs::write(
            dir.join("kuroshio-ai-cf.yaml"),
            "payload:\n  - \"+.chat.example.org\"\n  - 'bad.invalid'\n",
        )
        .unwrap();
        let domains = load_domains_from_ruleset_dir(&dir);
        assert_eq!(
            domains,
            vec!["api.example.com".to_string(), "chat.example.org".to_string()]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_preloaded_domains_guards_against_cluster_switch_race() {
        let log = Arc::new(LogHub::new(None));
        let learner = Arc::new(LearnerState::new(log));
        let active_cfg = Arc::new(Mutex::new(Some(LearnerConfig {
            cluster_id: "cluster-b".to_string(),
            console_urls: vec!["https://edge.example.org/console".to_string()],
            bearer_token: "tok-example".to_string(),
            proxy_url: "http://127.0.0.1:7897".to_string(),
        })));

        let stale_applied = apply_preloaded_domains(
            &learner,
            &active_cfg,
            "cluster-a",
            &["stale.example.com".to_string()],
            "console",
        );
        assert!(!stale_applied);
        assert_eq!(learner.inner.lock().known_domains.len(), 0);
        assert!(learner.inner.lock().last_updated_at.is_empty());

        let fresh_applied = apply_preloaded_domains(
            &learner,
            &active_cfg,
            "cluster-b",
            &["api.example.org".to_string()],
            "ruleset",
        );
        assert!(fresh_applied);
        assert!(learner.inner.lock().known_domains.contains("api.example.org"));
        assert!(!learner.inner.lock().last_updated_at.is_empty());
    }

    #[test]
    fn infra_skip_blocks_cluster_hosts_but_allows_ai_subdomains() {
        let client = ClientConfigFile {
            base_domain: "example.org".to_string(),
            edge_host: "edge.example.org".to_string(),
            landing_host: "lax.example.org".to_string(),
            console_urls: vec!["https://edge.example.org/console".to_string()],
            sub_url_cf: "https://sub-cf.example.org/sub/tok/profile.yaml".to_string(),
            sub_url_direct: "https://sub-dir.example.org/sub/tok/profile.yaml".to_string(),
            ..Default::default()
        };
        let (exact_infra, prefix_infra) = collect_cluster_infra_hosts(&client);

        for blocked in [
            "example.org",
            "edge.example.org",
            "foo.edge.example.org",
            "lax.example.org",
            "v6.example.org",
            "relay.example.org",
            "sub-cf.example.org",
            "sub-dir.example.org",
        ] {
            assert!(
                should_skip_domain(blocked, &exact_infra, &prefix_infra),
                "expected infra host {} to be skipped",
                blocked
            );
        }

        for allowed in ["aisub.example.org", "aisub-api.example.org"] {
            assert!(
                !should_skip_domain(allowed, &exact_infra, &prefix_infra),
                "expected AI subdomain {} to be allowed",
                allowed
            );
        }
    }

    #[test]
    fn discover_seeds_extracts_accel_https_targets() {
        let client = ClientConfigFile {
            base_domain: "example.org".to_string(),
            edge_host: "edge.example.org".to_string(),
            landing_host: "lax.example.org".to_string(),
            ..Default::default()
        };
        let (exact_infra, prefix_infra) = collect_cluster_infra_hosts(&client);
        let sample = r#"
ANTHROPIC_BASE_URL=http://127.0.0.1:7899/https/aisub.example.org
base_url = "http://127.0.0.1:7899/https/aisub-api.example.org/v1"
OTHER_ENDPOINT=https://direct-ai.example.net/v1
IGNORED_API_URL=http://127.0.0.1:7899/https/edge.example.org/console
"#;
        let seeds = extract_seed_hosts_from_text(sample, &exact_infra, &prefix_infra);
        assert_eq!(
            seeds,
            vec![
                "aisub.example.org".to_string(),
                "aisub-api.example.org".to_string(),
                "direct-ai.example.net".to_string(),
            ]
        );
    }

    #[test]
    fn build_report_payload_includes_full_metadata_and_bench() {
        let p = build_report_payload(
            "aisub-api.example.org",
            "landing_first",
            184.34,
            "codex-toml",
            "HTTP 401 /v1/messages (AI JSON)",
            "proxy 184.3ms vs direct 216.1ms -> landing_first",
            Some(216.12),
            Some(184.34),
        );
        assert_eq!(p["domain"], "aisub-api.example.org");
        assert_eq!(p["route"], "landing_first");
        assert_eq!(p["rtt_ms"], 184.3);
        assert_eq!(p["process"], "codex-toml");
        assert_eq!(p["evidence"], "HTTP 401 /v1/messages (AI JSON)");
        assert_eq!(
            p["winner_reason"],
            "proxy 184.3ms vs direct 216.1ms -> landing_first"
        );
        assert_eq!(p["bench"]["direct"]["rtt_ms"], 216.1);
        assert_eq!(p["bench"]["landing_first"]["rtt_ms"], 184.3);

        let p_partial = build_report_payload(
            "aisub.example.org",
            "landing_first",
            120.0,
            "claude-env",
            "HTTP 200 /v1/models (models list)",
            "proxy 120.0ms only -> landing_first",
            None,
            Some(120.0),
        );
        assert!(p_partial["bench"].get("direct").is_none());
        assert_eq!(p_partial["bench"]["landing_first"]["rtt_ms"], 120.0);
    }

    #[test]
    fn skips_domestic_entertainment_and_extra_no_proxy_domains() {
        let client = ClientConfigFile {
            base_domain: "example.org".to_string(),
            extra_no_proxy: vec![".corp-bypass.example.net".to_string(), "direct-app.test".to_string()],
            ..Default::default()
        };
        let (exact_infra, prefix_infra) = collect_cluster_infra_hosts(&client);
        for blocked in [
            "music.163.com",
            "interface.music.163.com",
            "xiaohongshu.com",
            "corp-bypass.example.net",
            "ai.corp-bypass.example.net",
            "direct-app.test",
            "sub.direct-app.test",
        ] {
            assert!(
                should_skip_domain(blocked, &exact_infra, &prefix_infra),
                "expected {} to be skipped",
                blocked
            );
        }
        assert!(!should_skip_domain("api.openai-proxy.example.net", &exact_infra, &prefix_infra));
    }
}
