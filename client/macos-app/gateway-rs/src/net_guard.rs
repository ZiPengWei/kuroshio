use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chrono::Local;
use parking_lot::Mutex;
use regex::{NoExpand, Regex};
use rustls_pki_types::ServerName;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::mihomo::{active_client_paths, find_mihomo_socket, mihomo_request};
use crate::{
    atomic_write_bytes, build_strict_tls_config, expand_home, find_header_end, is_tcp_port_open,
    normalize_domain_bare, unix_now_secs, AppState, ClientConfigFile, ClusterProfile, LogHub,
};

const GEMINI_APP_BUNDLE: &str = "/Applications/Gemini.app";
const TELEMETRY_INTERVAL_SEC: f64 = 3.0 * 3600.0;
const PERIODIC_ISP_SYNC_SEC: Duration = Duration::from_secs(15 * 60);
const DEFAULT_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
const BULK_LEARN_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024;
const BULK_LEARN_TTL_SEC: f64 = 7.0 * 86400.0;
const BULK_POLL_INTERVAL_SEC: Duration = Duration::from_secs(5);
const REGION_SYNC_POLL_INTERVAL_SEC: Duration = Duration::from_secs(2);
const REGION_MAIN_GROUP: &str = "🚀 节点选择";
const REGION_AI_GROUP: &str = "🤖 AI 服务";
const REGION_HEDGE_GROUP: &str = "🛡️ AI 异构逃生专组";
const REGION_MEDIA_GROUP: &str = "📺 视频与大流量分流";
static LAST_SMART_PORT: AtomicU16 = AtomicU16::new(7898);
static LAST_UPSTREAM_PORT: AtomicU16 = AtomicU16::new(0);

const BULK_SKIP_HOST_SUFFIXES: &[&str] = &[
    "google.com",
    "googleapis.com",
    "turns.goog",
    "gstatic.com",
    "googleusercontent.com",
    "github.com",
    "githubusercontent.com",
    "x.com",
    "twitter.com",
    "twimg.com",
    "wikipedia.org",
    "reddit.com",
    "notion.so",
    "figma.com",
    "discord.com",
    "slack.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "cdn-apple.com",
    "aaplimg.com",
    "xn--ngstr-lra8j.com",
    "gvt1.com",
    "gvt2.com",
    "microsoft.com",
    "challenges.cloudflare.com",
    "cloudflare.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "openai.com",
    "chatgpt.com",
    "antigravity.google",
    "openrouter.ai",
    "x.ai",
    "perplexity.ai",
    "cursor.sh",
    "cursor.com",
    "panstar.ai",
    "cn",
    "local",
    "lan",
    "internal",
    "invalid",
];

const BASE_NO_PROXY: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    ".local",
    ".lan",
    ".internal",
    ".home.arpa",
];

const PROXY_ENV_KEYS: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
];

const PROBE_GROUPS: &[&str] = &[
    "🛡️ AI 零丢包自动容灾",
    "🛡️ AI 异构逃生专组",
    "🛡️ AI 中转直出容灾",
    "⚡ 实时远程直出",
    "⚡ 自动最优",
    "🧭 落地直连极速容灾",
    "📺 视频大流量自动选快",
    "⚡ CF优选自动选最快",
];

const PROTECTED_STREAM_PROCS: &[&str] = &[
    "language_server",
    "antigravity",
    "claude",
    "codex",
    "cursor",
];

const PROTECTED_STREAM_HOST_SUFFIXES: &[&str] = &[
    "googleapis.com",
    "antigravity.google",
    "turns.goog",
    "stun.l.google.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "openai.com",
    "chatgpt.com",
];

const PROTECTED_STREAM_GROUPS: &[&str] = &[
    "🤖 AI 服务",
    "🛡️ AI 零丢包自动容灾",
    "🛡️ AI 异构逃生专组",
    "🛡️ AI 中转直出容灾",
    "⚡ 实时远程直出",
];

const TUN_ROUTE_EXCLUDE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

fn state_dir() -> PathBuf {
    expand_home("~/.local/state/kuroshio-net-guard")
}

fn tun_mode_state_path() -> PathBuf {
    state_dir().join("tun-mode.json")
}

fn load_persisted_tun_mode() -> Option<bool> {
    let txt = fs::read_to_string(tun_mode_state_path()).ok()?;
    let v = serde_json::from_str::<Value>(&txt).ok()?;
    v.get("enabled").and_then(|b| b.as_bool())
}

fn save_persisted_tun_mode(enabled: bool) {
    let payload = json!({ "enabled": enabled });
    if let Ok(mut bytes) = serde_json::to_vec_pretty(&payload) {
        bytes.push(b'\n');
        let _ = atomic_write_bytes(&tun_mode_state_path(), &bytes, 0o600);
    }
}

fn region_sync_state_path() -> PathBuf {
    state_dir().join("region-sync.json")
}

fn load_persisted_region_main_now() -> Option<String> {
    let txt = fs::read_to_string(region_sync_state_path()).ok()?;
    let v = serde_json::from_str::<Value>(&txt).ok()?;
    v.get("last_main_now")
        .and_then(|s| s.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn save_persisted_region_main_now(main_now: &str) {
    let payload = json!({ "last_main_now": main_now });
    if let Ok(mut bytes) = serde_json::to_vec_pretty(&payload) {
        bytes.push(b'\n');
        let _ = atomic_write_bytes(&region_sync_state_path(), &bytes, 0o600);
    }
}

fn extract_zone_tag_from_ai_group(name: &str) -> Option<&str> {
    name.strip_prefix("🛡️ [")
        .and_then(|s| s.strip_suffix("] AI 零丢包容灾"))
        .filter(|tag| !tag.is_empty())
}

fn group_current_now<'a>(pmap: &'a serde_json::Map<String, Value>, group: &str) -> Option<&'a str> {
    pmap.get(group)
        .and_then(|v| v.get("now"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
}

fn group_contains_option(pmap: &serde_json::Map<String, Value>, group: &str, option: &str) -> bool {
    pmap.get(group)
        .and_then(|v| v.get("all"))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().any(|x| x.as_str() == Some(option)))
        .unwrap_or(false)
}

fn is_hub_strict_region_proxies(pmap: &serde_json::Map<String, Value>) -> bool {
    let main_ok = pmap
        .get(REGION_MAIN_GROUP)
        .and_then(|v| v.get("type"))
        .and_then(|v| v.as_str())
        == Some("Selector");
    if !main_ok {
        return false;
    }
    let ai_ok = pmap
        .get(REGION_AI_GROUP)
        .and_then(|v| v.get("all"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .any(|s| extract_zone_tag_from_ai_group(s).is_some())
        })
        .unwrap_or(false);
    let media_ok = pmap
        .get(REGION_MEDIA_GROUP)
        .and_then(|v| v.get("all"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .any(|s| s.starts_with("📺 [") && s.ends_with("] 视频与大流量"))
        })
        .unwrap_or(false);
    ai_ok && media_ok
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegionSyncPlan {
    next_last_main: Option<String>,
    switches: Vec<(String, String)>,
}

fn plan_hub_region_sync(
    pmap: &serde_json::Map<String, Value>,
    last_main_now: Option<&str>,
) -> Option<RegionSyncPlan> {
    if !is_hub_strict_region_proxies(pmap) {
        return None;
    }
    let main_now = group_current_now(pmap, REGION_MAIN_GROUP)?;
    let mut switches: Vec<(String, String)> = Vec::new();
    let mut next_last_main: Option<String> = None;

    if last_main_now != Some(main_now) {
        next_last_main = Some(main_now.to_string());
        let zone_tag = pmap
            .get(main_now)
            .and_then(|v| v.get("all"))
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .find_map(extract_zone_tag_from_ai_group)
            });

        if let Some(tag) = zone_tag {
            let ai_target = format!("🛡️ [{}] AI 零丢包容灾", tag);
            if group_contains_option(pmap, REGION_AI_GROUP, &ai_target)
                && group_current_now(pmap, REGION_AI_GROUP) != Some(ai_target.as_str())
            {
                switches.push((REGION_AI_GROUP.to_string(), ai_target));
            }
            let media_target = format!("📺 [{}] 视频与大流量", tag);
            if group_contains_option(pmap, REGION_MEDIA_GROUP, &media_target)
                && group_current_now(pmap, REGION_MEDIA_GROUP) != Some(media_target.as_str())
            {
                switches.push((REGION_MEDIA_GROUP.to_string(), media_target));
            }
        }
    }

    // 隐藏 :7895 逃生组始终与有效 AI 服务区域对齐，防止手动单改 AI 分组后跨区泄漏
    let eff_ai_now = switches
        .iter()
        .find(|(g, _)| g == REGION_AI_GROUP)
        .map(|(_, t)| t.as_str())
        .or_else(|| group_current_now(pmap, REGION_AI_GROUP));
    if let Some(ai_tag) = eff_ai_now.and_then(extract_zone_tag_from_ai_group) {
        let hedge_target = format!("🛡️ [{}] AI 异构逃生", ai_tag);
        if group_contains_option(pmap, REGION_HEDGE_GROUP, &hedge_target)
            && group_current_now(pmap, REGION_HEDGE_GROUP) != Some(hedge_target.as_str())
        {
            switches.push((REGION_HEDGE_GROUP.to_string(), hedge_target));
        }
    }

    if next_last_main.is_none() && switches.is_empty() {
        return None;
    }
    Some(RegionSyncPlan {
        next_last_main,
        switches,
    })
}

async fn poll_and_sync_hub_region_groups(log: &Arc<LogHub>, last_main_now: &mut Option<String>) {
    let (st, body) = mihomo_request("GET", "/proxies", None, 1.5).await;
    if st != 200 || body.is_empty() {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(&body) else {
        return;
    };
    let Some(pmap) = val.get("proxies").and_then(|v| v.as_object()) else {
        return;
    };
    let Some(plan) = plan_hub_region_sync(pmap, last_main_now.as_deref()) else {
        return;
    };

    let mut all_ok = true;
    let mut applied: Vec<String> = Vec::new();
    for (group, target) in &plan.switches {
        let path = format!("/proxies/{}", urlencoding::encode(group));
        let payload = json!({ "name": target });
        let (pst, _) = mihomo_request("PUT", &path, Some(&payload), 2.5).await;
        if (200..=299).contains(&pst) {
            applied.push(format!("{} -> {}", group, target));
        } else {
            all_ok = false;
            log.warn(
                "net_guard",
                format!(
                    "Hub region sync failed: {} -> {} (status={})",
                    group, target, pst
                ),
            );
        }
    }

    if all_ok {
        if let Some(ref next_main) = plan.next_last_main {
            *last_main_now = Some(next_main.clone());
            save_persisted_region_main_now(next_main);
        }
        if !applied.is_empty() {
            let main_label = plan
                .next_last_main
                .as_deref()
                .or_else(|| last_main_now.as_deref())
                .unwrap_or("-");
            log.info(
                "net_guard",
                format!("Hub region sync ({}): {}", main_label, applied.join(", ")),
            );
        }
    }
}

fn extract_extra_tun_excludes(yaml: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |item: String| {
        if !item.is_empty() && !out.iter().any(|x| x == &item) {
            out.push(item);
        }
    };
    for &cidr in TUN_ROUTE_EXCLUDE_CIDRS {
        push_unique(cidr.to_string());
    }

    // 1. Preserve existing valid CIDRs/IPs under tun.route-exclude-address
    let re_tun_block = Regex::new(r"(?m)^tun:[ \t]*(?:\n(?:[ \t]+[^\n]*|[ \t]*))*").unwrap();
    if let Some(m) = re_tun_block.find(yaml) {
        let mut in_exclude = false;
        for ln in m.as_str().lines() {
            let trimmed = ln.trim();
            if trimmed.starts_with("route-exclude-address:") {
                in_exclude = true;
                continue;
            }
            if in_exclude {
                if let Some(rest) = trimmed.strip_prefix('-') {
                    let val = rest
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'')
                        .to_string();
                    let ip_part = val.split('/').next().unwrap_or("");
                    if ip_part.parse::<IpAddr>().is_ok() {
                        push_unique(val);
                    }
                } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    in_exclude = false;
                }
            }
        }
    }

    // 2. Include literal IPv4/IPv6 servers from proxies: (covers dynamic CF preferred IPs)
    if let Some(p_idx) = yaml.find("\nproxies:\n").or_else(|| yaml.starts_with("proxies:\n").then_some(0)) {
        let after = &yaml[p_idx..];
        let end = after[1..]
            .find("\nproxy-groups:")
            .or_else(|| after[1..].find("\nrule-providers:"))
            .or_else(|| after[1..].find("\nrules:"))
            .map(|i| i + 1)
            .unwrap_or(after.len());
        let proxies_sec = &after[..end];
        let re_srv = Regex::new(r#"(?m)\bserver:\s*['"]?([^'",\s\}\]]+)"#).unwrap();
        for cap in re_srv.captures_iter(proxies_sec) {
            let host = cap[1].trim();
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                push_unique(format!("{}/32", ip));
            } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
                push_unique(format!("{}/128", ip));
            }
        }
    }

    out
}

fn render_tun_yaml_block(enable: bool, excludes: &[String]) -> String {
    let en = if enable { "true" } else { "false" };
    let mut out = format!(
        "tun:\n  enable: {}\n  stack: mixed\n  auto-route: true\n  auto-detect-interface: true\n  strict-route: false\n  endpoint-independent-nat: true\n  dns-hijack:\n    - any:53\n    - tcp://any:53\n  route-exclude-address:\n",
        en
    );
    for cidr in excludes {
        out.push_str(&format!("    - {}\n", cidr));
    }
    out
}

fn replace_or_insert_tun_block(yaml: &str, enable: bool) -> String {
    let excludes = extract_extra_tun_excludes(yaml);
    let block = render_tun_yaml_block(enable, &excludes);
    let re_tun_block = Regex::new(r"(?m)^tun:[ \t]*(?:\n(?:[ \t]+[^\n]*|[ \t]*))*\n?").unwrap();
    if re_tun_block.is_match(yaml) {
        re_tun_block.replace(yaml, NoExpand(&block)).into_owned()
    } else {
        format!("{}{}", block, yaml)
    }
}

fn tun_patch_payload(enable: bool, excludes: &[String]) -> Value {
    if enable {
        json!({
            "tun": {
                "enable": true,
                "stack": "mixed",
                "auto-route": true,
                "auto-detect-interface": true,
                "strict-route": false,
                "endpoint-independent-nat": true,
                "dns-hijack": ["any:53", "tcp://any:53"],
                "route-exclude-address": excludes,
            }
        })
    } else {
        json!({ "tun": { "enable": false } })
    }
}

fn ensure_tun_antiloop_rule(yaml: &str) -> String {
    let required = [
        ("kuroshio-gatewayd", "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-gatewayd)),DIRECT"),
        ("verge-mihomo", "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,verge-mihomo)),DIRECT"),
        ("mihomo-alpha", "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo-alpha)),DIRECT"),
        ("mihomo-smart", "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo-smart)),DIRECT"),
        ("mihomo", "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo)),DIRECT"),
    ];
    let mut missing: Vec<&str> = Vec::new();
    for (proc_name, rule_line) in required {
        let exact = format!("PROCESS-NAME,{}", proc_name);
        if !yaml.contains(&exact) {
            missing.push(rule_line);
        }
    }
    if missing.is_empty() {
        return yaml.to_string();
    }
    let re_rules = Regex::new(r"(?m)^rules:[ \t]*\n").unwrap();
    if re_rules.is_match(yaml) {
        let rep = format!("rules:\n{}\n", missing.join("\n"));
        re_rules.replace(yaml, NoExpand(&rep)).into_owned()
    } else {
        yaml.to_string()
    }
}

fn sanitize_tun_direct_bypass_domains(
    yaml: &str,
    base_domains: &[String],
    extra_no_proxy: &[String],
) -> String {
    let base_set: HashSet<String> = base_domains
        .iter()
        .map(|d| normalize_domain_bare(d))
        .filter(|d| !d.is_empty())
        .collect();
    let lan_suffixes = [".local", ".lan", ".internal", ".home.arpa", ".corp", ".intranet", ".arpa"];
    let mut targets: std::collections::HashSet<String> = std::collections::HashSet::new();
    for raw in extra_no_proxy {
        let dom = normalize_domain_bare(raw);
        let in_cluster = base_set
            .iter()
            .any(|b| dom == *b || dom.ends_with(&format!(".{}", b)));
        if dom.is_empty() || in_cluster || !dom.contains('.') {
            continue;
        }
        if lan_suffixes.iter().any(|suf| dom.ends_with(suf) || dom == suf.trim_start_matches('.')) {
            continue;
        }
        targets.insert(dom);
    }
    if targets.is_empty() {
        return yaml.to_string();
    }

    let mut out = String::with_capacity(yaml.len());
    let mut top_section: Option<&str> = None;
    let mut in_target_list = false;
    let mut list_indent = 0usize;

    for segment in yaml.split_inclusive('\n') {
        let (line, nl) = match segment.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (segment, ""),
        };
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if trimmed.starts_with("sniffer:") {
                top_section = Some("sniffer");
            } else if trimmed.starts_with("dns:") {
                top_section = Some("dns");
            } else {
                top_section = None;
            }
            in_target_list = false;
        } else if let Some(sec) = top_section {
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                if in_target_list {
                    if indent <= list_indent && !trimmed.starts_with('-') {
                        in_target_list = false;
                    } else if let Some(rest) = trimmed.strip_prefix('-') {
                        let val = rest
                            .trim()
                            .trim_matches(|c| c == '"' || c == '\'')
                            .to_ascii_lowercase();
                        let bare = val
                            .strip_prefix("+.")
                            .or_else(|| val.strip_prefix("*."))
                            .unwrap_or(&val);
                        if targets.contains(bare) {
                            continue;
                        }
                    }
                }
                if !in_target_list {
                    let is_skip = sec == "sniffer" && trimmed.starts_with("skip-domain:");
                    let is_fip = sec == "dns" && trimmed.starts_with("fake-ip-filter:");
                    if is_skip || is_fip {
                        in_target_list = true;
                        list_indent = indent;
                    }
                }
            }
        }

        out.push_str(line);
        out.push_str(nl);
    }

    out
}

fn isp_state_path() -> PathBuf {
    state_dir().join("isp-state.json")
}

fn isp_sync_lock_path() -> PathBuf {
    state_dir().join("isp-sync.lock")
}

fn learned_bulk_path() -> PathBuf {
    state_dir().join("learned-bulk.json")
}

fn gemini_config_dir() -> PathBuf {
    expand_home("~/Library/Application Support/com.google.GeminiMacOS")
}

fn gemini_sys_prefs_path() -> PathBuf {
    gemini_config_dir().join("sys_preferences.json")
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkState {
    pub iface: String,
    pub service: String,
    pub service_name: String,
    pub ip: String,
    pub router: String,
}

impl NetworkState {
    fn key(&self) -> (&str, &str, &str) {
        (&self.iface, &self.ip, &self.router)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveClashProfile {
    pub uid: String,
    pub name: String,
    pub url: String,
    pub file: String,
}

#[derive(Clone, Debug)]
pub enum ActiveClusterResolution {
    Matched {
        cluster: ClusterProfile,
        profile_uid: String,
        profile_name: String,
        profile_url: String,
        profile_path: Option<PathBuf>,
    },
    ExternalProfile {
        profile_uid: String,
        profile_name: String,
        profile_url: String,
    },
    UnavailableFallback(Option<ClusterProfile>),
}

impl ActiveClusterResolution {
    pub fn cache_key(&self) -> String {
        match self {
            ActiveClusterResolution::Matched {
                cluster,
                profile_uid,
                ..
            } => format!("matched:{}:{}", cluster.id, profile_uid),
            ActiveClusterResolution::ExternalProfile { profile_uid, .. } => {
                format!("external:{}", profile_uid)
            }
            ActiveClusterResolution::UnavailableFallback(Some(c)) => {
                format!("fallback:{}", c.id)
            }
            ActiveClusterResolution::UnavailableFallback(None) => "fallback:none".to_string(),
        }
    }

    pub fn cluster(&self) -> Option<&ClusterProfile> {
        match self {
            ActiveClusterResolution::Matched { cluster, .. } => Some(cluster),
            ActiveClusterResolution::ExternalProfile { .. } => None,
            ActiveClusterResolution::UnavailableFallback(opt) => opt.as_ref(),
        }
    }

    pub fn is_external(&self) -> bool {
        matches!(self, ActiveClusterResolution::ExternalProfile { .. })
    }
}

fn strip_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let val = if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.rfind('"') {
            rest[..end].replace("\\\"", "\"").replace("\\\\", "\\")
        } else {
            trimmed.to_string()
        }
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        if let Some(end) = rest.rfind('\'') {
            rest[..end].replace("''", "'")
        } else {
            trimmed.to_string()
        }
    } else {
        let mut cut = trimmed.len();
        for (idx, ch) in trimmed.char_indices() {
            if ch == '#' && idx > 0 && trimmed.as_bytes()[idx - 1].is_ascii_whitespace() {
                cut = idx;
                break;
            }
        }
        trimmed[..cut].trim().to_string()
    };
    if val.is_empty() || val == "~" || val.eq_ignore_ascii_case("null") {
        String::new()
    } else {
        val
    }
}

/// 缩进感知解析 Clash Verge `profiles.yaml` / Clash Party `profile.yaml` 当前激活订阅；
/// 仅提取与 `uid`/`id` 同级缩进的 `name`/`file`/`url`，严格跳过 `selected:`/`override:` 等嵌套列表子项。
pub fn parse_clash_verge_active_profile(yaml_txt: &str) -> Option<ActiveClashProfile> {
    let mut current_uid = String::new();
    for line in yaml_txt.lines() {
        let indent = line.len() - line.trim_start_matches(' ').len();
        let trimmed = line.trim();
        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(rest) = trimmed.strip_prefix("current:") {
                current_uid = strip_yaml_scalar(rest);
                break;
            }
        }
    }
    if current_uid.is_empty() {
        return None;
    }

    let mut in_items = false;
    let mut item_indent: Option<usize> = None;
    let mut field_indent: Option<usize> = None;
    let mut cur_fields: HashMap<String, String> = HashMap::new();

    let flush_item = |fields: &HashMap<String, String>| -> Option<ActiveClashProfile> {
        let uid = fields.get("uid").or_else(|| fields.get("id"))?.trim();
        if uid == current_uid {
            Some(ActiveClashProfile {
                uid: uid.to_string(),
                name: fields.get("name").cloned().unwrap_or_default(),
                url: fields.get("url").cloned().unwrap_or_default(),
                file: fields.get("file").cloned().unwrap_or_default(),
            })
        } else {
            None
        }
    };

    for line in yaml_txt.lines() {
        let trimmed_end = line.trim_end();
        let trimmed = trimmed_end.trim_start_matches(' ');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = trimmed_end.len() - trimmed.len();
        if !in_items {
            if indent == 0 && trimmed.starts_with("items:") {
                in_items = true;
            }
            continue;
        }
        if indent == 0 && !trimmed.starts_with('-') {
            if let Some(hit) = flush_item(&cur_fields) {
                return Some(hit);
            }
            break;
        }
        if trimmed == "-" || trimmed.starts_with("- ") {
            let rest = trimmed.strip_prefix('-').unwrap_or("");
            let is_item_start = match item_indent {
                None => true,
                Some(ii) => indent == ii,
            };
            if is_item_start {
                if let Some(hit) = flush_item(&cur_fields) {
                    return Some(hit);
                }
                cur_fields.clear();
                item_indent = Some(indent);
                let after_dash = rest.trim_start_matches(' ');
                if !after_dash.is_empty() {
                    let dash_gap = rest.len() - after_dash.len();
                    field_indent = Some(indent + 1 + dash_gap);
                    if let Some((k, v)) = after_dash.split_once(':') {
                        let key = k.trim();
                        if matches!(key, "uid" | "id" | "name" | "file" | "url" | "type") {
                            cur_fields.insert(key.to_string(), strip_yaml_scalar(v));
                        }
                    }
                } else {
                    field_indent = None;
                }
            }
            continue;
        }
        if field_indent.is_none() && item_indent.map(|ii| indent > ii).unwrap_or(false) {
            field_indent = Some(indent);
        }
        if field_indent == Some(indent) {
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                if matches!(key, "uid" | "id" | "name" | "file" | "url" | "type") {
                    cur_fields.insert(key.to_string(), strip_yaml_scalar(v));
                }
            }
        }
    }

    flush_item(&cur_fields)
}

fn strip_url_query(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Ok(parsed) = Url::parse(s) {
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let port_part = parsed.port().map(|p| format!(":{}", p)).unwrap_or_default();
        return format!("{}://{}{}{}", parsed.scheme().to_ascii_lowercase(), host, port_part, parsed.path());
    }
    s.split('#')
        .next()
        .unwrap_or(s)
        .split('?')
        .next()
        .unwrap_or(s)
        .to_string()
}

fn matches_local_profile_content(content: &str, c: &ClusterProfile) -> bool {
    let low = content.to_ascii_lowercase();
    if low.contains("# kuroshio-hub-mode: merged") {
        if !c.is_hub {
            return false;
        }
        if !c.base_domain.is_empty() && low.contains(&format!("domain,{},direct", normalize_domain_bare(&c.base_domain))) {
            return true;
        }
        return true;
    }
    if c.is_hub {
        return false;
    }
    if !c.base_domain.is_empty() {
        let pat = format!("domain-suffix,{},direct", normalize_domain_bare(&c.base_domain));
        if low.contains(&pat) {
            return true;
        }
    }
    if !c.landing_host.is_empty() {
        let lh = c.landing_host.trim().to_ascii_lowercase();
        if low.contains(&format!("domain,{},direct", lh))
            || low.contains(&format!("server: {}", lh))
            || low.contains(&format!("server: \"{}\"", lh))
            || low.contains(&format!("server: '{}'", lh))
        {
            return true;
        }
    }
    if !c.edge_host.is_empty() {
        let eh = c.edge_host.trim().to_ascii_lowercase();
        if low.contains(&format!("domain,{},direct", eh))
            || low.contains(&format!("host: {}", eh))
            || low.contains(&format!("host: \"{}\"", eh))
            || low.contains(&format!("host: '{}'", eh))
        {
            return true;
        }
    }
    false
}

pub fn resolve_active_cluster_from_yaml(
    client: &ClientConfigFile,
    profiles_yaml_txt: Option<&str>,
    profiles_dir: Option<&Path>,
) -> ActiveClusterResolution {
    let clusters = client.all_clusters();
    let Some(yaml_txt) = profiles_yaml_txt else {
        return ActiveClusterResolution::UnavailableFallback(clusters.into_iter().next());
    };
    let Some(active) = parse_clash_verge_active_profile(yaml_txt) else {
        return ActiveClusterResolution::UnavailableFallback(clusters.into_iter().next());
    };
    let profile_name = if active.name.trim().is_empty() {
        active.uid.clone()
    } else {
        active.name.trim().to_string()
    };
    let resolve_profile_path = |dir: &Path| -> Option<PathBuf> {
        if !active.file.trim().is_empty() {
            let p = dir.join(active.file.trim());
            if p.exists() {
                return Some(p);
            }
        }
        let by_uid = dir.join(format!("{}.yaml", active.uid));
        if by_uid.exists() {
            Some(by_uid)
        } else {
            None
        }
    };

    if !active.url.trim().is_empty() {
        let clean_active = strip_url_query(&active.url);
        let active_host = Url::parse(&active.url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default();

        // 1) 精确订阅 URL 匹配（最高优先级）
        for c in &clusters {
            let exact_sub = (!c.sub_url_cf.trim().is_empty()
                && clean_active == strip_url_query(&c.sub_url_cf))
                || (!c.sub_url_direct.trim().is_empty()
                    && clean_active == strip_url_query(&c.sub_url_direct));
            if exact_sub {
                let profile_path = profiles_dir.and_then(resolve_profile_path);
                return ActiveClusterResolution::Matched {
                    cluster: c.clone(),
                    profile_uid: active.uid,
                    profile_name,
                    profile_url: active.url,
                    profile_path,
                };
            }
        }

        // 2) 精确主机名匹配（保证 hub.example.com 严格优先于父域 example.com）
        if !active_host.is_empty() {
            for c in &clusters {
                let exact_host = (!c.edge_host.trim().is_empty()
                    && active_host == c.edge_host.trim().to_ascii_lowercase())
                    || (!c.landing_host.trim().is_empty()
                        && active_host == c.landing_host.trim().to_ascii_lowercase())
                    || (!c.base_domain.is_empty() && active_host == c.base_domain);
                if exact_host {
                    let profile_path = profiles_dir.and_then(resolve_profile_path);
                    return ActiveClusterResolution::Matched {
                        cluster: c.clone(),
                        profile_uid: active.uid,
                        profile_name,
                        profile_url: active.url,
                        profile_path,
                    };
                }
            }
        }

        // 3) 最长 base_domain 后缀匹配（按域名长度降序）
        let mut by_len: Vec<&ClusterProfile> = clusters.iter().collect();
        by_len.sort_by(|a, b| b.base_domain.len().cmp(&a.base_domain.len()));
        for c in by_len {
            if url_matches_base_domain(&active.url, &c.base_domain) {
                let profile_path = profiles_dir.and_then(resolve_profile_path);
                return ActiveClusterResolution::Matched {
                    cluster: c.clone(),
                    profile_uid: active.uid,
                    profile_name,
                    profile_url: active.url,
                    profile_path,
                };
            }
        }
        return ActiveClusterResolution::ExternalProfile {
            profile_uid: active.uid,
            profile_name,
            profile_url: active.url,
        };
    }

    // Local profile (empty URL): match Hub merged marker first, then cluster fingerprints.
    let profile_path = profiles_dir.and_then(resolve_profile_path);
    if let Some(ref pp) = profile_path {
        if let Ok(content) = fs::read_to_string(pp) {
            let mut ordered: Vec<&ClusterProfile> = clusters.iter().collect();
            ordered.sort_by_key(|c| if c.is_hub { 0 } else { 1 });
            for c in ordered {
                if matches_local_profile_content(&content, c) {
                    return ActiveClusterResolution::Matched {
                        cluster: c.clone(),
                        profile_uid: active.uid,
                        profile_name,
                        profile_url: String::new(),
                        profile_path: Some(pp.clone()),
                    };
                }
            }
        }
    }
    ActiveClusterResolution::ExternalProfile {
        profile_uid: active.uid,
        profile_name,
        profile_url: String::new(),
    }
}

pub fn resolve_active_cluster(client: &ClientConfigFile) -> ActiveClusterResolution {
    let paths = active_client_paths();
    let prof_yaml = fs::read_to_string(&paths.profiles_index).ok();
    resolve_active_cluster_from_yaml(
        client,
        prof_yaml.as_deref(),
        paths.profiles_dir.is_dir().then_some(paths.profiles_dir.as_path()),
    )
}

fn read_current_profile_uid() -> Option<String> {
    let paths = active_client_paths();
    let txt = fs::read_to_string(&paths.profiles_index).ok()?;
    parse_clash_verge_active_profile(&txt).map(|p| p.uid)
}

fn profiles_yaml_fingerprint() -> Option<(PathBuf, std::time::SystemTime, u64)> {
    let paths = active_client_paths();
    let meta = fs::metadata(&paths.profiles_index).ok()?;
    let modified = meta.modified().ok()?;
    Some((paths.profiles_index, modified, meta.len()))
}

pub fn sync_isp_precheck_external(state: &Arc<AppState>) -> Option<String> {
    let res = resolve_active_cluster(&state.cfg.client);
    state.guard.inner.lock().active_cluster = Some(res.clone());
    match res {
        ActiveClusterResolution::ExternalProfile { profile_name, .. } => Some(profile_name),
        _ => None,
    }
}

struct GuardInner {
    last_net: NetworkState,
    env_exported: bool,
    gemini_zero_tun_ok: bool,
    claude_accel_ok: bool,
    tun_desired: bool,
    active_cluster: Option<ActiveClusterResolution>,
    last_isp: String,
    last_relay_mode: String,
    last_slots: Vec<String>,
    last_sync_at: String,
    bulk_domains: HashMap<String, f64>,
}

pub struct NetGuardState {
    _log: Arc<LogHub>,
    base_domains: Vec<String>,
    inner: Mutex<GuardInner>,
    sync_lock: AsyncMutex<()>,
    sync_in_progress: AtomicBool,
    accel_port: AtomicU16,
    tls_http1: Arc<rustls::ClientConfig>,
}

impl NetGuardState {
    pub fn new(log: Arc<LogHub>, base_domains: Vec<String>) -> Self {
        let mut norm_bases: Vec<String> = Vec::new();
        for raw in base_domains {
            let b = normalize_domain_bare(&raw);
            if !b.is_empty() && !norm_bases.iter().any(|x| x == &b) {
                norm_bases.push(b);
            }
        }
        let bulk_domains = load_learned_bulk(&norm_bases);
        Self {
            _log: log,
            base_domains: norm_bases,
            inner: Mutex::new(GuardInner {
                last_net: NetworkState::default(),
                env_exported: false,
                gemini_zero_tun_ok: check_gemini_prefs_ok(),
                claude_accel_ok: check_claude_accel_ok(7899),
                tun_desired: load_persisted_tun_mode().unwrap_or(false),
                active_cluster: None,
                last_isp: String::new(),
                last_relay_mode: "unknown".to_string(),
                last_slots: Vec::new(),
                last_sync_at: String::new(),
                bulk_domains,
            }),
            sync_lock: AsyncMutex::new(()),
            sync_in_progress: AtomicBool::new(false),
            accel_port: AtomicU16::new(7899),
            tls_http1: build_strict_tls_config(true),
        }
    }

    pub fn active_cluster_snapshot(&self, client: &ClientConfigFile) -> ActiveClusterResolution {
        if let Some(cached) = self.inner.lock().active_cluster.clone() {
            return cached;
        }
        let fresh = resolve_active_cluster(client);
        let isp_state = load_isp_state();
        let legacy_id = legacy_cluster_id(client);
        let mut g = self.inner.lock();
        if g.active_cluster.is_none() {
            apply_cluster_state_to_inner(&mut g, &fresh, &isp_state, &legacy_id, true);
            g.active_cluster = Some(fresh.clone());
        }
        g.active_cluster.clone().unwrap_or(fresh)
    }

    pub async fn current_network_json(&self) -> Value {
        let cached = self.inner.lock().last_net.clone();
        let ns = if cached.iface.is_empty() {
            let fresh = query_network_state().await;
            if !fresh.iface.is_empty() {
                self.inner.lock().last_net = fresh.clone();
            }
            fresh
        } else {
            cached
        };
        let is_external = self
            .inner
            .lock()
            .active_cluster
            .as_ref()
            .map(|r| r.is_external())
            .unwrap_or(false);
        let (isp, relay_mode) = if is_external {
            (String::new(), String::new())
        } else {
            let rt_mode = current_runtime_relay_mode();
            let mut g = self.inner.lock();
            if rt_mode != "unknown" {
                g.last_relay_mode = rt_mode.clone();
            }
            let mode = if rt_mode != "unknown" {
                rt_mode
            } else {
                g.last_relay_mode.clone()
            };
            (g.last_isp.clone(), mode)
        };
        json!({
            "iface": ns.iface,
            "service": ns.service,
            "service_name": ns.service_name,
            "ip": ns.ip,
            "router": ns.router,
            "isp": isp,
            "relay_mode": relay_mode,
        })
    }

    pub fn active_physical_iface(&self) -> Option<String> {
        let iface = self.inner.lock().last_net.iface.clone();
        if !iface.is_empty()
            && !iface.starts_with("utun")
            && !iface.starts_with("lo")
            && !iface.starts_with("bridge")
        {
            Some(iface)
        } else {
            None
        }
    }

    pub fn status_json(&self) -> Value {
        let port = self.accel_port.load(Ordering::Relaxed);
        let g_ok = check_gemini_prefs_ok();
        let c_ok = check_claude_accel_ok(port);
        let mut g = self.inner.lock();
        g.gemini_zero_tun_ok = g_ok;
        g.claude_accel_ok = c_ok;
        json!({
            "env_exported": g.env_exported,
            "gemini_installed": Path::new(GEMINI_APP_BUNDLE).exists(),
            "gemini_zero_tun_ok": g.gemini_zero_tun_ok,
            "claude_accel_ok": g.claude_accel_ok,
            "tun_desired": g.tun_desired,
            "sync_in_progress": self.sync_in_progress.load(Ordering::Relaxed),
            "last_isp": g.last_isp,
            "last_relay_mode": g.last_relay_mode,
            "last_slots": g.last_slots,
            "last_sync_at": g.last_sync_at,
            "learned_bulk_count": g.bulk_domains.len(),
        })
    }

    pub fn render_learned_bulk_yaml(&self, extra_skip_domains: &HashSet<String>) -> String {
        let now = unix_now_secs();
        let mut g = self.inner.lock();
        let pruned = prune_bulk_domains(&mut g.bulk_domains, &self.base_domains, extra_skip_domains, now);
        let snapshot = if pruned {
            Some(g.bulk_domains.clone())
        } else {
            None
        };
        let sorted: BTreeSet<String> = g.bulk_domains.keys().cloned().collect();
        drop(g);
        if let Some(map) = snapshot {
            save_learned_bulk(&map);
        }
        let mut out = String::from("payload:\n");
        if sorted.is_empty() {
            out.push_str("  - '+.invalid.kuroshio.local'\n");
        } else {
            for dom in sorted {
                out.push_str(&format!("  - '+.{}'\n", dom));
            }
        }
        out
    }
}

fn host_matches_extra_skip(host: &str, extra_skip_domains: &HashSet<String>) -> bool {
    extra_skip_domains.iter().any(|raw| {
        let s = normalize_domain_bare(raw);
        !s.is_empty() && (host == s || host.ends_with(&format!(".{}", s)))
    })
}

fn prune_bulk_domains(
    map: &mut HashMap<String, f64>,
    base_domains: &[String],
    extra_skip_domains: &HashSet<String>,
    now: f64,
) -> bool {
    let before = map.len();
    map.retain(|dom, &mut ts| {
        now - ts < BULK_LEARN_TTL_SEC
            && !should_skip_bulk_host(dom, base_domains)
            && !host_matches_extra_skip(dom, extra_skip_domains)
    });
    map.len() != before
}

fn load_learned_bulk(base_domains: &[String]) -> HashMap<String, f64> {
    let Ok(txt) = fs::read_to_string(learned_bulk_path()) else {
        return HashMap::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&txt) else {
        return HashMap::new();
    };
    let now = unix_now_secs();
    let mut out = HashMap::new();
    let mut pruned = false;
    if let Some(obj) = v.get("domains").and_then(|d| d.as_object()) {
        for (k, val) in obj {
            if let (Some(dom), Some(ts)) = (normalize_bulk_host(k), val.as_f64()) {
                if now - ts < BULK_LEARN_TTL_SEC && !should_skip_bulk_host(&dom, base_domains) {
                    out.insert(dom, ts);
                } else {
                    pruned = true;
                }
            } else {
                pruned = true;
            }
        }
    }
    if pruned {
        save_learned_bulk(&out);
    }
    out
}

fn save_learned_bulk(domains: &HashMap<String, f64>) {
    let payload = json!({ "domains": domains });
    if let Ok(mut bytes) = serde_json::to_vec_pretty(&payload) {
        bytes.push(b'\n');
        let _ = atomic_write_bytes(&learned_bulk_path(), &bytes, 0o600);
    }
}

fn normalize_bulk_host(raw: &str) -> Option<String> {
    let s = raw
        .trim()
        .trim_end_matches('.')
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if s.len() < 4 || s.len() > 253 || !s.contains('.') || s.parse::<IpAddr>().is_ok() {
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

fn should_skip_bulk_host(host: &str, base_domains: &[String]) -> bool {
    for raw_base in base_domains {
        let base = normalize_domain_bare(raw_base);
        if !base.is_empty() && (host == base || host.ends_with(&format!(".{}", base))) {
            return true;
        }
    }
    BULK_SKIP_HOST_SUFFIXES
        .iter()
        .any(|suf| host == *suf || host.ends_with(&format!(".{}", suf)))
}

async fn monitor_and_learn_bulk_downloads(state: &Arc<AppState>) {
    if state.cfg.no_gui_env {
        return;
    }
    if state
        .guard
        .active_cluster_snapshot(&state.cfg.client)
        .is_external()
    {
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

    let base_domains = state.cfg.client.all_base_domains();
    let mut host_dl: HashMap<String, u64> = HashMap::new();
    for cn in conns {
        let dl = cn.get("download").and_then(|d| d.as_u64()).unwrap_or(0);
        if dl == 0 || is_protected_ai_stream(cn) {
            continue;
        }
        let rpay = cn.get("rulePayload").and_then(|r| r.as_str()).unwrap_or("");
        if rpay.starts_with("learned-ai-") || rpay == "learned-bulk" {
            continue;
        }
        let chains: Vec<&str> = cn
            .get("chains")
            .and_then(|c| c.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        if chains.iter().any(|&c| c == "🤖 AI 服务" || c == "📺 视频与大流量分流") {
            continue;
        }
        if !chains.iter().any(|c| c.contains("中转GIA")) {
            continue;
        }
        let raw_host = cn
            .get("metadata")
            .and_then(|m| m.get("host"))
            .and_then(|h| h.as_str())
            .unwrap_or("");
        let Some(host) = normalize_bulk_host(raw_host) else {
            continue;
        };
        if should_skip_bulk_host(&host, &base_domains) {
            continue;
        }
        *host_dl.entry(host).or_insert(0) += dl;
    }

    let now = unix_now_secs();
    let mut newly_added: Vec<(String, u64)> = Vec::new();
    let snapshot = {
        let mut g = state.guard.inner.lock();
        g.bulk_domains.retain(|_, &mut ts| now - ts < BULK_LEARN_TTL_SEC);
        for (host, bytes) in host_dl {
            if bytes >= BULK_LEARN_THRESHOLD_BYTES {
                if !g.bulk_domains.contains_key(&host) {
                    newly_added.push((host.clone(), bytes));
                }
                g.bulk_domains.insert(host, now);
            }
        }
        if newly_added.is_empty() {
            None
        } else {
            Some(g.bulk_domains.clone())
        }
    };

    if let Some(map) = snapshot {
        save_learned_bulk(&map);
        for (host, bytes) in &newly_added {
            state.log.info(
                "net_guard",
                format!(
                    "Auto-learned bulk download host {} ({:.1} MB via relay); future connections -> 📺 视频与大流量分流",
                    host,
                    (*bytes as f64) / (1024.0 * 1024.0)
                ),
            );
        }
        let (ps, _) = mihomo_request("PUT", "/providers/rules/learned-bulk", None, 4.0).await;
        if (200..300).contains(&ps) {
            state
                .log
                .info("net_guard", "Hot-reloaded Mihomo rule-provider learned-bulk");
        } else {
            state.log.warn(
                "net_guard",
                format!("Failed to reload Mihomo rule-provider learned-bulk (HTTP {})", ps),
            );
        }
    }
}

struct FlockGuard(File);

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn try_acquire_flock(path: &Path) -> Option<FlockGuard> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .ok()?;
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Some(FlockGuard(f))
    } else {
        None
    }
}

/// 仅写入本机回环、私网 CIDR 与本地后缀防自环；所有业务域名与集群域名均跟随当前激活订阅分流。
fn build_no_proxy(_client: &ClientConfigFile) -> String {
    let mut seen: HashSet<String> = HashSet::new();
    let mut items: Vec<String> = Vec::new();
    for &entry in BASE_NO_PROXY {
        let s = entry.trim().to_string();
        if !s.is_empty() && seen.insert(s.to_ascii_lowercase()) {
            items.push(s);
        }
    }
    items.join(",")
}

pub fn check_gemini_prefs_ok() -> bool {
    let p = gemini_sys_prefs_path();
    if !Path::new(GEMINI_APP_BUNDLE).exists() && !gemini_config_dir().is_dir() {
        return true;
    }
    let Ok(txt) = fs::read_to_string(&p) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&txt) else {
        return false;
    };
    val.get("EnableProxyResolver").and_then(|v| v.as_bool()) == Some(true)
        && val.get("DirectConnection").and_then(|v| v.as_bool()) != Some(true)
}

pub fn check_claude_accel_ok(accel_port: u16) -> bool {
    let p = expand_home("~/.claude/settings.json");
    let Ok(txt) = fs::read_to_string(&p) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&txt) else {
        return false;
    };
    let p1 = format!("http://127.0.0.1:{}", accel_port);
    let p2 = format!("http://localhost:{}", accel_port);
    val.get("env")
        .and_then(|e| e.get("ANTHROPIC_BASE_URL"))
        .and_then(|u| u.as_str())
        .map(|u| u.starts_with(&p1) || u.starts_with(&p2))
        .unwrap_or(false)
}

pub fn ensure_gemini_app_zero_tun_prefs(log: &Arc<LogHub>) -> bool {
    let dir = gemini_config_dir();
    if !Path::new(GEMINI_APP_BUNDLE).exists() && !dir.is_dir() {
        return true;
    }
    let path = gemini_sys_prefs_path();
    let mut map = if let Ok(txt) = fs::read_to_string(&path) {
        serde_json::from_str::<Value>(&txt)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    } else {
        serde_json::Map::new()
    };
    if map.get("EnableProxyResolver").and_then(|v| v.as_bool()) == Some(true)
        && map.get("DirectConnection").and_then(|v| v.as_bool()) == Some(false)
    {
        return true;
    }
    map.insert("DirectConnection".to_string(), Value::Bool(false));
    map.insert("EnableProxyResolver".to_string(), Value::Bool(true));

    let mut entries: Vec<(String, Value)> = map.into_iter().collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut sorted = serde_json::Map::with_capacity(entries.len());
    for (k, v) in entries {
        sorted.insert(k, v);
    }
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(sorted)).unwrap_or_default();
    bytes.push(b'\n');
    match atomic_write_bytes(&path, &bytes, 0o600) {
        Ok(()) => {
            log.info(
                "net_guard",
                "Ensured Gemini.app zero-TUN proxy resolver config (EnableProxyResolver=true)",
            );
            true
        }
        Err(e) => {
            log.warn(
                "net_guard",
                format!("Failed to update Gemini.app sys_preferences.json: {}", e),
            );
            false
        }
    }
}

pub async fn export_gui_proxy_env(state: &Arc<AppState>) -> bool {
    state
        .guard
        .accel_port
        .store(state.cfg.accel_port, Ordering::Relaxed);
    if state.cfg.no_gui_env {
        return true;
    }
    let proxy_url = format!("http://127.0.0.1:{}", state.cfg.smart_port);
    let no_proxy = build_no_proxy(&state.cfg.client);
    let pairs = [
        ("http_proxy", proxy_url.as_str()),
        ("https_proxy", proxy_url.as_str()),
        ("all_proxy", proxy_url.as_str()),
        ("HTTP_PROXY", proxy_url.as_str()),
        ("HTTPS_PROXY", proxy_url.as_str()),
        ("ALL_PROXY", proxy_url.as_str()),
        ("no_proxy", no_proxy.as_str()),
        ("NO_PROXY", no_proxy.as_str()),
    ];
    let mut ok = true;
    for (k, v) in pairs {
        match tokio::time::timeout(
            Duration::from_secs(3),
            Command::new("/bin/launchctl")
                .args(["setenv", k, v])
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        {
            Ok(Ok(out)) if out.status.success() => {}
            Ok(Ok(out)) => {
                ok = false;
                state.log.warn(
                    "net_guard",
                    format!(
                        "launchctl setenv {} failed: {}",
                        k,
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                );
            }
            _ => {
                ok = false;
                state
                    .log
                    .warn("net_guard", format!("launchctl setenv {} error/timeout", k));
            }
        }
    }
    if ok {
        state.log.info(
            "net_guard",
            format!("Exported zero-TUN GUI session proxy env -> {}", proxy_url),
        );
    }
    let gemini_ok = ensure_gemini_app_zero_tun_prefs(&state.log);
    LAST_SMART_PORT.store(state.cfg.smart_port, Ordering::Relaxed);
    ensure_macos_system_proxy(state).await;
    {
        let mut g = state.guard.inner.lock();
        g.env_exported = ok;
        g.gemini_zero_tun_ok = gemini_ok;
        g.claude_accel_ok = check_claude_accel_ok(state.cfg.accel_port);
    }
    ok
}

fn is_loopback_proxy_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h.is_empty() || h == "127.0.0.1" || h == "localhost"
}

fn parse_scutil_proxy_map(txt: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for ln in txt.lines() {
        let s = ln.trim();
        if let Some((k, v)) = s.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() && !val.starts_with('<') {
                map.insert(key.to_string(), val.to_string());
            }
        }
    }
    map
}

async fn read_scutil_proxy() -> HashMap<String, String> {
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        Command::new("/usr/sbin/scutil")
            .arg("--proxy")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await;
    match out {
        Ok(Ok(o)) => parse_scutil_proxy_map(&String::from_utf8_lossy(&o.stdout)),
        _ => HashMap::new(),
    }
}

async fn run_networksetup(args: &[String]) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(4),
            Command::new("/usr/sbin/networksetup")
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await,
        Ok(Ok(st)) if st.success()
    )
}

async fn resolve_active_network_service() -> Option<String> {
    let ns = query_network_state().await;
    if !ns.service_name.trim().is_empty() && ns.service_name != ns.iface {
        return Some(ns.service_name.trim().to_string());
    }
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        Command::new("/usr/sbin/networksetup")
            .arg("-listallnetworkservices")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await;
    let Ok(Ok(o)) = out else {
        return (!ns.service_name.trim().is_empty()).then(|| ns.service_name.trim().to_string());
    };
    let txt = String::from_utf8_lossy(&o.stdout);
    let services: Vec<String> = txt
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('*'))
        .map(str::to_string)
        .collect();
    if !ns.service_name.trim().is_empty() && services.iter().any(|s| s == ns.service_name.trim()) {
        return Some(ns.service_name.trim().to_string());
    }
    services.into_iter().next()
}

pub async fn ensure_macos_system_proxy(state: &Arc<AppState>) {
    if state.cfg.no_gui_env {
        return;
    }
    let smart_port = state.cfg.smart_port;
    if smart_port == 0 {
        return;
    }
    let mut ready = false;
    for _ in 0..8 {
        if is_tcp_port_open("127.0.0.1", smart_port, 150).await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    if !ready {
        return;
    }
    let pm = read_scutil_proxy().await;
    let http_en = pm.get("HTTPEnable").map(|s| s.as_str()) == Some("1");
    let https_en = pm.get("HTTPSEnable").map(|s| s.as_str()) == Some("1");
    let socks_en = pm.get("SOCKSEnable").map(|s| s.as_str()) == Some("1");
    // Respect user turning macOS System Proxy completely off
    if !http_en && !https_en && !socks_en {
        return;
    }
    let http_host = pm.get("HTTPProxy").map(|s| s.as_str()).unwrap_or("");
    let https_host = pm.get("HTTPSProxy").map(|s| s.as_str()).unwrap_or("");
    let socks_host = pm.get("SOCKSProxy").map(|s| s.as_str()).unwrap_or("");
    let http_port = pm.get("HTTPPort").and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    let https_port = pm.get("HTTPSPort").and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    let socks_port = pm.get("SOCKSPort").and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);

    if (http_en && !is_loopback_proxy_host(http_host))
        || (https_en && !is_loopback_proxy_host(https_host))
        || (socks_en && !is_loopback_proxy_host(socks_host))
    {
        return;
    }
    let hedge_port = state.cfg.client.hedged_escape_port;
    let mut upstreams: Vec<u16> = state
        .cfg
        .client
        .upstream_ports
        .iter()
        .copied()
        .filter(|&p| p > 0 && p != smart_port && p != hedge_port)
        .collect();
    if let Some(live_port) = crate::mihomo::query_live_proxy_port().await {
        if live_port > 0
            && live_port != smart_port
            && live_port != hedge_port
            && !upstreams.contains(&live_port)
        {
            upstreams.push(live_port);
        }
    }
    for cfg_port in crate::mihomo::read_clash_configured_ports() {
        if cfg_port > 0
            && cfg_port != smart_port
            && cfg_port != hedge_port
            && !upstreams.contains(&cfg_port)
        {
            upstreams.push(cfg_port);
        }
    }
    let is_managed_port = |p: u16| p == smart_port || upstreams.contains(&p);
    let any_upstream = (http_en && upstreams.contains(&http_port))
        || (https_en && upstreams.contains(&https_port))
        || (socks_en && upstreams.contains(&socks_port));
    let all_managed = (!http_en || is_managed_port(http_port))
        && (!https_en || is_managed_port(https_port))
        && (!socks_en || is_managed_port(socks_port));
    if !all_managed {
        return;
    }
    let captured_prev_port = if http_en && upstreams.contains(&http_port) {
        Some(http_port)
    } else if https_en && upstreams.contains(&https_port) {
        Some(https_port)
    } else if socks_en && upstreams.contains(&socks_port) {
        Some(socks_port)
    } else {
        None
    };
    let Some(service) = resolve_active_network_service().await else {
        return;
    };

    // Subscription-first: proactively remove legacy cluster base domains & extra_no_proxy
    // from macOS system proxy bypass list so every public domain routes through the active subscription.
    let mut stale_bypass: HashSet<String> = HashSet::new();
    for base in state.cfg.client.all_base_domains() {
        let b = base.trim().to_ascii_lowercase();
        if !b.is_empty() {
            stale_bypass.insert(format!("*.{}", b));
            stale_bypass.insert(format!(".{}", b));
            stale_bypass.insert(b);
        }
    }
    for raw in &state.cfg.client.extra_no_proxy {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        let bare = s.trim_start_matches("*.").trim_start_matches('.');
        if matches!(bare, "localhost" | "127.0.0.1" | "::1" | "local" | "lan" | "internal" | "home.arpa")
            || bare.contains('/')
        {
            continue;
        }
        stale_bypass.insert(s.clone());
        stale_bypass.insert(bare.to_string());
        stale_bypass.insert(format!("*.{}", bare));
        stale_bypass.insert(format!(".{}", bare));
    }
    if !stale_bypass.is_empty() {
        if let Ok(Ok(o)) = tokio::time::timeout(
            Duration::from_secs(3),
            Command::new("/usr/sbin/networksetup")
                .args(["-getproxybypassdomains", &service])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output(),
        )
        .await
        {
            let cur: Vec<String> = String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with("There aren't any"))
                .map(str::to_string)
                .collect();
            let cleaned: Vec<String> = cur
                .iter()
                .filter(|c| !stale_bypass.contains(&c.to_ascii_lowercase()))
                .cloned()
                .collect();
            if cleaned.len() != cur.len() {
                let removed_cnt = cur.len() - cleaned.len();
                let mut args = vec!["-setproxybypassdomains".to_string(), service.clone()];
                if cleaned.is_empty() {
                    args.push("*.local".to_string());
                    args.push("169.254/16".to_string());
                } else {
                    args.extend(cleaned);
                }
                let _ = run_networksetup(&args).await;
                state.log.info(
                    "net_guard",
                    format!(
                        "Cleaned {} legacy bypass domain(s) from macOS System Proxy ({}); all public domains now follow subscription",
                        removed_cnt,
                        service
                    ),
                );
            }
        }
    }

    if !any_upstream {
        return;
    }

    if let Some(prev_port) = captured_prev_port {
        LAST_UPSTREAM_PORT.store(prev_port, Ordering::Relaxed);
        state
            .smart
            .remember_upstream("127.0.0.1".to_string(), prev_port);
    }

    let port_s = smart_port.to_string();
    let mut ok = true;
    ok &= run_networksetup(&["-setwebproxy".into(), service.clone(), "127.0.0.1".into(), port_s.clone()]).await;
    ok &= run_networksetup(&["-setwebproxystate".into(), service.clone(), "on".into()]).await;
    ok &= run_networksetup(&["-setsecurewebproxy".into(), service.clone(), "127.0.0.1".into(), port_s.clone()]).await;
    ok &= run_networksetup(&["-setsecurewebproxystate".into(), service.clone(), "on".into()]).await;
    ok &= run_networksetup(&["-setsocksfirewallproxy".into(), service.clone(), "127.0.0.1".into(), port_s.clone()]).await;
    ok &= run_networksetup(&["-setsocksfirewallproxystate".into(), service.clone(), "on".into()]).await;
    if ok {
        state.log.info(
            "net_guard",
            format!(
                "Steered macOS System Proxy ({}) to 127.0.0.1:{} (Hedged Dialing active)",
                service, smart_port
            ),
        );
    } else {
        state.log.warn(
            "net_guard",
            format!(
                "Failed steering macOS System Proxy ({}) to 127.0.0.1:{}",
                service, smart_port
            ),
        );
    }
}

pub async fn resolve_shutdown_fallback_port(state: &Arc<AppState>) -> Option<u16> {
    let smart_port = state.cfg.smart_port;
    let hedge_port = state.cfg.client.hedged_escape_port;
    let mut candidates: Vec<u16> = Vec::new();
    let mut push_cand = |p: u16| {
        if p > 0 && p != smart_port && p != hedge_port && !candidates.contains(&p) {
            candidates.push(p);
        }
    };

    if let Some(live) = crate::mihomo::query_live_proxy_port().await {
        push_cand(live);
    }
    push_cand(LAST_UPSTREAM_PORT.load(Ordering::Relaxed));
    if let Some((host, port)) = state.smart.current_upstream() {
        if is_loopback_proxy_host(&host) {
            push_cand(port);
        }
    }
    for p in crate::mihomo::read_clash_configured_ports() {
        push_cand(p);
    }
    for &p in &state.cfg.client.upstream_ports {
        push_cand(p);
    }

    for p in candidates {
        if is_tcp_port_open("127.0.0.1", p, 250).await {
            return Some(p);
        }
    }
    None
}

pub async fn cleanup_gui_proxy_env_on_shutdown(fallback_port: Option<u16>, log: &Arc<LogHub>) {
    let active_fallback = match fallback_port {
        Some(p) if p > 0 && is_tcp_port_open("127.0.0.1", p, 250).await => Some(p),
        _ => None,
    };
    let smart_port = LAST_SMART_PORT.load(Ordering::Relaxed);
    let pm = read_scutil_proxy().await;
    let on_smart = (pm.get("HTTPEnable").map(|s| s.as_str()) == Some("1")
        && pm.get("HTTPPort").and_then(|s| s.parse::<u16>().ok()) == Some(smart_port))
        || (pm.get("HTTPSEnable").map(|s| s.as_str()) == Some("1")
            && pm.get("HTTPSPort").and_then(|s| s.parse::<u16>().ok()) == Some(smart_port))
        || (pm.get("SOCKSEnable").map(|s| s.as_str()) == Some("1")
            && pm.get("SOCKSPort").and_then(|s| s.parse::<u16>().ok()) == Some(smart_port));
    if on_smart {
        if let Some(service) = resolve_active_network_service().await {
            if let Some(port) = active_fallback {
                let fp = port.to_string();
                let _ = run_networksetup(&["-setwebproxy".into(), service.clone(), "127.0.0.1".into(), fp.clone()]).await;
                let _ = run_networksetup(&["-setsecurewebproxy".into(), service.clone(), "127.0.0.1".into(), fp.clone()]).await;
                let _ = run_networksetup(&["-setsocksfirewallproxy".into(), service.clone(), "127.0.0.1".into(), fp]).await;
                log.info(
                    "net_guard",
                    format!(
                        "Shutdown cleanup: stepped macOS System Proxy ({}) back to 127.0.0.1:{}",
                        service, port
                    ),
                );
            } else {
                let _ = run_networksetup(&["-setwebproxystate".into(), service.clone(), "off".into()]).await;
                let _ = run_networksetup(&["-setsecurewebproxystate".into(), service.clone(), "off".into()]).await;
                let _ = run_networksetup(&["-setsocksfirewallproxystate".into(), service.clone(), "off".into()]).await;
                log.info(
                    "net_guard",
                    format!(
                        "Shutdown cleanup: disabled macOS System Proxy ({}) because no upstream proxy port is open",
                        service
                    ),
                );
            }
        }
    }
    if let Some(port) = active_fallback {
        let fallback_url = format!("http://127.0.0.1:{}", port);
        for &k in PROXY_ENV_KEYS {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                Command::new("/bin/launchctl")
                    .args(["setenv", k, &fallback_url])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }
        log.info(
            "net_guard",
            format!(
                "Shutdown cleanup: stepped GUI proxy env back to {}",
                fallback_url
            ),
        );
    } else {
        for &k in PROXY_ENV_KEYS {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                Command::new("/bin/launchctl")
                    .args(["unsetenv", k])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }
        log.info(
            "net_guard",
            "Shutdown cleanup: unset GUI proxy env (no upstream proxy port open)",
        );
    }
}

async fn run_scutil_query(input: &str) -> String {
    let Ok(mut child) = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
        return String::new();
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    match tokio::time::timeout(Duration::from_secs(3), child.wait_with_output()).await {
        Ok(Ok(out)) => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    }
}

pub async fn query_network_state() -> NetworkState {
    static RE_KV: OnceLock<Regex> = OnceLock::new();
    static RE_NAME: OnceLock<Regex> = OnceLock::new();
    static RE_IP: OnceLock<Regex> = OnceLock::new();
    let re_kv = RE_KV.get_or_init(|| Regex::new(r"^\s*([A-Za-z0-9_]+)\s*:\s*(.+?)\s*$").unwrap());
    let re_name = RE_NAME.get_or_init(|| Regex::new(r"UserDefinedName\s*:\s*(.+)").unwrap());
    let re_ip = RE_IP.get_or_init(|| {
        Regex::new(r"(?s)Addresses\s*:\s*<array>\s*\{\s*0\s*:\s*([0-9.]+)").unwrap()
    });

    let out = run_scutil_query("show State:/Network/Global/IPv4\nquit\n").await;
    let mut kv: HashMap<String, String> = HashMap::new();
    for ln in out.lines() {
        if let Some(c) = re_kv.captures(ln) {
            kv.insert(c[1].to_string(), c[2].to_string());
        }
    }
    let raw_iface = kv.get("PrimaryInterface").cloned().unwrap_or_default();
    let iface = if raw_iface.starts_with("utun") {
        String::new()
    } else {
        raw_iface
    };
    let service = kv.get("PrimaryService").cloned().unwrap_or_default();
    let router = kv.get("Router").cloned().unwrap_or_default();
    if iface.is_empty() {
        return NetworkState {
            iface,
            service,
            service_name: String::new(),
            ip: String::new(),
            router,
        };
    }

    let mut cmds = String::new();
    if !service.is_empty() {
        cmds.push_str(&format!("show Setup:/Network/Service/{}\n", service));
    }
    cmds.push_str(&format!("show State:/Network/Interface/{}/IPv4\nquit\n", iface));
    let out2 = run_scutil_query(&cmds).await;
    let service_name = re_name
        .captures(&out2)
        .map(|c| c[1].trim().to_string())
        .unwrap_or_else(|| iface.clone());
    let ip = re_ip
        .captures(&out2)
        .map(|c| c[1].trim().to_string())
        .unwrap_or_default();

    NetworkState {
        iface,
        service,
        service_name,
        ip,
        router,
    }
}

fn extract_relay_mode(yaml_txt: &str) -> String {
    static RE_MODE: OnceLock<Regex> = OnceLock::new();
    let re = RE_MODE.get_or_init(|| Regex::new(r"^\s*#\s*Kuroshio-Relay-Mode:\s*(\S+)").unwrap());
    let mut is_hub_merged = false;
    for ln in yaml_txt.lines().take(12) {
        if let Some(c) = re.captures(ln) {
            return c[1].trim().to_ascii_lowercase();
        }
        if ln.to_ascii_lowercase().contains("kuroshio-hub-mode: merged") {
            is_hub_merged = true;
        }
    }
    if is_hub_merged {
        "hub".to_string()
    } else {
        "unknown".to_string()
    }
}

fn current_runtime_relay_mode() -> String {
    let p = active_client_paths().runtime_yaml;
    let Ok(txt) = fs::read_to_string(&p) else {
        return "unknown".to_string();
    };
    extract_relay_mode(&txt)
}

fn group_probe_url(grp: &str, relay_mode: &str, landing_host: &str) -> String {
    let host = landing_host.trim();
    if host.is_empty() || matches!(relay_mode, "throttled" | "down" | "solo" | "hub") {
        return DEFAULT_PROBE_URL.to_string();
    }
    match grp {
        "🛡️ AI 零丢包自动容灾" => format!("https://{}/probe/ai-204", host),
        "🛡️ AI 异构逃生专组" => format!("https://{}/probe/hedge-204", host),
        "⚡ 自动最优" | "📈 量化行情高速容灾" => format!("https://{}/probe/relay-204", host),
        _ => DEFAULT_PROBE_URL.to_string(),
    }
}

async fn probe_mihomo_groups(log: Arc<LogHub>, landing_host: String, verbose: bool) {
    let mode = current_runtime_relay_mode();
    let mut target_groups: Vec<String> = Vec::new();
    let (st_px, body_px) = mihomo_request("GET", "/proxies", None, 2.0).await;
    if st_px == 200 {
        if let Ok(v) = serde_json::from_str::<Value>(&body_px) {
            if let Some(pmap) = v.get("proxies").and_then(|p| p.as_object()) {
                for &grp in PROBE_GROUPS {
                    if pmap.contains_key(grp) {
                        target_groups.push(grp.to_string());
                    }
                }
                if target_groups.is_empty() {
                    for (name, info) in pmap {
                        let ty = info.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if matches!(ty, "URLTest" | "Fallback")
                            && !matches!(name.as_str(), "GLOBAL" | "DIRECT" | "REJECT")
                        {
                            target_groups.push(name.clone());
                            if target_groups.len() >= 6 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    if target_groups.is_empty() {
        return;
    }
    let mut handles = Vec::new();
    for grp in target_groups {
        let m = mode.clone();
        let lh = landing_host.clone();
        let l = Arc::clone(&log);
        handles.push(tokio::spawn(async move {
            let q = urlencoding::encode(&grp);
            let probe = group_probe_url(&grp, &m, &lh);
            let u = urlencoding::encode(&probe);
            let path = format!("/group/{}/delay?url={}&timeout=4000", q, u);
            let (st, body) = mihomo_request("GET", &path, None, 6.5).await;
            if verbose && st == 200 && !body.is_empty() {
                let preview: String = body.chars().take(200).collect();
                l.info("net_guard", format!("Refreshed Mihomo group {} -> {}", grp, preview));
            }
        }));
    }
    let _ = tokio::time::timeout(Duration::from_secs(7), async {
        for h in handles {
            let _ = h.await;
        }
    })
    .await;
}

pub async fn heal_after_switch(state: &Arc<AppState>, reason: &str, ns: NetworkState) {
    {
        let mut g = state.guard.inner.lock();
        if !ns.iface.is_empty() && !ns.iface.starts_with("utun") {
            g.last_net = ns.clone();
        }
    }
    state.log.info(
        "net_guard",
        format!(
            "Healing proxy stack ({}) on active network: {} ({}, ip={}, gw={})",
            reason,
            if ns.service_name.is_empty() { "unknown" } else { &ns.service_name },
            if ns.iface.is_empty() { "none" } else { &ns.iface },
            if ns.ip.is_empty() { "none" } else { &ns.ip },
            if ns.router.is_empty() { "none" } else { &ns.router },
        ),
    );

    export_gui_proxy_env(state).await;
    let _ = state.smart.reset_on_network_change().await;

    if state.cfg.no_gui_env {
        return;
    }

    ensure_tun_mode_aligned(state).await;

    let mut before_cnt = 0usize;
    let (st_get, body) = mihomo_request("GET", "/connections", None, 3.0).await;
    if st_get == 200 && !body.is_empty() {
        if let Ok(v) = serde_json::from_str::<Value>(&body) {
            before_cnt = v
                .get("connections")
                .and_then(|c| c.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
        }
    }
    let (st_del, _) = mihomo_request("DELETE", "/connections", None, 10.0).await;
    if (200..300).contains(&st_del) {
        state.log.info(
            "net_guard",
            format!(
                "Purged {} stale Mihomo connections for clean switch onto {}",
                before_cnt,
                if ns.iface.is_empty() { "new-nic" } else { &ns.iface }
            ),
        );
    } else if st_del != 0 {
        state.log.warn(
            "net_guard",
            format!("Mihomo DELETE /connections returned HTTP {}", st_del),
        );
    }

    let log_clone = Arc::clone(&state.log);
    let active_res = state.guard.active_cluster_snapshot(&state.cfg.client);
    let lh = match active_res {
        ActiveClusterResolution::ExternalProfile { .. } => String::new(),
        other => other
            .cluster()
            .map(|c| c.landing_host.clone())
            .unwrap_or_default(),
    };
    tokio::spawn(async move {
        probe_mihomo_groups(log_clone, lh, true).await;
    });

    let st_clone = Arc::clone(state);
    let r_str = format!("net-switch:{}", reason);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !st_clone.is_shutting_down() {
            let _ = sync_isp_subscription_and_telemetry(&st_clone, &r_str, false).await;
        }
    });
}

pub async fn set_tun_mode(state: &Arc<AppState>, enable: bool) -> Value {
    {
        let mut g = state.guard.inner.lock();
        g.tun_desired = enable;
    }
    if !state.cfg.no_gui_env {
        save_persisted_tun_mode(enable);
    }

    if state.cfg.no_gui_env {
        return json!({
            "ok": true,
            "tun_enable": enable,
            "tun_desired": enable,
            "message": if enable { "已在隔离模式记录开启混合 TUN 偏好" } else { "已在隔离模式记录关闭混合 TUN 偏好" },
        });
    }

    let rt_path = active_client_paths().runtime_yaml;
    let cur_rt_opt = fs::read_to_string(&rt_path).ok();
    let excludes = cur_rt_opt
        .as_deref()
        .map(extract_extra_tun_excludes)
        .unwrap_or_else(|| TUN_ROUTE_EXCLUDE_CIDRS.iter().map(|s| (*s).to_string()).collect());

    let mut sanitized_changed = false;
    let mut updated_yaml_opt: Option<String> = None;
    if let Some(cur_rt) = cur_rt_opt {
        let mut updated = replace_or_insert_tun_block(&cur_rt, enable);
        if enable {
            updated = ensure_tun_antiloop_rule(&updated);
            let base_domains = state.cfg.client.all_base_domains();
            let sanitized = sanitize_tun_direct_bypass_domains(
                &updated,
                &base_domains,
                &state.cfg.client.extra_no_proxy,
            );
            if sanitized != updated {
                sanitized_changed = true;
                updated = sanitized;
            }
        }
        if updated != cur_rt {
            if let Err(e) = atomic_write_bytes(&rt_path, updated.as_bytes(), 0o644) {
                state.log.warn("net_guard", format!("Failed updating runtime YAML tun block: {}", e));
            }
        }
        updated_yaml_opt = Some(updated);
    }

    let (ps, patch_body) = if enable && sanitized_changed {
        let payload = updated_yaml_opt.as_deref().unwrap_or("");
        let (put_st, put_body) = mihomo_request(
            "PUT",
            "/configs?force=true",
            Some(&json!({"payload": payload})),
            12.0,
        )
        .await;
        if (200..300).contains(&put_st) {
            (put_st, put_body)
        } else {
            state.log.warn(
                "net_guard",
                format!(
                    "set_tun_mode(enable=true): PUT /configs?force=true failed (HTTP {}), falling back to PATCH",
                    put_st
                ),
            );
            mihomo_request("PATCH", "/configs", Some(&tun_patch_payload(enable, &excludes)), 6.0).await
        }
    } else {
        mihomo_request("PATCH", "/configs", Some(&tun_patch_payload(enable, &excludes)), 6.0).await
    };
    let patch_ok = (200..300).contains(&ps);
    state.log.info(
        "net_guard",
        format!(
            "set_tun_mode(enable={}): {} HTTP {} (excludes={}, sanitized={}){}",
            enable,
            if enable && sanitized_changed { "PUT/PATCH" } else { "PATCH" },
            ps,
            excludes.len(),
            sanitized_changed,
            if patch_ok { String::new() } else { format!(" {}", patch_body.chars().take(120).collect::<String>()) }
        ),
    );

    let (st, body) = mihomo_request("GET", "/configs", None, 3.0).await;
    let actual_tun = if st == 200 {
        serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v.get("tun").and_then(|t| t.get("enable")).and_then(|b| b.as_bool()))
            .unwrap_or(false)
    } else {
        false
    };

    let ok = patch_ok && actual_tun == enable;
    let message = if ok {
        if enable {
            "混合 TUN 已开启（私网与 kuroshio-gatewayd 直连豁免）"
        } else {
            "已切换为免 TUN 模式"
        }
    } else if !patch_ok {
        if enable {
            "开启混合 TUN 失败：请确认当前代理客户端（Clash Verge / Clash Party）服务模式或内核授权已启用"
        } else {
            "关闭混合 TUN 失败，请检查 Mihomo 服务状态"
        }
    } else if enable {
        "已提交开启请求，但 Mihomo TUN 未实际激活（请检查服务模式/日志）"
    } else {
        "已提交关闭请求，但 Mihomo TUN 仍处于开启状态"
    };

    json!({
        "ok": ok,
        "tun_enable": actual_tun,
        "tun_desired": enable,
        "message": message,
    })
}

pub async fn toggle_tun_mode(state: &Arc<AppState>) -> Value {
    let cur = {
        let (st, body) = mihomo_request("GET", "/configs", None, 2.5).await;
        if st == 200 {
            serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("tun").and_then(|t| t.get("enable")).and_then(|b| b.as_bool()))
                .unwrap_or_else(|| state.guard.inner.lock().tun_desired)
        } else {
            state.guard.inner.lock().tun_desired
        }
    };
    set_tun_mode(state, !cur).await
}

pub async fn fix_zero_tun_now(state: &Arc<AppState>) -> Value {
    let env_ok = export_gui_proxy_env(state).await;
    let gemini_ok = if state.cfg.no_gui_env {
        check_gemini_prefs_ok()
    } else {
        ensure_gemini_app_zero_tun_prefs(&state.log)
    };
    let desired_tun = state.guard.inner.lock().tun_desired;

    let mut tun_aligned = true;
    let (st, body) = mihomo_request("GET", "/configs", None, 3.0).await;
    if st == 200 {
        let cur_tun = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v.get("tun").and_then(|t| t.get("enable")).and_then(|b| b.as_bool()))
            .unwrap_or(false);
        if cur_tun != desired_tun && !state.cfg.no_gui_env {
            let res = set_tun_mode(state, desired_tun).await;
            tun_aligned = res.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
        } else if cur_tun != desired_tun {
            tun_aligned = false;
        }
    }

    let hedge_port = state.cfg.client.hedged_escape_port;
    let mut hedge_open = if hedge_port > 0 {
        is_tcp_port_open("127.0.0.1", hedge_port, 250).await
    } else {
        true
    };
    if hedge_port > 0 && !hedge_open && !state.cfg.no_gui_env {
        let q = urlencoding::encode("🛡️ AI 异构逃生专组");
        let (hs, _) = mihomo_request("GET", &format!("/proxies/{}", q), None, 2.5).await;
        if hs == 200 {
            let _ = trigger_isp_sync_async(Arc::clone(state), "heal-hedge-listener", false);
        }
        hedge_open = is_tcp_port_open("127.0.0.1", hedge_port, 250).await;
    }

    let ok = env_ok && gemini_ok && tun_aligned;
    let msg = if ok {
        if desired_tun {
            "代理环境、Gemini 代理与混合 TUN 已对齐"
        } else {
            "免 TUN 环境、Gemini 代理与 Mihomo 已对齐"
        }
    } else {
        "部分修复项未通过，请查看日志"
    };
    json!({
        "ok": ok,
        "message": msg,
        "env_ok": env_ok,
        "gemini_ok": gemini_ok,
        "tun_desired": desired_tun,
        "tun_aligned": tun_aligned,
        "tun_disabled": !desired_tun && tun_aligned,
        "hedge_open": hedge_open,
    })
}

pub fn trigger_isp_sync_async(state: Arc<AppState>, reason: &str, force_telemetry: bool) -> bool {
    if state.cfg.no_gui_env {
        return false;
    }
    if state.guard.sync_in_progress.load(Ordering::SeqCst) {
        return false;
    }
    let r = reason.to_string();
    tokio::spawn(async move {
        let _ = sync_isp_subscription_and_telemetry(&state, &r, force_telemetry).await;
    });
    true
}

const LEGACY_ISP_KEYS: &[&str] = &[
    "last_isp",
    "last_relay_mode",
    "last_slots",
    "last_sub_digest",
    "last_telemetry_ts_by_isp",
];

fn legacy_cluster_id(client: &ClientConfigFile) -> String {
    let top = normalize_domain_bare(&client.base_domain);
    if !top.is_empty() {
        top
    } else {
        client
            .all_clusters()
            .into_iter()
            .next()
            .map(|c| c.id)
            .unwrap_or_default()
    }
}

fn default_cluster_isp_entry() -> Value {
    json!({"last_isp": "", "last_relay_mode": "unknown", "last_slots": [], "last_telemetry_ts_by_isp": {}})
}

fn load_isp_state() -> Value {
    let p = isp_state_path();
    if let Ok(txt) = fs::read_to_string(&p) {
        if let Ok(v) = serde_json::from_str::<Value>(&txt) {
            if v.is_object() {
                return v;
            }
        }
    }
    json!({"clusters": {}})
}

fn migrate_legacy_isp_state(state: &mut Value, legacy_id: &str) -> bool {
    if !state.is_object() {
        *state = json!({"clusters": {}});
        return true;
    }
    let root = state.as_object_mut().unwrap();
    let has_legacy = LEGACY_ISP_KEYS.iter().any(|k| root.contains_key(*k));
    if !has_legacy {
        if !root.get("clusters").map(|v| v.is_object()).unwrap_or(false) {
            root.insert("clusters".to_string(), json!({}));
            return true;
        }
        return false;
    }
    let mut legacy_entry = default_cluster_isp_entry();
    if let Some(obj) = legacy_entry.as_object_mut() {
        for &k in LEGACY_ISP_KEYS {
            if let Some(v) = root.remove(k) {
                obj.insert(k.to_string(), v);
            }
        }
    }
    if !root.get("clusters").map(|v| v.is_object()).unwrap_or(false) {
        root.insert("clusters".to_string(), json!({}));
    }
    if !legacy_id.is_empty() {
        if let Some(clusters) = root.get_mut("clusters").and_then(|v| v.as_object_mut()) {
            clusters.entry(legacy_id.to_string()).or_insert(legacy_entry);
        }
    }
    true
}

fn read_cluster_isp_entry(state: &Value, cluster_id: &str, legacy_id: &str) -> Value {
    if let Some(clusters) = state.get("clusters").and_then(|v| v.as_object()) {
        if let Some(entry) = clusters.get(cluster_id) {
            if entry.is_object() {
                return entry.clone();
            }
        }
    }
    // 仅允许旧单集群归属 `legacy_id` 定向回退读取旧顶层字段，严禁串给其他新集群。
    let has_legacy = LEGACY_ISP_KEYS.iter().any(|k| state.get(*k).is_some());
    if has_legacy && !legacy_id.is_empty() && cluster_id == legacy_id {
        let mut entry = default_cluster_isp_entry();
        if let Some(obj) = entry.as_object_mut() {
            for &k in LEGACY_ISP_KEYS {
                if let Some(v) = state.get(k) {
                    obj.insert(k.to_string(), v.clone());
                }
            }
        }
        return entry;
    }
    default_cluster_isp_entry()
}

fn write_cluster_isp_entry(state: &mut Value, cluster_id: &str, legacy_id: &str, entry: Value) {
    migrate_legacy_isp_state(state, legacy_id);
    if let Some(clusters) = state.get_mut("clusters").and_then(|v| v.as_object_mut()) {
        clusters.insert(cluster_id.to_string(), entry);
    }
}

fn apply_cluster_state_to_inner(
    g: &mut GuardInner,
    res: &ActiveClusterResolution,
    isp_state: &Value,
    legacy_id: &str,
    check_runtime_mode: bool,
) {
    match res {
        ActiveClusterResolution::ExternalProfile { .. } => {
            g.last_isp.clear();
            g.last_relay_mode.clear();
            g.last_slots.clear();
            g.last_sync_at.clear();
        }
        other => {
            let Some(cluster) = other.cluster() else {
                g.last_isp.clear();
                g.last_relay_mode = "unknown".to_string();
                g.last_slots.clear();
                g.last_sync_at.clear();
                return;
            };
            let entry = read_cluster_isp_entry(isp_state, &cluster.id, legacy_id);
            g.last_isp = entry
                .get("last_isp")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let stored_mode = entry
                .get("last_relay_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            g.last_relay_mode = if check_runtime_mode {
                let rt = current_runtime_relay_mode();
                if rt != "unknown" {
                    rt
                } else {
                    stored_mode
                }
            } else {
                stored_mode
            };
            g.last_slots = entry
                .get("last_slots")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            g.last_sync_at.clear();
        }
    }
}

fn save_isp_state(val: &Value) {
    let mut bytes = serde_json::to_vec_pretty(val).unwrap_or_default();
    bytes.push(b'\n');
    let _ = atomic_write_bytes(&isp_state_path(), &bytes, 0o600);
}

fn url_matches_base_domain(raw_url: &str, base_domain: &str) -> bool {
    let base = normalize_domain_bare(base_domain);
    if base.is_empty() {
        return false;
    }
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    (h == base || h.ends_with(&format!(".{}", base)))
        && parsed.path().contains("/sub/")
        && parsed.path().contains("clash")
}

fn extract_cf_slots(yaml_txt: &str) -> Vec<String> {
    static RE_SLOT: OnceLock<Regex> = OnceLock::new();
    let re_slot = RE_SLOT.get_or_init(|| Regex::new(r"CF优选([1-4])\b").unwrap());
    let mut slots: HashMap<usize, String> = HashMap::new();
    let mut cur: Option<usize> = None;
    for ln in yaml_txt.lines() {
        let s = ln.trim();
        if let Some(after) = s.strip_prefix('-') {
            let rest = after.trim_start();
            if rest.starts_with("name:") {
                cur = re_slot
                    .captures(rest)
                    .and_then(|c| c[1].parse::<usize>().ok());
                continue;
            }
        }
        if let Some(slot_id) = cur {
            if let Some(rest) = s.strip_prefix("server:") {
                let ip = rest.trim().trim_matches(|c| c == '"' || c == '\'');
                if ip.parse::<Ipv4Addr>().is_ok() {
                    slots.entry(slot_id).or_insert_with(|| ip.to_string());
                    cur = None;
                }
            }
        }
    }
    (1..=4)
        .map(|i| slots.get(&i).cloned().unwrap_or_default())
        .collect()
}

fn normalized_sub_digest(yaml_txt: &str) -> String {
    let core = match yaml_txt.find("\nproxies:") {
        Some(idx) => &yaml_txt[idx + 1..],
        None => yaml_txt,
    };
    let body: String = core
        .lines()
        .filter(|ln| !ln.trim().is_empty() && !ln.trim_start().starts_with('#'))
        .map(|ln| ln.trim_end())
        .collect::<Vec<_>>()
        .join("\n");
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();
    digest.iter().take(8).map(|b| format!("{:02x}", b)).collect()
}

fn escape_curl_cfg(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn sanitize_curl_interface(interface: Option<&str>) -> Option<&str> {
    let raw = interface?.trim();
    if raw.is_empty()
        || raw.starts_with("utun")
        || raw.starts_with("lo")
        || raw.starts_with("bridge")
    {
        return None;
    }
    if raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        Some(raw)
    } else {
        None
    }
}

fn build_curl_direct_cfg(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body_path: Option<&Path>,
    timeout_sec: u64,
    interface: Option<&str>,
) -> String {
    let mut cfg = format!(
        "url = \"{}\"\nrequest = \"{}\"\nmax-time = {}\nnoproxy = \"*\"\nsilent\nshow-error\ninclude\n",
        escape_curl_cfg(url),
        method,
        timeout_sec
    );
    if let Some(iface) = sanitize_curl_interface(interface) {
        cfg.push_str(&format!("interface = \"{}\"\n", escape_curl_cfg(iface)));
    }
    for &(k, v) in headers {
        cfg.push_str(&format!(
            "header = \"{}\"\n",
            escape_curl_cfg(&format!("{}: {}", k, v))
        ));
    }
    if let Some(p) = body_path {
        cfg.push_str(&format!(
            "data-binary = \"@{}\"\n",
            escape_curl_cfg(&p.to_string_lossy())
        ));
    }
    cfg
}

fn is_curl_iface_bind_error(code: Option<i32>, stderr: &str) -> bool {
    if code == Some(45) {
        return true;
    }
    let low = stderr.to_ascii_lowercase();
    low.contains("could not bind")
        || low.contains("couldn't bind")
        || low.contains("bind failed")
        || low.contains("failed binding local connection")
        || low.contains("no such device")
}

async fn run_curl_cfg(
    cfg: &str,
    timeout_sec: u64,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), (Option<i32>, String)> {
    let mut child = Command::new("/usr/bin/curl")
        .args(["-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| (None, e.to_string()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.as_bytes())
            .await
            .map_err(|e| (None, e.to_string()))?;
        let _ = stdin.shutdown().await;
    }
    let out = tokio::time::timeout(
        Duration::from_secs(timeout_sec + 3),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| (None, "curl timeout".to_string()))?
    .map_err(|e| (None, e.to_string()))?;
    if !out.status.success() {
        return Err((
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    parse_curl_include_response(&out.stdout).map_err(|e| (None, e))
}

/// Runs `/usr/bin/curl` passing URL & headers via stdin `-K -` so secrets never appear in `ps`.
/// When `interface` is a valid physical interface, binds the request to bypass Clash TUN.
pub async fn curl_direct_http(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout_sec: u64,
    interface: Option<&str>,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), String> {
    let tmp_body = if let Some(b) = body {
        let p = std::env::temp_dir().join(format!(
            "kuroshio-curl-{}-{}.bin",
            std::process::id(),
            unix_now_secs().to_bits()
        ));
        atomic_write_bytes(&p, b, 0o600).map_err(|e| e.to_string())?;
        Some(p)
    } else {
        None
    };

    let bound_iface = sanitize_curl_interface(interface);
    let cfg = build_curl_direct_cfg(
        method,
        url,
        headers,
        tmp_body.as_deref(),
        timeout_sec,
        bound_iface,
    );
    let res = match run_curl_cfg(&cfg, timeout_sec).await {
        Ok(ok) => Ok(ok),
        Err((code, err)) if bound_iface.is_some() && is_curl_iface_bind_error(code, &err) => {
            let fallback_cfg = build_curl_direct_cfg(
                method,
                url,
                headers,
                tmp_body.as_deref(),
                timeout_sec,
                None,
            );
            run_curl_cfg(&fallback_cfg, timeout_sec)
                .await
                .map_err(|(_, e)| e)
        }
        Err((_, err)) => Err(err),
    };

    if let Some(p) = tmp_body {
        let _ = fs::remove_file(p);
    }
    res
}

fn parse_curl_include_response(raw: &[u8]) -> Result<(u16, HashMap<String, String>, Vec<u8>), String> {
    let mut pos = 0usize;
    let mut last_status = 0u16;
    let mut last_hdrs = HashMap::new();
    while pos < raw.len() {
        let Some(rel) = find_header_end(&raw[pos..]) else {
            break;
        };
        let blk = &raw[pos..pos + rel];
        if !blk.starts_with(b"HTTP/") {
            break;
        }
        let txt = String::from_utf8_lossy(blk);
        let mut lines = txt.split("\r\n");
        let first = lines.next().unwrap_or("");
        last_status = first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        last_hdrs.clear();
        for ln in lines {
            if let Some((k, v)) = ln.split_once(':') {
                last_hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        pos += rel + 4;
    }
    if last_status == 0 {
        return Err("invalid HTTP response from curl".to_string());
    }
    Ok((last_status, last_hdrs, raw[pos..].to_vec()))
}

fn is_protected_ai_stream(cn: &Value) -> bool {
    if let Some(chains) = cn.get("chains").and_then(|c| c.as_array()) {
        for ch in chains {
            if let Some(s) = ch.as_str() {
                if PROTECTED_STREAM_GROUPS.contains(&s)
                    || s.contains("实时远程")
                    || s.to_ascii_lowercase().contains("ai")
                {
                    return true;
                }
            }
        }
    }
    if let Some(md) = cn.get("metadata") {
        let proc_s = md
            .get("process")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !proc_s.is_empty() && PROTECTED_STREAM_PROCS.iter().any(|p| proc_s.contains(p)) {
            return true;
        }
        let host = md
            .get("host")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !host.is_empty()
            && PROTECTED_STREAM_HOST_SUFFIXES
                .iter()
                .any(|s| host == *s || host.ends_with(&format!(".{}", s)))
        {
            return true;
        }
    }
    false
}

async fn close_stale_relay_connections(log: &Arc<LogHub>) {
    let (st, body) = mihomo_request("GET", "/connections", None, 4.0).await;
    if st != 200 || body.is_empty() {
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(&body) else {
        return;
    };
    let Some(conns) = v.get("connections").and_then(|c| c.as_array()) else {
        return;
    };
    let keywords = ["中转GIA", "中转专线", "中转备线", "中转高速", "Relay"];
    let mut closed = 0u32;
    for cn in conns {
        let Some(cid) = cn.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        if is_protected_ai_stream(cn) {
            continue;
        }
        let chains = cn
            .get("chains")
            .and_then(|c| c.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "))
            .unwrap_or_default();
        if keywords.iter().any(|k| chains.contains(k)) {
            let (ds, _) = mihomo_request("DELETE", &format!("/connections/{}", cid), None, 2.0).await;
            if (200..300).contains(&ds) {
                closed += 1;
            }
        }
    }
    if closed > 0 {
        log.info(
            "net_guard",
            format!(
                "Evacuated {} stale relay connection(s) after relay mode switch",
                closed
            ),
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn merge_and_reload_subscription(
    sub_txt: &str,
    profile_path: Option<&Path>,
    expected_profile_uid: Option<&str>,
    smart_port: u16,
    hedge_port: u16,
    desired_tun: bool,
    landing_host: &str,
    base_domains: &[String],
    extra_no_proxy: &[String],
    log: &Arc<LogHub>,
) -> bool {
    let Some(sock_path) = find_mihomo_socket() else {
        return false;
    };
    let rt_path = active_client_paths().runtime_yaml;
    let Ok(old_rt) = fs::read_to_string(&rt_path) else {
        return false;
    };

    let preserve_keys = [
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "external-controller",
        "external-controller-unix",
        "secret",
        "allow-lan",
        "bind-address",
        "log-level",
        "mode",
        "external-ui",
        "external-ui-url",
        "geo-auto-update",
        "geo-update-interval",
    ];
    let mut merged = sub_txt.to_string();
    for k in preserve_keys {
        let re_find = Regex::new(&format!(r"(?m)^{}:\s*(.+)$", regex::escape(k))).unwrap();
        if let Some(cap) = re_find.captures(&old_rt) {
            let val = cap[1].trim();
            let re_rep = Regex::new(&format!(r"(?m)^{}:.*$", regex::escape(k))).unwrap();
            let line = format!("{}: {}", k, val);
            if re_rep.is_match(&merged) {
                merged = re_rep.replace_all(&merged, NoExpand(&line)).into_owned();
            } else {
                merged = format!("{}\n{}", line, merged);
            }
        }
    }

    let re_ud = Regex::new(r"(?m)^unified-delay:.*$").unwrap();
    if re_ud.is_match(&merged) {
        merged = re_ud
            .replace_all(&merged, NoExpand("unified-delay: true"))
            .into_owned();
    } else {
        merged = format!("unified-delay: true\n{}", merged);
    }

    merged = replace_or_insert_tun_block(&merged, desired_tun);
    merged = ensure_tun_antiloop_rule(&merged);
    merged = sanitize_tun_direct_bypass_domains(&merged, base_domains, extra_no_proxy);

    if !merged.contains("external-controller-unix:") {
        merged = format!("external-controller-unix: {}\n{}", sock_path.display(), merged);
    }

    if hedge_port > 0
        && merged.contains("name: \"🛡️ AI 异构逃生专组\"")
        && !merged.contains("kuroshio-ai-hedge")
        && !merged.contains(&format!("port: {}", hedge_port))
    {
        let hedge_item = format!(
            "  - name: kuroshio-ai-hedge\n    type: mixed\n    port: {}\n    listen: 127.0.0.1\n    proxy: \"🛡️ AI 异构逃生专组\"\n",
            hedge_port
        );
        let re_lis = Regex::new(r"(?m)^listeners:\s*$").unwrap();
        if re_lis.is_match(&merged) {
            let re_lis_nl = Regex::new(r"(?m)^listeners:\s*\n").unwrap();
            let rep = format!("listeners:\n{}", hedge_item);
            merged = re_lis_nl.replace(&merged, NoExpand(&rep)).into_owned();
        } else if merged.contains("\nproxies:\n") {
            let rep = format!("\nlisteners:\n{}\nproxies:\n", hedge_item);
            merged = merged.replacen("\nproxies:\n", &rep, 1);
        } else {
            merged = format!("listeners:\n{}{}", hedge_item, merged);
        }
    }

    if !merged.contains("  learned-bulk:") {
        let bulk_prov = format!(
            "  learned-bulk:\n    type: http\n    behavior: domain\n    format: yaml\n    url: \"http://127.0.0.1:{}/__kuroshio_gateway/rules/learned-bulk.yaml\"\n    path: ./ruleset/learned-bulk.yaml\n    interval: 3600\n",
            smart_port
        );
        let re_rp = Regex::new(r"(?m)^rule-providers:\s*\n").unwrap();
        if re_rp.is_match(&merged) {
            let rep = format!("rule-providers:\n{}", bulk_prov);
            merged = re_rp.replace(&merged, NoExpand(&rep)).into_owned();
        }
    }

    if !merged.contains("RULE-SET,learned-bulk,") {
        let re_cf_rule = Regex::new(r"(?m)^([ \t]*-[ \t]*RULE-SET,learned-ai-cf,[^\n]*\n)").unwrap();
        if re_cf_rule.is_match(&merged) {
            merged = re_cf_rule
                .replace(&merged, "${1}  - RULE-SET,learned-bulk,📺 视频与大流量分流\n")
                .into_owned();
        }
    }

    if let Some(expected_uid) = expected_profile_uid {
        let cur_uid = read_current_profile_uid();
        if cur_uid.as_deref() != Some(expected_uid) {
            log.warn(
                "net_guard",
                format!(
                    "Aborted subscription write/reload: active Clash profile switched ({} -> {})",
                    expected_uid,
                    cur_uid.as_deref().unwrap_or("none")
                ),
            );
            return false;
        }
    }

    if let Some(pp) = profile_path {
        if pp.exists() {
            if let Err(e) = atomic_write_bytes(pp, sub_txt.as_bytes(), 0o644) {
                log.warn("net_guard", format!("Failed writing profile YAML: {}", e));
            }
        }
    }
    if let Err(e) = atomic_write_bytes(&rt_path, merged.as_bytes(), 0o644) {
        log.warn("net_guard", format!("Failed writing runtime YAML: {}", e));
    }

    let (st, body) = mihomo_request(
        "PUT",
        "/configs?force=true",
        Some(&json!({"payload": merged})),
        15.0,
    )
    .await;
    if (200..300).contains(&st) {
        log.info("net_guard", "Hot-reloaded ISP subscription into Mihomo OK");
        probe_mihomo_groups(Arc::clone(log), landing_host.to_string(), false).await;
        return true;
    }
    let preview: String = body.chars().take(160).collect();
    log.warn(
        "net_guard",
        format!(
            "ISP subscription PUT /configs?force=true failed (HTTP {}): {}",
            st, preview
        ),
    );
    false
}

async fn probe_single_cf_ip(
    ip: String,
    host: String,
    probe_path: String,
    tls_cfg: Arc<rustls::ClientConfig>,
    physical_iface: Option<String>,
) -> Option<(String, f64)> {
    let t0 = Instant::now();
    let tcp = tokio::time::timeout(
        Duration::from_millis(2200),
        crate::connect_direct_tcp(&ip, 443, physical_iface.as_deref()),
    )
    .await
    .ok()?
    .ok()?;
    let sni = ServerName::try_from(host.clone()).ok()?;
    let connector = TlsConnector::from(tls_cfg);
    let mut tls = tokio::time::timeout(Duration::from_millis(2500), connector.connect(sni, tcp))
        .await
        .ok()?
        .ok()?;

    let req = format!(
        "HEAD {} HTTP/1.1\r\nHost: {}\r\nX-Kuroshio-Probe: 1\r\nConnection: close\r\nUser-Agent: Kuroshio-NetGuard/1.1\r\n\r\n",
        probe_path, host
    );
    tokio::time::timeout(Duration::from_millis(2000), tls.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(Duration::from_millis(2500), tls.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    let rtt_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let hdr = String::from_utf8_lossy(&buf[..n]);
    let first_line = hdr.lines().next().unwrap_or("");
    let status_ok = first_line.contains(" 200 ")
        || first_line.contains(" 204 ")
        || first_line.contains(" 404 ")
        || first_line.contains(" 405 ");
    if !status_ok || rtt_ms <= 0.0 || rtt_ms >= 1500.0 {
        return None;
    }
    Some((ip, rtt_ms))
}

async fn probe_and_report_cf_telemetry(
    state: &Arc<AppState>,
    cluster: &ClusterProfile,
    isp: &str,
    sub_url: &str,
) -> bool {
    let console_urls = cluster.effective_console_urls();
    let bearer_token = cluster.api_bearer_token.trim();
    let edge_host = cluster.edge_host.trim();
    if console_urls.is_empty()
        || bearer_token.is_empty()
        || edge_host.is_empty()
        || cluster.cf_probe_seeds.is_empty()
    {
        return false;
    }

    let probe_path = if cluster.is_hub {
        "/api/auth/status".to_string()
    } else {
        Url::parse(sub_url)
            .ok()
            .map(|u| u.path().to_string())
            .filter(|p| p.starts_with('/'))
            .unwrap_or_else(|| "/".to_string())
    };

    let mut seen = HashSet::new();
    let mut seeds = Vec::new();
    for s in &cluster.cf_probe_seeds {
        let ip = s.trim();
        if ip.parse::<Ipv4Addr>().is_ok() && seen.insert(ip.to_string()) {
            seeds.push(ip.to_string());
        }
        if seeds.len() >= 32 {
            break;
        }
    }
    if seeds.is_empty() {
        return false;
    }

    let sem = Arc::new(Semaphore::new(10));
    let phys_iface = state.guard.active_physical_iface();
    let mut handles = Vec::new();
    for ip in seeds {
        let sem_c = Arc::clone(&sem);
        let eh = edge_host.to_string();
        let pp = probe_path.clone();
        let tls = Arc::clone(&state.guard.tls_http1);
        let iface_c = phys_iface.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire().await.ok()?;
            probe_single_cf_ip(ip, eh, pp, tls, iface_c).await
        }));
    }
    let mut results: Vec<(String, f64)> = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.await {
            results.push(item);
        }
    }
    if results.is_empty() {
        state.log.warn(
            "net_guard",
            format!("CF probe for isp={} returned 0 reachable seed IPs", isp),
        );
        return false;
    }
    results.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
    let samples: Vec<Value> = results
        .iter()
        .take(12)
        .map(|(ip, rtt)| json!({"ip": ip, "rtt_ms": rtt}))
        .collect();
    let payload = json!({"samples": samples});
    let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let auth_hdr = format!("Bearer {}", bearer_token);

    for base in console_urls {
        let url = format!("{}/api/cf-telemetry", base);
        match curl_direct_http(
            "POST",
            &url,
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
                ("X-Kuroshio-ISP", isp),
                ("User-Agent", "Kuroshio-NetGuard/1.1"),
            ],
            Some(&payload_bytes),
            8,
            phys_iface.as_deref(),
        )
        .await
        {
            Ok((st, _, body)) if (200..300).contains(&st) => {
                if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                    if v.get("ok").and_then(|b| b.as_bool()) == Some(true) {
                        let accepted = v
                            .get("accepted")
                            .and_then(|n| n.as_u64())
                            .unwrap_or(samples.len() as u64);
                        state.log.info(
                            "net_guard",
                            format!(
                                "Reported {} CF telemetry samples for isp={} (best={} {:.0}ms)",
                                accepted, isp, results[0].0, results[0].1
                            ),
                        );
                        return true;
                    }
                }
            }
            Ok((st, _, _)) => {
                state.log.warn(
                    "net_guard",
                    format!("CF telemetry POST returned HTTP {}", st),
                );
            }
            Err(e) => {
                state
                    .log
                    .warn("net_guard", format!("CF telemetry POST failed: {}", e));
            }
        }
    }
    false
}

pub async fn sync_isp_subscription_and_telemetry(
    state: &Arc<AppState>,
    reason: &str,
    force_telemetry: bool,
) -> bool {
    if state.cfg.no_gui_env {
        return false;
    }
    let Ok(_async_guard) = state.guard.sync_lock.try_lock() else {
        return false;
    };
    let Some(_flock) = try_acquire_flock(&isp_sync_lock_path()) else {
        return false;
    };
    state.guard.sync_in_progress.store(true, Ordering::SeqCst);

    let res = sync_isp_inner(state, reason, force_telemetry).await;

    state.guard.sync_in_progress.store(false, Ordering::SeqCst);
    res
}

async fn sync_isp_inner(state: &Arc<AppState>, reason: &str, force_telemetry: bool) -> bool {
    let active = resolve_active_cluster(&state.cfg.client);
    {
        let mut g = state.guard.inner.lock();
        g.active_cluster = Some(active.clone());
    }

    let (cluster, profile_uid, profile_url, profile_path) = match active {
        ActiveClusterResolution::ExternalProfile { profile_name, .. } => {
            state.log.info(
                "net_guard",
                format!(
                    "ISP sync skipped ({}): active Clash profile is external ({})",
                    reason, profile_name
                ),
            );
            let mut g = state.guard.inner.lock();
            g.last_isp.clear();
            g.last_relay_mode.clear();
            g.last_slots.clear();
            g.last_sync_at.clear();
            return false;
        }
        ActiveClusterResolution::Matched {
            cluster,
            profile_uid,
            profile_url,
            profile_path,
            ..
        } => (cluster, Some(profile_uid), profile_url, profile_path),
        ActiveClusterResolution::UnavailableFallback(Some(cluster)) => {
            (cluster, None, String::new(), None)
        }
        ActiveClusterResolution::UnavailableFallback(None) => {
            state.log.info(
                "net_guard",
                format!("ISP sync skipped ({}): no cluster configured", reason),
            );
            return false;
        }
    };

    let cluster_id = cluster.id.clone();
    let legacy_id = legacy_cluster_id(&state.cfg.client);
    let mut sub_url = cluster.sub_url_cf.trim().to_string();
    if sub_url.is_empty() {
        sub_url = cluster.sub_url_direct.trim().to_string();
    }
    if sub_url.is_empty() {
        sub_url = profile_url.trim().to_string();
    }
    if sub_url.is_empty() {
        state.log.info(
            "net_guard",
            format!(
                "ISP sync skipped ({}): subscription URL not configured for cluster {}",
                reason, cluster.base_domain
            ),
        );
        return false;
    }

    let mut candidates = vec![sub_url.clone()];
    let direct_alt = cluster.sub_url_direct.trim().to_string();
    if !direct_alt.is_empty() && direct_alt != sub_url {
        candidates.push(direct_alt);
    }

    let phys_iface = state.guard.active_physical_iface();
    let isp_state_pre = load_isp_state();
    let entry_pre = read_cluster_isp_entry(&isp_state_pre, &cluster_id, &legacy_id);
    let isp_hint = entry_pre
        .get("last_isp")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();

    let mut telemetry_reported = false;
    if force_telemetry && isp_hint != "default" {
        if probe_and_report_cf_telemetry(state, &cluster, &isp_hint, &sub_url).await {
            telemetry_reported = true;
            let mut st_pre = load_isp_state();
            let mut entry = read_cluster_isp_entry(&st_pre, &cluster_id, &legacy_id);
            if let Some(obj) = entry.as_object_mut() {
                if !obj
                    .get("last_telemetry_ts_by_isp")
                    .map(|v| v.is_object())
                    .unwrap_or(false)
                {
                    obj.insert("last_telemetry_ts_by_isp".to_string(), json!({}));
                }
                if let Some(tm) = obj
                    .get_mut("last_telemetry_ts_by_isp")
                    .and_then(|v| v.as_object_mut())
                {
                    tm.insert(isp_hint.clone(), json!(unix_now_secs()));
                }
            }
            write_cluster_isp_entry(&mut st_pre, &cluster_id, &legacy_id, entry);
            save_isp_state(&st_pre);
        }
    }

    let mut fetched: Option<(String, String)> = None;
    for cand in &candidates {
        match curl_direct_http(
            "GET",
            cand,
            &[("User-Agent", "ClashVerge/Kuroshio-NetGuard")],
            None,
            10,
            phys_iface.as_deref(),
        )
        .await
        {
            Ok((200, hdrs, body)) => {
                let isp = hdrs
                    .get("x-kuroshio-isp")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "default".to_string());
                fetched = Some((isp, String::from_utf8_lossy(&body).into_owned()));
                break;
            }
            Ok((st, _, _)) => {
                state.log.warn(
                    "net_guard",
                    format!("ISP subscription fetch failed ({}): HTTP {}", reason, st),
                );
            }
            Err(e) => {
                state.log.warn(
                    "net_guard",
                    format!("ISP subscription fetch failed ({}): {}", reason, e),
                );
            }
        }
    }
    let Some((mut detected_isp, mut sub_txt)) = fetched else {
        return false;
    };

    if force_telemetry && !telemetry_reported {
        if probe_and_report_cf_telemetry(state, &cluster, &detected_isp, &sub_url).await {
            telemetry_reported = true;
            let mut st_pre = load_isp_state();
            let mut entry = read_cluster_isp_entry(&st_pre, &cluster_id, &legacy_id);
            if let Some(obj) = entry.as_object_mut() {
                if !obj
                    .get("last_telemetry_ts_by_isp")
                    .map(|v| v.is_object())
                    .unwrap_or(false)
                {
                    obj.insert("last_telemetry_ts_by_isp".to_string(), json!({}));
                }
                if let Some(tm) = obj
                    .get_mut("last_telemetry_ts_by_isp")
                    .and_then(|v| v.as_object_mut())
                {
                    tm.insert(detected_isp.clone(), json!(unix_now_secs()));
                }
            }
            write_cluster_isp_entry(&mut st_pre, &cluster_id, &legacy_id, entry);
            save_isp_state(&st_pre);

            for cand in &candidates {
                if let Ok((200, hdrs, body)) = curl_direct_http(
                    "GET",
                    cand,
                    &[("User-Agent", "ClashVerge/Kuroshio-NetGuard")],
                    None,
                    10,
                    phys_iface.as_deref(),
                )
                .await
                {
                    let fresh_txt = String::from_utf8_lossy(&body).into_owned();
                    if fresh_txt.contains("proxies:") && fresh_txt.contains("proxy-groups:") {
                        detected_isp = hdrs
                            .get("x-kuroshio-isp")
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(detected_isp);
                        sub_txt = fresh_txt;
                        break;
                    }
                }
            }
        }
    }

    if !sub_txt.contains("proxies:") || !sub_txt.contains("proxy-groups:") {
        state.log.warn(
            "net_guard",
            format!("ISP subscription fetch returned invalid YAML ({})", reason),
        );
        return false;
    }

    let new_slots = extract_cf_slots(&sub_txt);
    let new_mode = extract_relay_mode(&sub_txt);
    let new_digest = normalized_sub_digest(&sub_txt);

    let mut isp_root = load_isp_state();
    let mut cluster_state = read_cluster_isp_entry(&isp_root, &cluster_id, &legacy_id);
    let prev_isp = cluster_state
        .get("last_isp")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let prev_digest = cluster_state
        .get("last_sub_digest")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let mut cur_slots = Vec::new();
    let mut cur_mode = "unknown".to_string();
    let mut missing_local_injections = false;
    if let Ok(cur_rt) = fs::read_to_string(active_client_paths().runtime_yaml) {
        cur_slots = extract_cf_slots(&cur_rt);
        cur_mode = extract_relay_mode(&cur_rt);
        let hedge_port = state.cfg.client.hedged_escape_port;
        missing_local_injections = !cur_rt.contains("  learned-bulk:")
            || (hedge_port > 0
                && cur_rt.contains("name: \"🛡️ AI 异构逃生专组\"")
                && !cur_rt.contains("kuroshio-ai-hedge"));
    }

    let cur_digest = if !prev_digest.is_empty() {
        prev_digest.clone()
    } else if let Some(ref pp) = profile_path {
        fs::read_to_string(pp)
            .map(|p| normalized_sub_digest(&p))
            .unwrap_or_default()
    } else {
        String::new()
    };

    let isp_changed = !detected_isp.is_empty() && detected_isp != prev_isp;
    let slots_changed = new_slots.iter().any(|s| !s.is_empty()) && new_slots != cur_slots;
    let mode_changed = new_mode != "unknown" && new_mode != cur_mode;
    let content_changed = !new_digest.is_empty() && (new_digest != cur_digest || missing_local_injections);

    state.log.info(
        "net_guard",
        format!(
            "ISP check ({}, cluster={}): isp={} (prev={}), relay_mode={} (prev={}), content_changed={} (missing_inject={})",
            reason,
            cluster.base_domain,
            detected_isp,
            if prev_isp.is_empty() { "none" } else { &prev_isp },
            new_mode,
            cur_mode,
            content_changed,
            missing_local_injections,
        ),
    );

    let should_reload = slots_changed
        || isp_changed
        || mode_changed
        || content_changed
        || matches!(
            reason,
            "manual-cli" | "heal-hedge-listener" | "app-action-sync" | "profile-switch"
        );
    let mut reload_ok = true;
    if should_reload {
        if let Some(ref expected_uid) = profile_uid {
            let cur_uid = read_current_profile_uid();
            if cur_uid.as_deref() != Some(expected_uid.as_str()) {
                state.log.warn(
                    "net_guard",
                    format!(
                        "ISP sync aborted before merge ({}): active Clash profile changed ({} -> {})",
                        reason,
                        expected_uid,
                        cur_uid.as_deref().unwrap_or("none")
                    ),
                );
                return false;
            }
        }
        let desired_tun = state.guard.inner.lock().tun_desired;
        let all_base_domains = state.cfg.client.all_base_domains();
        reload_ok = merge_and_reload_subscription(
            &sub_txt,
            profile_path.as_deref(),
            profile_uid.as_deref(),
            state.cfg.smart_port,
            state.cfg.client.hedged_escape_port,
            desired_tun,
            &cluster.landing_host,
            &all_base_domains,
            &state.cfg.client.extra_no_proxy,
            &state.log,
        )
        .await;
        if reload_ok {
            state.smart.invalidate_subscription_rules();
            state.smart.refresh_subscription_rules().await;
            if mode_changed && cur_mode != "unknown" {
                close_stale_relay_connections(&state.log).await;
            }
        }
    }

    let last_tele_ts = cluster_state
        .get("last_telemetry_ts_by_isp")
        .and_then(|m| m.get(&detected_isp))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let now_ts = unix_now_secs();
    let should_probe = force_telemetry
        || (matches!(detected_isp.as_str(), "ct" | "cmcc" | "cu" | "default")
            && (isp_changed || (now_ts - last_tele_ts >= TELEMETRY_INTERVAL_SEC)));

    if let Some(ref expected_uid) = profile_uid {
        let cur_uid = read_current_profile_uid();
        if cur_uid.as_deref() != Some(expected_uid.as_str()) {
            state.log.warn(
                "net_guard",
                format!(
                    "ISP sync skipped final state update ({}): active Clash profile changed ({} -> {})",
                    reason,
                    expected_uid,
                    cur_uid.as_deref().unwrap_or("none")
                ),
            );
            return false;
        }
    }

    if let Some(obj) = cluster_state.as_object_mut() {
        obj.insert("last_isp".to_string(), Value::String(detected_isp.clone()));
        obj.insert(
            "last_relay_mode".to_string(),
            Value::String(new_mode.clone()),
        );
        obj.insert(
            "last_slots".to_string(),
            Value::Array(new_slots.iter().cloned().map(Value::String).collect()),
        );
        if !new_digest.is_empty() && (!should_reload || reload_ok) {
            obj.insert("last_sub_digest".to_string(), Value::String(new_digest));
        }
        if !obj
            .get("last_telemetry_ts_by_isp")
            .map(|v| v.is_object())
            .unwrap_or(false)
        {
            obj.insert("last_telemetry_ts_by_isp".to_string(), json!({}));
        }
    }
    write_cluster_isp_entry(&mut isp_root, &cluster_id, &legacy_id, cluster_state.clone());
    save_isp_state(&isp_root);

    {
        let mut g = state.guard.inner.lock();
        g.last_isp = detected_isp.clone();
        g.last_relay_mode = new_mode.clone();
        g.last_slots = new_slots;
        g.last_sync_at = Local::now().format("%H:%M:%S").to_string();
    }

    if should_probe && !force_telemetry && !telemetry_reported {
        if let Some(ref expected_uid) = profile_uid {
            if read_current_profile_uid().as_deref() != Some(expected_uid.as_str()) {
                return false;
            }
        }
        if probe_and_report_cf_telemetry(state, &cluster, &detected_isp, &sub_url).await {
            if let Some(tm) = cluster_state
                .get_mut("last_telemetry_ts_by_isp")
                .and_then(|v| v.as_object_mut())
            {
                tm.insert(detected_isp, json!(unix_now_secs()));
            }
            write_cluster_isp_entry(&mut isp_root, &cluster_id, &legacy_id, cluster_state);
            save_isp_state(&isp_root);
        }
    }
    true
}

pub async fn ensure_tun_mode_aligned(state: &Arc<AppState>) {
    if state.cfg.no_gui_env {
        return;
    }
    let desired = state.guard.inner.lock().tun_desired;
    if !desired {
        return;
    }
    let (st, body) = mihomo_request("GET", "/configs", None, 2.5).await;
    if st != 200 {
        return;
    }
    let cur_tun = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v.get("tun").and_then(|t| t.get("enable")).and_then(|b| b.as_bool()))
        .unwrap_or(false);
    if !cur_tun {
        state.log.info(
            "net_guard",
            "Watchdog detected tun.enable=false while tun_desired=true; restoring Hybrid TUN",
        );
        let _ = set_tun_mode(state, true).await;
    }
}

async fn ensure_hedge_listener_alive(state: &Arc<AppState>) {
    if state
        .guard
        .active_cluster_snapshot(&state.cfg.client)
        .is_external()
    {
        return;
    }
    let port = state.cfg.client.hedged_escape_port;
    if port == 0 || is_tcp_port_open("127.0.0.1", port, 200).await {
        return;
    }
    let q = urlencoding::encode("🛡️ AI 异构逃生专组");
    let (st, _) = mihomo_request("GET", &format!("/proxies/{}", q), None, 3.0).await;
    if st == 200 {
        state.log.info(
            "net_guard",
            format!(
                "Detected missing 127.0.0.1:{} hedge listener; triggering subscription self-heal",
                port
            ),
        );
        let _ = sync_isp_subscription_and_telemetry(state, "heal-hedge-listener", false).await;
    }
}

pub async fn run(state: Arc<AppState>) {
    state
        .guard
        .accel_port
        .store(state.cfg.accel_port, Ordering::Relaxed);
    export_gui_proxy_env(&state).await;

    let mut last_state = query_network_state().await;
    state.guard.inner.lock().last_net = last_state.clone();

    let desired_tun = load_persisted_tun_mode().unwrap_or(state.cfg.client.tun_enable);
    let initial_cluster = resolve_active_cluster(&state.cfg.client);
    let mut initial_isp_state = load_isp_state();
    let legacy_id = legacy_cluster_id(&state.cfg.client);
    if migrate_legacy_isp_state(&mut initial_isp_state, &legacy_id) && !state.cfg.no_gui_env {
        save_isp_state(&initial_isp_state);
    }
    {
        let mut g = state.guard.inner.lock();
        g.tun_desired = desired_tun;
        apply_cluster_state_to_inner(&mut g, &initial_cluster, &initial_isp_state, &legacy_id, true);
        g.active_cluster = Some(initial_cluster.clone());
    }
    match &initial_cluster {
        ActiveClusterResolution::Matched {
            cluster,
            profile_name,
            ..
        } => {
            state.log.info(
                "net_guard",
                format!(
                    "Active Clash profile matched cluster {} ({}, profile={})",
                    cluster.label, cluster.base_domain, profile_name
                ),
            );
        }
        ActiveClusterResolution::ExternalProfile { profile_name, .. } => {
            state.log.info(
                "net_guard",
                format!(
                    "Active Clash profile is external ({}); Kuroshio ISP sync & AI learning paused",
                    profile_name
                ),
            );
        }
        ActiveClusterResolution::UnavailableFallback(opt) => {
            if let Some(c) = opt {
                state.log.info(
                    "net_guard",
                    format!(
                        "Clash profiles.yaml unavailable; fallback cluster {} ({})",
                        c.label, c.base_domain
                    ),
                );
            }
        }
    }

    if state.cfg.no_gui_env {
        state.log.info(
            "net_guard",
            "started in isolated --no-gui-env mode (skipping launchctl/ISP sync/watchdog)",
        );
        let mut rx = state.shutdown_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        state.log.info("net_guard", "stopped");
        return;
    }

    state.log.info(
        "net_guard",
        format!(
            "started (hybrid event-driven mode, tun_desired={})",
            desired_tun
        ),
    );

    if desired_tun {
        let (st, body) = mihomo_request("GET", "/configs", None, 2.5).await;
        let cur_tun = if st == 200 {
            serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("tun").and_then(|t| t.get("enable")).and_then(|b| b.as_bool()))
                .unwrap_or(false)
        } else {
            false
        };
        if !cur_tun {
            let _ = set_tun_mode(&state, true).await;
        }
    }

    // 5s startup ISP sync
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut rx = st.shutdown_rx.clone();
            tokio::select! {
                _ = rx.changed() => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    if !st.is_shutting_down() {
                        let _ = sync_isp_subscription_and_telemetry(&st, "startup", false).await;
                    }
                }
            }
        });
    }

    // 60s watchdog + 15m periodic ISP sync
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut rx = st.shutdown_rx.clone();
            let mut last_isp_sync = Instant::now();
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        ensure_macos_system_proxy(&st).await;
                        ensure_tun_mode_aligned(&st).await;
                        ensure_hedge_listener_alive(&st).await;
                        ensure_gemini_app_zero_tun_prefs(&st.log);
                        if last_isp_sync.elapsed() >= PERIODIC_ISP_SYNC_SEC {
                            last_isp_sync = Instant::now();
                            let _ = trigger_isp_sync_async(Arc::clone(&st), "periodic-15m", false);
                        }
                    }
                }
            }
        });
    }

    // 2s lightweight Clash Verge / Clash Party profile index watcher (auto-follows active cluster)
    {
        let st = Arc::clone(&state);
        let init_key = initial_cluster.cache_key();
        tokio::spawn(async move {
            let mut rx = st.shutdown_rx.clone();
            let mut last_fp = profiles_yaml_fingerprint();
            let mut last_key = init_key;
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        let cur_fp = profiles_yaml_fingerprint();
                        if cur_fp == last_fp {
                            continue;
                        }
                        last_fp = cur_fp;
                        let next = resolve_active_cluster(&st.cfg.client);
                        let next_key = next.cache_key();
                        if next_key == last_key {
                            st.guard.inner.lock().active_cluster = Some(next);
                            continue;
                        }
                        let isp_root = load_isp_state();
                        let legacy_id = legacy_cluster_id(&st.cfg.client);
                        {
                            let mut g = st.guard.inner.lock();
                            apply_cluster_state_to_inner(&mut g, &next, &isp_root, &legacy_id, false);
                            g.active_cluster = Some(next.clone());
                        }
                        last_key = next_key.clone();
                        st.smart.invalidate_subscription_rules();
                        let st_rules = Arc::clone(&st);
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(600)).await;
                            st_rules.smart.refresh_subscription_rules().await;
                        });
                        match next {
                            ActiveClusterResolution::Matched {
                                cluster,
                                profile_name,
                                ..
                            } => {
                                st.log.info(
                                    "net_guard",
                                    format!(
                                        "Active Clash profile switched to cluster {} ({}, profile={}); scheduling sync",
                                        cluster.label, cluster.base_domain, profile_name
                                    ),
                                );
                                let st_sync = Arc::clone(&st);
                                let expected_key = next_key;
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_millis(1500)).await;
                                    if st_sync.is_shutting_down() {
                                        return;
                                    }
                                    let still_same = st_sync
                                        .guard
                                        .inner
                                        .lock()
                                        .active_cluster
                                        .as_ref()
                                        .map(|r| r.cache_key() == expected_key)
                                        .unwrap_or(false);
                                    if still_same {
                                        let _ = trigger_isp_sync_async(
                                            st_sync,
                                            "profile-switch",
                                            false,
                                        );
                                    }
                                });
                            }
                            ActiveClusterResolution::ExternalProfile { profile_name, .. } => {
                                st.log.info(
                                    "net_guard",
                                    format!(
                                        "Active Clash profile switched to external ({}); pausing Kuroshio ISP sync & AI learning",
                                        profile_name
                                    ),
                                );
                            }
                            ActiveClusterResolution::UnavailableFallback(opt) => {
                                if let Some(c) = opt {
                                    st.log.info(
                                        "net_guard",
                                        format!(
                                            "Active Clash profile unavailable; fallback cluster {} ({})",
                                            c.label, c.base_domain
                                        ),
                                    );
                                } else {
                                    st.log.info(
                                        "net_guard",
                                        "Active Clash profile unavailable; no fallback cluster",
                                    );
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    // 5s non-destructive bulk-download host auto-learner (skipped in --no-gui-env mode)
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut rx = st.shutdown_rx.clone();
            let mut ticker = tokio::time::interval(BULK_POLL_INTERVAL_SEC);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        monitor_and_learn_bulk_downloads(&st).await;
                    }
                }
            }
        });
    }

    // 2s Kuroshio Hub strict region-zone联动（切日/美联动 AI 与零中转视频，切香港不断 AI）
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut rx = st.shutdown_rx.clone();
            let mut last_main_now = load_persisted_region_main_now();
            let mut ticker = tokio::time::interval(REGION_SYNC_POLL_INTERVAL_SEC);
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        poll_and_sync_hub_region_groups(&st.log, &mut last_main_now).await;
                    }
                }
            }
        });
    }

    // Event-driven scutil watcher loop
    let mut rx = state.shutdown_rx.clone();
    while !*rx.borrow() {
        let child_res = Command::new("/usr/sbin/scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn();
        let Ok(mut child) = child_res else {
            state
                .log
                .warn("net_guard", "Failed to spawn scutil watcher; retrying in 2s");
            tokio::select! {
                _ = rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin
                .write_all(b"n.add State:/Network/Global/IPv4\nn.add State:/Network/Global/IPv6\nn.watch\n")
                .await;
            let _ = stdin.flush().await;
        }
        if let Some(stdout) = child.stdout.take() {
            let mut lines = BufReader::new(stdout).lines();
            loop {
                let next_line = tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            let _ = child.kill().await;
                            return;
                        }
                        continue;
                    }
                    _ = state.flush_notify.notified() => {
                        let cur = query_network_state().await;
                        if !cur.iface.is_empty() {
                            last_state = cur.clone();
                            heal_after_switch(&state, "notify-flush", cur).await;
                        }
                        continue;
                    }
                    ln = lines.next_line() => ln,
                };
                match next_line {
                    Ok(Some(line)) => {
                        if !line.contains("changedKey") && !line.contains("State:/Network/Global/") {
                            continue;
                        }
                        let deadline = tokio::time::Instant::now() + Duration::from_millis(450);
                        loop {
                            tokio::select! {
                                _ = rx.changed() => {
                                    if *rx.borrow() {
                                        let _ = child.kill().await;
                                        return;
                                    }
                                }
                                _ = tokio::time::sleep_until(deadline) => break,
                                res = lines.next_line() => {
                                    if matches!(res, Ok(None) | Err(_)) { break; }
                                }
                            }
                        }
                        let cur = query_network_state().await;
                        if cur.iface.is_empty() {
                            if last_state.key() != ("", "", "") {
                                last_state = cur.clone();
                                state.guard.inner.lock().last_net = cur;
                            }
                            continue;
                        }
                        if cur.key() != last_state.key() {
                            let reason = format!(
                                "{}({}) -> {}({})",
                                if last_state.service_name.is_empty() { "down" } else { &last_state.service_name },
                                if last_state.iface.is_empty() { "-" } else { &last_state.iface },
                                cur.service_name,
                                cur.iface
                            );
                            last_state = cur.clone();
                            heal_after_switch(&state, &reason, cur).await;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
        let _ = child.kill().await;
        if !*rx.borrow() {
            tokio::select! {
                _ = rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    }
    state.log.info("net_guard", "stopped");
}

#[cfg(test)]
mod tests {
    use super::{
        parse_clash_verge_active_profile, prune_bulk_domains, read_cluster_isp_entry,
        replace_or_insert_tun_block, resolve_active_cluster_from_yaml,
        sanitize_tun_direct_bypass_domains, should_skip_bulk_host, write_cluster_isp_entry,
        ActiveClusterResolution,
    };
    use crate::{ClientConfigFile, ClusterProfileConfig};
    use serde_json::json;
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn bulk_skip_protects_github_play_and_apple_cdns() {
        let base_domains = vec![
            "example.com".to_string(),
            "example.org".to_string(),
        ];
        for host in [
            "release-assets.githubusercontent.com",
            "rr2---sn-oguelnsl.xn--ngstr-lra8j.com",
            "edgedl.me.gvt1.com",
            "is1-ssl.mzstatic.com",
            "updates.cdn-apple.com",
            "rt.turns.goog",
            "daily-cloudcode-pa.googleapis.com",
            "edge.example.com",
            "lax.example.org",
            "example.org",
            "sub.example.org",
            "challenges.cloudflare.com",
            "api.cloudflare.com",
            "panstar.ai",
            "api.panstar.ai",
            "api.anthropic.com",
            "claude.ai",
            "claude.com",
            "api.openai.com",
            "chatgpt.com",
            "antigravity.google",
            "openrouter.ai",
            "api.x.ai",
            "api.perplexity.ai",
            "cursor.sh",
            "api2.cursor.com",
        ] {
            assert!(
                should_skip_bulk_host(host, &base_domains),
                "expected skip for {}",
                host
            );
        }
        assert!(!should_skip_bulk_host("downloads.example.net", &base_domains));
    }

    #[test]
    fn prune_bulk_domains_cleans_cluster_cf_ai_and_extra_hosts() {
        let now = 1_800_000_000.0;
        let base_domains = vec!["example.org".to_string()];
        let mut extra_skip = HashSet::new();
        extra_skip.insert("custom-ai.example.net".to_string());

        let mut map = HashMap::new();
        map.insert("example.org".to_string(), now);
        map.insert("challenges.cloudflare.com".to_string(), now);
        map.insert("panstar.ai".to_string(), now);
        map.insert("api.anthropic.com".to_string(), now);
        map.insert("sub.custom-ai.example.net".to_string(), now);
        map.insert("expired.example.net".to_string(), now - 8.0 * 86400.0);
        map.insert("downloads.blackmagicdesign.com".to_string(), now);

        let pruned = prune_bulk_domains(&mut map, &base_domains, &extra_skip, now);
        assert!(pruned);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("downloads.blackmagicdesign.com"));
    }

    #[test]
    fn replace_or_insert_tun_block_avoids_duplicate_keys() {
        let no_tun = "mixed-port: 7897\nmode: rule\n";
        let with_on = replace_or_insert_tun_block(no_tun, true);
        assert_eq!(with_on.matches("\ntun:").count() + usize::from(with_on.starts_with("tun:")), 1);
        assert!(with_on.contains("  enable: true\n"));
        assert!(with_on.contains("  stack: mixed\n"));
        assert!(with_on.contains("  endpoint-independent-nat: true\n"));
        assert!(with_on.contains("    - 10.0.0.0/8\n"));

        let simple_off = "tun:\n  enable: false\nmixed-port: 7897\n";
        let switched_on = replace_or_insert_tun_block(simple_off, true);
        assert_eq!(switched_on.matches("tun:").count(), 1);
        assert!(switched_on.contains("  enable: true\n"));
        assert!(switched_on.contains("mixed-port: 7897\n"));

        let multi_on = "mixed-port: 7897\ntun:\n  enable: true\n  stack: gvisor\n  route-exclude-address:\n    - 10.0.0.0/8\n    - 198.51.100.10/32\n    - 2001:db8::10/128\nproxies:\n  - { name: cf1, type: vless, server: 172.64.229.88, port: 443 }\n  - { name: relay1, type: vless, server: 198.51.100.10, port: 443 }\nproxy-groups:\n  - name: auto\nmode: rule\n";
        let switched_off = replace_or_insert_tun_block(multi_on, false);
        assert_eq!(switched_off.matches("\ntun:").count(), 1);
        assert!(switched_off.contains("  enable: false\n"));
        assert!(switched_off.contains("  stack: mixed\n"));
        assert!(switched_off.contains("    - 198.51.100.10/32\n"));
        assert!(switched_off.contains("    - 2001:db8::10/128\n"));
        assert!(switched_off.contains("    - 172.64.229.88/32\nproxies:\n"), "got:\n{}", switched_off);
        assert_eq!(switched_off.matches("    - 198.51.100.10/32").count(), 1);
        assert!(switched_off.contains("mode: rule\n"));
    }

    #[test]
    fn sanitize_tun_direct_bypass_domains_cleans_only_public_skip_and_fake_ip() {
        let sample = "\
sniffer:
  enable: true
  skip-domain:
    - \"Mijia Cloud\"
    - \"+.push.apple.com\"
    - \"+.example.org\"
    - \"+.corp.example.cn\"
    - \"+.intranet\"
    - \"+.portal.example.com\"
    - \"+.git.example.net\"

dns:
  enable: true
  nameserver-policy:
    \"+.portal.example.com\":
      - https://dns.alidns.com/dns-query
  fake-ip-filter:
    - \"+.lan\"
    - \"+.local\"
    - \"+.example.org\"
    - \"+.corp.example.cn\"
    - \"+.intranet\"
    - \"+.portal.example.com\"
    - \"*.git.example.net\"
    - \"+.turns.goog\"

rules:
  - DOMAIN-SUFFIX,portal.example.com,DIRECT
  - DOMAIN-SUFFIX,corp.example.cn,DIRECT
  - DOMAIN-SUFFIX,git.example.net,DIRECT
";
        let extra = vec![
            ".corp.example.cn".to_string(),
            ".intranet".to_string(),
            ".portal.example.com".to_string(),
            ".git.example.net".to_string(),
            ".example.org".to_string(),
            ".internal.local".to_string(),
        ];
        let base_domains = vec!["example.org".to_string(), "example.net".to_string()];
        let cleaned = sanitize_tun_direct_bypass_domains(sample, &base_domains, &extra);
        let skip_start = cleaned.find("  skip-domain:\n").unwrap();
        let dns_start = cleaned.find("\ndns:\n").unwrap();
        let skip_blk = &cleaned[skip_start..dns_start];
        assert!(skip_blk.contains("\"Mijia Cloud\""));
        assert!(skip_blk.contains("\"+.push.apple.com\""));
        assert!(skip_blk.contains("\"+.example.org\""));
        assert!(!skip_blk.contains("portal.example.com"));
        assert!(!skip_blk.contains("corp.example.cn"));
        assert!(skip_blk.contains("\"+.git.example.net\""));
        assert!(skip_blk.contains("\"+.intranet\""));

        let fip_start = cleaned.find("  fake-ip-filter:\n").unwrap();
        let rules_start = cleaned.find("\nrules:\n").unwrap();
        let fip_blk = &cleaned[fip_start..rules_start];
        assert!(fip_blk.contains("\"+.lan\""));
        assert!(fip_blk.contains("\"+.local\""));
        assert!(fip_blk.contains("\"+.example.org\""));
        assert!(fip_blk.contains("\"+.intranet\""));
        assert!(fip_blk.contains("\"+.turns.goog\""));
        assert!(!fip_blk.contains("portal.example.com"));
        assert!(!fip_blk.contains("corp.example.cn"));
        assert!(fip_blk.contains("\"*.git.example.net\""));

        assert!(cleaned.contains("\"+.portal.example.com\":\n      - https://dns.alidns.com/dns-query"));
        assert!(cleaned.contains("  - DOMAIN-SUFFIX,portal.example.com,DIRECT"));
        assert!(cleaned.contains("  - DOMAIN-SUFFIX,corp.example.cn,DIRECT"));
        assert!(cleaned.contains("  - DOMAIN-SUFFIX,git.example.net,DIRECT"));
    }

    #[test]
    fn normalized_sub_digest_differs_from_injected_runtime_and_stays_stable_for_raw() {
        let raw_sub = "# Kuroshio-Relay-Mode: normal\nproxies:\n  - name: test\n    type: vless\n    server: 198.51.100.10\nrules:\n  - MATCH,DIRECT\n";
        let raw_sub_comment = "# Kuroshio-Relay-Mode: normal\n# comment changed\nproxies:\n  - name: test\n    type: vless\n    server: 198.51.100.10\nrules:\n  - MATCH,DIRECT\n";
        let merged_rt = "proxies:\n  - name: test\n    type: vless\n    server: 198.51.100.10\nrule-providers:\n  learned-bulk:\n    type: http\nrules:\n  - RULE-SET,learned-bulk,DIRECT\n  - MATCH,DIRECT\n";
        assert_eq!(super::normalized_sub_digest(raw_sub), super::normalized_sub_digest(raw_sub_comment));
        assert_ne!(super::normalized_sub_digest(raw_sub), super::normalized_sub_digest(merged_rt));
    }

    #[test]
    fn parse_clash_verge_active_profile_skips_nested_selected_names() {
        let yaml = "\
current: 'R_CUR'
items:
- uid: R_OTHER
  type: remote
  name: other.yaml
  file: R_OTHER.yaml
  url: https://other.example.net/sub/aaa/clash.yaml
- uid: R_CUR
  type: remote
  name: Kuroshio-LAX.yaml
  file: R_CUR.yaml
  url: https://edge.example.org/sub/demo123/clash.yaml?flag=1
  selected:
  - name: 🚀 节点选择
    now: US-1
  - name: 🤖 AI 服务
    now: US-2
";
        let active = parse_clash_verge_active_profile(yaml).expect("should parse current");
        assert_eq!(active.uid, "R_CUR");
        assert_eq!(active.name, "Kuroshio-LAX.yaml");
        assert_eq!(active.file, "R_CUR.yaml");
        assert_eq!(
            active.url,
            "https://edge.example.org/sub/demo123/clash.yaml?flag=1"
        );
        assert!(parse_clash_verge_active_profile("current: null\nitems: []\n").is_none());
    }

    #[test]
    fn parse_clash_party_profile_yaml_and_match_local_profile() {
        let party_yaml = "\
current: 'party-prof-1'
items:
  - id: other-prof
    name: Other
    type: remote
    url: https://other.example.net/sub.yaml
  - id: party-prof-1
    name: \"Kuroshio Party\"
    type: local
    override:
      - id: ov-nested
        name: NestedOverride
";
        let active = parse_clash_verge_active_profile(party_yaml).expect("should parse party id");
        assert_eq!(active.uid, "party-prof-1");
        assert_eq!(active.name, "Kuroshio Party");
        assert!(active.url.is_empty());

        let base = std::env::temp_dir().join(format!("kuroshio-party-prof-{}", std::process::id()));
        let prof_dir = base.join("profiles");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&prof_dir).unwrap();
        fs::write(
            prof_dir.join("party-prof-1.yaml"),
            "proxies:\n  - name: jp\n    type: vless\n    server: node.example.com\n    port: 443\n",
        )
        .unwrap();

        let client = ClientConfigFile {
            base_domain: "example.com".to_string(),
            cluster_label: "JP Cluster".to_string(),
            edge_host: "edge.example.com".to_string(),
            landing_host: "node.example.com".to_string(),
            ..Default::default()
        };
        let res = resolve_active_cluster_from_yaml(&client, Some(party_yaml), Some(&prof_dir));
        match res {
            ActiveClusterResolution::Matched { cluster, profile_uid, profile_name, .. } => {
                assert_eq!(cluster.base_domain, "example.com");
                assert_eq!(profile_uid, "party-prof-1");
                assert_eq!(profile_name, "Kuroshio Party");
            }
            _ => panic!("expected Matched for Clash Party local profile"),
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_active_cluster_handles_remote_external_local_and_fallback() {
        let client = ClientConfigFile {
            base_domain: "example.com".to_string(),
            cluster_label: "JP Cluster".to_string(),
            edge_host: "edge.example.com".to_string(),
            landing_host: "jp.example.com".to_string(),
            sub_url_cf: "https://edge.example.com/sub/jp-tok/clash.yaml".to_string(),
            clusters: vec![ClusterProfileConfig {
                label: "US Cluster".to_string(),
                base_domain: "example.org".to_string(),
                edge_host: "edge.example.org".to_string(),
                landing_host: "us.example.org".to_string(),
                sub_url_cf: "https://edge.example.org/sub/us-tok/clash.yaml".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };

        // 1. No profiles.yaml -> UnavailableFallback
        match resolve_active_cluster_from_yaml(&client, None, None) {
            ActiveClusterResolution::UnavailableFallback(Some(c)) => {
                assert_eq!(c.base_domain, "example.com");
            }
            other => panic!("expected fallback, got {:?}", other),
        }

        // 2. Remote matched second cluster (query stripped)
        let remote_us = "\
current: R_US
items:
- uid: R_US
  type: remote
  name: us.yaml
  file: R_US.yaml
  url: https://edge.example.org/sub/us-tok/clash.yaml?foo=bar
";
        match resolve_active_cluster_from_yaml(&client, Some(remote_us), None) {
            ActiveClusterResolution::Matched { cluster, profile_name, .. } => {
                assert_eq!(cluster.base_domain, "example.org");
                assert_eq!(cluster.label, "US Cluster");
                assert_eq!(profile_name, "us.yaml");
            }
            other => panic!("expected matched US, got {:?}", other),
        }

        // 3. Third-party remote subscription -> ExternalProfile
        let remote_ext = "\
current: R_EXT
items:
- uid: R_EXT
  type: remote
  name: third-party.yaml
  file: R_EXT.yaml
  url: https://provider.example.net/api/v1/subscribe?token=demo
";
        match resolve_active_cluster_from_yaml(&client, Some(remote_ext), None) {
            ActiveClusterResolution::ExternalProfile { profile_name, .. } => {
                assert_eq!(profile_name, "third-party.yaml");
            }
            other => panic!("expected external, got {:?}", other),
        }

        // 4. Local profile matched by file fingerprint
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!("kuroshio-prof-test-{}", nanos));
        fs::create_dir_all(&tmp_dir).unwrap();
        fs::write(
            tmp_dir.join("L_JP.yaml"),
            "rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n",
        )
        .unwrap();
        fs::write(tmp_dir.join("L_EXT.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();

        let local_jp = "\
current: L_JP
items:
- uid: L_JP
  type: local
  name: local-jp.yaml
  file: L_JP.yaml
";
        match resolve_active_cluster_from_yaml(&client, Some(local_jp), Some(&tmp_dir)) {
            ActiveClusterResolution::Matched { cluster, profile_path, .. } => {
                assert_eq!(cluster.base_domain, "example.com");
                assert!(profile_path.is_some());
            }
            other => panic!("expected matched local JP, got {:?}", other),
        }

        let local_ext = "\
current: L_EXT
items:
- uid: L_EXT
  type: local
  name: local-other.yaml
  file: L_EXT.yaml
";
        match resolve_active_cluster_from_yaml(&client, Some(local_ext), Some(&tmp_dir)) {
            ActiveClusterResolution::ExternalProfile { profile_name, .. } => {
                assert_eq!(profile_name, "local-other.yaml");
            }
            other => panic!("expected external local, got {:?}", other),
        }
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn isp_state_is_isolated_per_cluster_with_legacy_fallback() {
        let mut legacy = json!({
            "last_isp": "ct",
            "last_relay_mode": "normal",
            "last_slots": ["172.64.229.1"],
            "last_sub_digest": "deadbeef",
            "last_telemetry_ts_by_isp": {"ct": 1700000000.0}
        });
        // 新集群 example.org 绝不能继承旧单集群 example.com 的顶层状态。
        let read_new = read_cluster_isp_entry(&legacy, "example.org", "example.com");
        assert_eq!(read_new["last_isp"], "");
        assert_eq!(read_new["last_relay_mode"], "unknown");
        assert!(read_new["last_sub_digest"].is_null());
        assert_eq!(read_new["last_telemetry_ts_by_isp"], json!({}));

        // 旧归属集群 example.com 可定向读回旧顶层状态。
        let read_legacy = read_cluster_isp_entry(&legacy, "example.com", "example.com");
        assert_eq!(read_legacy["last_isp"], "ct");
        assert_eq!(read_legacy["last_sub_digest"], "deadbeef");

        // 首次写入新集群 example.org 时，自动把旧顶层迁入 clusters["example.com"] 并彻底清理根对象旧 5 字段。
        write_cluster_isp_entry(
            &mut legacy,
            "example.org",
            "example.com",
            json!({
                "last_isp": "cmcc",
                "last_relay_mode": "solo",
                "last_slots": [],
                "last_sub_digest": "bbbb",
                "last_telemetry_ts_by_isp": {"cmcc": 1700000100.0}
            }),
        );
        for old_key in [
            "last_isp",
            "last_relay_mode",
            "last_slots",
            "last_sub_digest",
            "last_telemetry_ts_by_isp",
        ] {
            assert!(
                legacy.get(old_key).is_none(),
                "expected legacy root key {} to be removed",
                old_key
            );
        }
        assert_eq!(
            read_cluster_isp_entry(&legacy, "example.com", "example.com")["last_isp"],
            "ct"
        );
        assert_eq!(
            read_cluster_isp_entry(&legacy, "example.com", "example.com")["last_sub_digest"],
            "deadbeef"
        );
        assert_eq!(
            read_cluster_isp_entry(&legacy, "example.com", "example.com")["last_telemetry_ts_by_isp"]["ct"],
            1700000000.0
        );
        assert_eq!(
            read_cluster_isp_entry(&legacy, "example.org", "example.com")["last_isp"],
            "cmcc"
        );
        assert!(
            read_cluster_isp_entry(&legacy, "example.org", "example.com")["last_telemetry_ts_by_isp"]
                .get("ct")
                .is_none()
        );
        assert_eq!(
            read_cluster_isp_entry(&legacy, "example.net", "example.com")["last_isp"],
            ""
        );
    }

    #[test]
    fn build_no_proxy_contains_only_local_anti_loop_entries() {
        let mut cfg = ClientConfigFile::default();
        cfg.base_domain = "example.com".to_string();
        cfg.extra_no_proxy = vec!["corp.example.cn".to_string(), ".taobao.com".to_string()];
        let np = super::build_no_proxy(&cfg);
        assert!(np.contains("localhost"));
        assert!(np.contains("127.0.0.1"));
        assert!(np.contains(".local"));
        assert!(!np.contains("example.com"));
        assert!(!np.contains("corp.example.cn"));
        assert!(!np.contains(".qq.com"));
        assert!(!np.contains(".taobao.com"));
    }

    #[test]
    fn curl_direct_cfg_binds_valid_physical_interface_and_rejects_invalid() {
        assert_eq!(super::sanitize_curl_interface(Some("en7")), Some("en7"));
        assert_eq!(super::sanitize_curl_interface(Some("eth0.100")), Some("eth0.100"));
        assert_eq!(super::sanitize_curl_interface(Some("utun6")), None);
        assert_eq!(super::sanitize_curl_interface(Some("lo0")), None);
        assert_eq!(super::sanitize_curl_interface(Some("bridge0")), None);
        assert_eq!(super::sanitize_curl_interface(Some("en0\nurl=http://evil")), None);
        assert_eq!(super::sanitize_curl_interface(Some("en0;id")), None);

        let cfg_bound = super::build_curl_direct_cfg(
            "GET",
            "https://edge.example.invalid/sub/clash.yaml",
            &[("User-Agent", "SyntheticAgent")],
            None,
            10,
            Some("en7"),
        );
        assert!(cfg_bound.contains("interface = \"en7\"\n"));
        assert!(cfg_bound.contains("noproxy = \"*\"\n"));

        let cfg_unbound = super::build_curl_direct_cfg(
            "GET",
            "https://edge.example.invalid/sub/clash.yaml",
            &[],
            None,
            10,
            Some("utun6"),
        );
        assert!(!cfg_unbound.contains("interface = "));
    }

    #[test]
    fn hub_cluster_matches_before_parent_domain_and_resolves_web_url() {
        let mut cfg = ClientConfigFile::default();
        cfg.clusters = vec![
            crate::ClusterProfileConfig {
                id: "jp".to_string(),
                label: "JP Cluster".to_string(),
                base_domain: "example.invalid".to_string(),
                edge_host: "edge.example.invalid".to_string(),
                landing_host: "jp.example.invalid".to_string(),
                console_base_url: "https://edge.example.invalid/console".to_string(),
                sub_url_cf: "https://edge.example.invalid/sub/jp-tok/clash.yaml".to_string(),
                is_hub: false,
                ..Default::default()
            },
            crate::ClusterProfileConfig {
                id: "hub".to_string(),
                label: "Kuroshio Hub".to_string(),
                base_domain: "hub.example.invalid".to_string(),
                edge_host: "hub.example.invalid".to_string(),
                console_base_url: "https://hub.example.invalid/client".to_string(),
                web_console_url: "https://hub.example.invalid/".to_string(),
                sub_url_cf: "https://hub.example.invalid/sub/hub-tok/clash.yaml".to_string(),
                is_hub: true,
                ..Default::default()
            },
        ];
        let profiles_yaml = r#"
current: hub1
items:
  - uid: hub1
    name: Kuroshio Hub
    file: hub1.yaml
    url: https://hub.example.invalid/sub/other-tok/clash.yaml?isp=ct
"#;
        let res = super::resolve_active_cluster_from_yaml(&cfg, Some(profiles_yaml), None);
        match res {
            ActiveClusterResolution::Matched { cluster, .. } => {
                assert!(cluster.is_hub);
                assert_eq!(cluster.id, "hub");
                assert_eq!(cluster.effective_web_console_url(), "https://hub.example.invalid/");
            }
            other => panic!("expected Matched hub, got {:?}", other),
        }

        // Hub 融合订阅头识别与空 landing_host 探测 URL 兜底
        assert_eq!(
            super::extract_relay_mode("# Kuroshio Hub\n# Kuroshio-Relay-Mode: hub\n"),
            "hub"
        );
        assert_eq!(
            super::extract_relay_mode("# Kuroshio Hub\n# Kuroshio-Hub-Mode: merged\n"),
            "hub"
        );
        assert_eq!(
            super::group_probe_url("⚡ 自动最优", "hub", ""),
            super::DEFAULT_PROBE_URL
        );

        // 多集群 CF优选1 保留高优先级集群槽位（不覆盖）
        let multi_yaml = r#"
proxies:
  - name: "[JP] CF优选1 (自动更新·WS)"
    server: "172.64.229.50"
  - name: "[LAX] CF优选1 (自动更新·WS)"
    server: "104.18.12.99"
"#;
        assert_eq!(super::extract_cf_slots(multi_yaml)[0], "172.64.229.50");
    }

    #[test]
    fn hub_region_sync_follows_landing_zones_preserves_hk_and_manual_overrides() {
        use super::{
            plan_hub_region_sync, REGION_AI_GROUP, REGION_HEDGE_GROUP, REGION_MAIN_GROUP,
            REGION_MEDIA_GROUP,
        };
        let mk_hub_map = |main_now: &str, ai_now: &str, hedge_now: &str, media_now: &str| {
            let mut m = serde_json::Map::new();
            m.insert(
                REGION_MAIN_GROUP.to_string(),
                json!({
                    "type": "Selector",
                    "now": main_now,
                    "all": ["🇯🇵 日本专区", "🇭🇰 香港专区", "🇺🇸 美国专区", "DIRECT"]
                }),
            );
            m.insert(
                REGION_AI_GROUP.to_string(),
                json!({
                    "type": "Selector",
                    "now": ai_now,
                    "all": ["🛡️ [JP] AI 零丢包容灾", "🛡️ [LAX] AI 零丢包容灾"]
                }),
            );
            m.insert(
                REGION_HEDGE_GROUP.to_string(),
                json!({
                    "type": "Selector",
                    "now": hedge_now,
                    "all": ["🤖 AI 服务", "🛡️ [JP] AI 异构逃生", "🛡️ [LAX] AI 异构逃生"]
                }),
            );
            m.insert(
                REGION_MEDIA_GROUP.to_string(),
                json!({
                    "type": "Selector",
                    "now": media_now,
                    "all": ["📺 [JP] 视频与大流量", "📺 [LAX] 视频与大流量", "🇭🇰 香港专区", "DIRECT"]
                }),
            );
            m.insert(
                "🇯🇵 日本专区".to_string(),
                json!({
                    "type": "Selector",
                    "all": ["[JP] 自动最优", "🛡️ [JP] AI 零丢包容灾", "📺 [JP] 视频与大流量"]
                }),
            );
            m.insert(
                "🇭🇰 香港专区".to_string(),
                json!({
                    "type": "Selector",
                    "all": ["[HK] 自动最优", "[HK] HK-Reality"]
                }),
            );
            m.insert(
                "🇺🇸 美国专区".to_string(),
                json!({
                    "type": "Selector",
                    "all": ["[LAX] 自动最优", "🛡️ [LAX] AI 零丢包容灾", "📺 [LAX] 视频与大流量"]
                }),
            );
            m
        };

        // 1. 从日本切到美国 -> 同时切 AI、逃生、视频到 LAX
        let map_lax = mk_hub_map(
            "🇺🇸 美国专区",
            "🛡️ [JP] AI 零丢包容灾",
            "🤖 AI 服务",
            "📺 [JP] 视频与大流量",
        );
        let plan_lax = plan_hub_region_sync(&map_lax, Some("🇯🇵 日本专区")).unwrap();
        assert_eq!(plan_lax.next_last_main.as_deref(), Some("🇺🇸 美国专区"));
        assert_eq!(
            plan_lax.switches,
            vec![
                (REGION_AI_GROUP.to_string(), "🛡️ [LAX] AI 零丢包容灾".to_string()),
                (REGION_MEDIA_GROUP.to_string(), "📺 [LAX] 视频与大流量".to_string()),
                (REGION_HEDGE_GROUP.to_string(), "🛡️ [LAX] AI 异构逃生".to_string()),
            ]
        );

        // 2. 切回日本 -> AI、逃生与零中转视频组全切回 JP
        let map_jp = mk_hub_map(
            "🇯🇵 日本专区",
            "🛡️ [LAX] AI 零丢包容灾",
            "🛡️ [LAX] AI 异构逃生",
            "📺 [LAX] 视频与大流量",
        );
        let plan_jp = plan_hub_region_sync(&map_jp, Some("🇺🇸 美国专区")).unwrap();
        assert_eq!(plan_jp.next_last_main.as_deref(), Some("🇯🇵 日本专区"));
        assert_eq!(
            plan_jp.switches,
            vec![
                (REGION_AI_GROUP.to_string(), "🛡️ [JP] AI 零丢包容灾".to_string()),
                (REGION_MEDIA_GROUP.to_string(), "📺 [JP] 视频与大流量".to_string()),
                (REGION_HEDGE_GROUP.to_string(), "🛡️ [JP] AI 异构逃生".to_string()),
            ]
        );

        // 3. 切到香港或 DIRECT -> 不改动 AI 和视频，仅记录 last_main
        let map_hk = mk_hub_map(
            "🇭🇰 香港专区",
            "🛡️ [LAX] AI 零丢包容灾",
            "🛡️ [LAX] AI 异构逃生",
            "📺 [LAX] 视频与大流量",
        );
        let plan_hk = plan_hub_region_sync(&map_hk, Some("🇺🇸 美国专区")).unwrap();
        assert_eq!(plan_hk.next_last_main.as_deref(), Some("🇭🇰 香港专区"));
        assert!(plan_hk.switches.is_empty());

        let map_direct = mk_hub_map(
            "DIRECT",
            "🛡️ [JP] AI 零丢包容灾",
            "🛡️ [JP] AI 异构逃生",
            "📺 [JP] 视频与大流量",
        );
        let plan_direct = plan_hub_region_sync(&map_direct, Some("🇯🇵 日本专区")).unwrap();
        assert_eq!(plan_direct.next_last_main.as_deref(), Some("DIRECT"));
        assert!(plan_direct.switches.is_empty());

        // 4. 手动单改 AI 服务（主专区未变）-> 不覆盖 AI/视频，但自动对齐隐藏 :7895 逃生组
        let map_manual = mk_hub_map(
            "🇯🇵 日本专区",
            "🛡️ [LAX] AI 零丢包容灾",
            "🛡️ [JP] AI 异构逃生",
            "📺 [JP] 视频与大流量",
        );
        let plan_manual = plan_hub_region_sync(&map_manual, Some("🇯🇵 日本专区")).unwrap();
        assert!(plan_manual.next_last_main.is_none());
        assert_eq!(
            plan_manual.switches,
            vec![(REGION_HEDGE_GROUP.to_string(), "🛡️ [LAX] AI 异构逃生".to_string())]
        );

        // 5. 状态完全一致时返回 None
        let map_synced = mk_hub_map(
            "🇯🇵 日本专区",
            "🛡️ [JP] AI 零丢包容灾",
            "🛡️ [JP] AI 异构逃生",
            "📺 [JP] 视频与大流量",
        );
        assert!(plan_hub_region_sync(&map_synced, Some("🇯🇵 日本专区")).is_none());

        // 6. 外部第三方订阅与单集群旧订阅返回 None
        let mut ext = serde_json::Map::new();
        ext.insert("Proxy".to_string(), json!({ "type": "Selector", "now": "NodeA", "all": ["NodeA"] }));
        assert!(plan_hub_region_sync(&ext, None).is_none());

        let mut single = serde_json::Map::new();
        single.insert(REGION_MAIN_GROUP.to_string(), json!({ "type": "Selector", "now": "⚡ 自动最优", "all": ["⚡ 自动最优"] }));
        single.insert(REGION_AI_GROUP.to_string(), json!({ "type": "Selector", "now": "🛡️ AI 零丢包自动容灾", "all": ["🛡️ AI 零丢包自动容灾"] }));
        single.insert(REGION_MEDIA_GROUP.to_string(), json!({ "type": "Selector", "now": "📺 视频大流量自动选快", "all": ["📺 视频大流量自动选快"] }));
        assert!(plan_hub_region_sync(&single, None).is_none());
    }
}
