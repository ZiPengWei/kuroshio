use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Local;
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};

pub mod ai_accel;
pub mod ai_learner;
pub mod mihomo;
pub mod net_guard;
pub mod smart_proxy;
pub mod updater;
pub mod vps_traffic;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ClusterProfileConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default, alias = "cluster_label")]
    pub label: String,
    #[serde(default)]
    pub brand_name: String,
    #[serde(default)]
    pub base_domain: String,
    #[serde(default)]
    pub edge_host: String,
    #[serde(default)]
    pub landing_host: String,
    #[serde(default)]
    pub console_base_url: String,
    #[serde(default)]
    pub console_urls: Vec<String>,
    #[serde(default)]
    pub sub_url_cf: String,
    #[serde(default)]
    pub sub_url_direct: String,
    #[serde(default)]
    pub api_bearer_token: String,
    #[serde(default)]
    pub cf_probe_seeds: Vec<String>,
    #[serde(default)]
    pub is_hub: bool,
    #[serde(default)]
    pub web_console_url: String,
    #[serde(default)]
    pub hub_cluster_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterProfile {
    pub id: String,
    pub label: String,
    pub brand_name: String,
    pub base_domain: String,
    pub edge_host: String,
    pub landing_host: String,
    pub console_base_url: String,
    pub console_urls: Vec<String>,
    pub sub_url_cf: String,
    pub sub_url_direct: String,
    pub api_bearer_token: String,
    pub cf_probe_seeds: Vec<String>,
    pub is_hub: bool,
    pub web_console_url: String,
    pub hub_cluster_id: String,
}

pub fn normalize_domain_bare(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("*.")
        .trim_start_matches("+.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn collect_effective_console_urls(console_base_url: &str, console_urls: &[String]) -> Vec<String> {
    let mut urls: Vec<String> = console_urls
        .iter()
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| u.starts_with("http"))
        .collect();
    let base = console_base_url.trim().trim_end_matches('/');
    if base.starts_with("http") && !urls.iter().any(|u| u == base) {
        urls.insert(0, base.to_string());
    }
    urls
}

impl ClusterProfile {
    pub fn effective_console_urls(&self) -> Vec<String> {
        collect_effective_console_urls(&self.console_base_url, &self.console_urls)
    }

    /// 返回给用户点击「打开控制台」的 Web URL（Hub 模式下直达根地址，而非 /client API 前缀）。
    pub fn effective_web_console_url(&self) -> String {
        let explicit = self.web_console_url.trim();
        if explicit.starts_with("http://") || explicit.starts_with("https://") {
            return format!("{}/", explicit.trim_end_matches('/'));
        }
        let first = self
            .effective_console_urls()
            .into_iter()
            .next()
            .unwrap_or_default();
        if first.is_empty() {
            return String::new();
        }
        let trimmed = first.trim_end_matches('/');
        if self.is_hub {
            if let Some(pos) = trimmed.rfind("/client") {
                return format!("{}/", trimmed[..pos].trim_end_matches('/'));
            }
        }
        format!("{}/", trimmed)
    }

    fn has_any_endpoint(&self) -> bool {
        !self.base_domain.is_empty()
            || !self.edge_host.is_empty()
            || !self.landing_host.is_empty()
            || !self.console_base_url.trim().is_empty()
            || !self.console_urls.is_empty()
            || !self.sub_url_cf.trim().is_empty()
            || !self.sub_url_direct.trim().is_empty()
    }

    fn dedup_key(&self) -> String {
        if !self.base_domain.is_empty() {
            self.base_domain.clone()
        } else {
            self.id.to_ascii_lowercase()
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ClientConfigFile {
    #[serde(default = "default_brand")]
    pub brand_name: String,
    #[serde(default)]
    pub cluster_label: String,
    #[serde(default)]
    pub base_domain: String,
    #[serde(default)]
    pub edge_host: String,
    #[serde(default)]
    pub landing_host: String,
    #[serde(default)]
    pub console_base_url: String,
    #[serde(default)]
    pub console_urls: Vec<String>,
    #[serde(default)]
    pub sub_url_cf: String,
    #[serde(default)]
    pub sub_url_direct: String,
    #[serde(default)]
    pub api_bearer_token: String,
    #[serde(default)]
    pub is_hub: bool,
    #[serde(default)]
    pub web_console_url: String,
    #[serde(default)]
    pub hub_cluster_id: String,
    #[serde(default)]
    pub clusters: Vec<ClusterProfileConfig>,
    #[serde(default = "default_smart_port")]
    pub smart_proxy_port: u16,
    #[serde(default = "default_accel_port")]
    pub ai_accel_port: u16,
    #[serde(default = "default_hedge_port")]
    pub hedged_escape_port: u16,
    #[serde(default = "default_hedge_delay")]
    pub hedge_delay_sec: f64,
    #[serde(default)]
    pub tun_enable: bool,
    #[serde(default = "default_upstream_ports")]
    pub upstream_ports: Vec<u16>,
    #[serde(default)]
    pub extra_no_proxy: Vec<String>,
    #[serde(default)]
    pub cf_probe_seeds: Vec<String>,
    #[serde(default)]
    pub route_aliases: HashMap<String, String>,
    #[serde(default = "default_update_repo")]
    pub update_repo: String,
}

fn default_update_repo() -> String {
    updater::DEFAULT_UPDATE_REPO.to_string()
}

fn default_brand() -> String {
    "Kuroshio".to_string()
}
fn default_smart_port() -> u16 {
    7898
}
fn default_accel_port() -> u16 {
    7899
}
fn default_hedge_port() -> u16 {
    7895
}
fn default_hedge_delay() -> f64 {
    1.35
}
fn default_upstream_ports() -> Vec<u16> {
    vec![7897, 7890]
}

impl Default for ClientConfigFile {
    fn default() -> Self {
        let mut aliases = HashMap::new();
        aliases.insert("anthropic".to_string(), "api.anthropic.com:443".to_string());
        aliases.insert("openai".to_string(), "api.openai.com:443".to_string());
        Self {
            brand_name: default_brand(),
            cluster_label: String::new(),
            base_domain: String::new(),
            edge_host: String::new(),
            landing_host: String::new(),
            console_base_url: String::new(),
            console_urls: Vec::new(),
            sub_url_cf: String::new(),
            sub_url_direct: String::new(),
            api_bearer_token: String::new(),
            is_hub: false,
            web_console_url: String::new(),
            hub_cluster_id: String::new(),
            clusters: Vec::new(),
            smart_proxy_port: default_smart_port(),
            ai_accel_port: default_accel_port(),
            hedged_escape_port: default_hedge_port(),
            hedge_delay_sec: default_hedge_delay(),
            tun_enable: false,
            upstream_ports: default_upstream_ports(),
            extra_no_proxy: Vec::new(),
            cf_probe_seeds: Vec::new(),
            route_aliases: aliases,
            update_repo: default_update_repo(),
        }
    }
}

impl ClientConfigFile {
    pub fn effective_console_urls(&self) -> Vec<String> {
        collect_effective_console_urls(&self.console_base_url, &self.console_urls)
    }

    fn normalize_cluster(
        raw: &ClusterProfileConfig,
        fallback_brand: &str,
        fallback_seeds: &[String],
    ) -> ClusterProfile {
        let base_domain = normalize_domain_bare(&raw.base_domain);
        let edge_host = raw.edge_host.trim().to_string();
        let landing_host = raw.landing_host.trim().to_string();
        let brand_name = if raw.brand_name.trim().is_empty() {
            if fallback_brand.trim().is_empty() {
                default_brand()
            } else {
                fallback_brand.trim().to_string()
            }
        } else {
            raw.brand_name.trim().to_string()
        };
        let id = if !raw.id.trim().is_empty() {
            raw.id.trim().to_ascii_lowercase()
        } else if !base_domain.is_empty() {
            base_domain.clone()
        } else if !landing_host.is_empty() {
            landing_host.to_ascii_lowercase()
        } else {
            edge_host.to_ascii_lowercase()
        };
        let label = if !raw.label.trim().is_empty() {
            raw.label.trim().to_string()
        } else if !landing_host.is_empty() {
            landing_host.clone()
        } else if !base_domain.is_empty() {
            base_domain.clone()
        } else {
            id.clone()
        };
        let cf_probe_seeds = if raw.cf_probe_seeds.is_empty() {
            fallback_seeds.to_vec()
        } else {
            raw.cf_probe_seeds.clone()
        };
        ClusterProfile {
            id,
            label,
            brand_name,
            base_domain,
            edge_host,
            landing_host,
            console_base_url: raw.console_base_url.trim().to_string(),
            console_urls: raw.console_urls.clone(),
            sub_url_cf: raw.sub_url_cf.trim().to_string(),
            sub_url_direct: raw.sub_url_direct.trim().to_string(),
            api_bearer_token: raw.api_bearer_token.trim().to_string(),
            cf_probe_seeds,
            is_hub: raw.is_hub,
            web_console_url: raw.web_console_url.trim().to_string(),
            hub_cluster_id: raw.hub_cluster_id.trim().to_ascii_lowercase(),
        }
    }

    /// 合并顶层单集群与 `clusters[]` 数组，返回去重且顺序稳定的集群列表；
    /// `clusters[]` 中相同 `base_domain`（或 `id`）的条目覆盖顶层。
    pub fn all_clusters(&self) -> Vec<ClusterProfile> {
        let mut out: Vec<ClusterProfile> = Vec::new();
        let top_cfg = ClusterProfileConfig {
            id: String::new(),
            label: self.cluster_label.clone(),
            brand_name: self.brand_name.clone(),
            base_domain: self.base_domain.clone(),
            edge_host: self.edge_host.clone(),
            landing_host: self.landing_host.clone(),
            console_base_url: self.console_base_url.clone(),
            console_urls: self.console_urls.clone(),
            sub_url_cf: self.sub_url_cf.clone(),
            sub_url_direct: self.sub_url_direct.clone(),
            api_bearer_token: self.api_bearer_token.clone(),
            cf_probe_seeds: self.cf_probe_seeds.clone(),
            is_hub: self.is_hub,
            web_console_url: self.web_console_url.clone(),
            hub_cluster_id: self.hub_cluster_id.clone(),
        };
        let top_prof = Self::normalize_cluster(&top_cfg, &self.brand_name, &self.cf_probe_seeds);
        if top_prof.has_any_endpoint() {
            out.push(top_prof);
        }

        for raw in &self.clusters {
            let prof = Self::normalize_cluster(raw, &self.brand_name, &self.cf_probe_seeds);
            if !prof.has_any_endpoint() {
                continue;
            }
            let key = prof.dedup_key();
            if let Some(existing) = out.iter_mut().find(|c| c.dedup_key() == key) {
                *existing = prof;
            } else {
                out.push(prof);
            }
        }
        out
    }

    /// 返回全部已登记集群去重、去前导点的小写基础域名列表。
    pub fn all_base_domains(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for c in self.all_clusters() {
            let d = normalize_domain_bare(&c.base_domain);
            if !d.is_empty() && !out.iter().any(|x| x == &d) {
                out.push(d);
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub client: ClientConfigFile,
    pub host: String,
    pub smart_port: u16,
    pub accel_port: u16,
    pub hedge_addr: Option<(String, u16)>,
    pub hedge_delay_sec: f64,
    pub fixed_upstream: Option<(String, u16)>,
    pub parent_pid: Option<i32>,
    pub auto_gzip: bool,
    pub flush_once: bool,
    pub no_log_file: bool,
    pub no_gui_env: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub ts: String,
    pub level: String,
    pub module: String,
    pub message: String,
}

pub struct LogHub {
    entries: Mutex<VecDeque<LogEntry>>,
    log_path: Option<PathBuf>,
    file_lock: Mutex<()>,
}

impl LogHub {
    pub fn new(log_path: Option<PathBuf>) -> Self {
        if let Some(ref p) = log_path {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
        }
        Self {
            entries: Mutex::new(VecDeque::with_capacity(128)),
            log_path,
            file_lock: Mutex::new(()),
        }
    }

    pub fn info(&self, module: &str, msg: impl AsRef<str>) {
        self.push("INFO", module, msg.as_ref());
    }

    pub fn warn(&self, module: &str, msg: impl AsRef<str>) {
        self.push("WARN", module, msg.as_ref());
    }

    pub fn error(&self, module: &str, msg: impl AsRef<str>) {
        self.push("ERROR", module, msg.as_ref());
    }

    fn push(&self, level: &str, module: &str, raw_msg: &str) {
        let sanitized = sanitize_log_text(raw_msg);
        let now = Local::now();
        let short_ts = now.format("%H:%M:%S").to_string();
        let full_ts = now.format("%Y-%m-%d %H:%M:%S").to_string();
        {
            let mut ring = self.entries.lock();
            if ring.len() >= 120 {
                ring.pop_front();
            }
            ring.push_back(LogEntry {
                ts: short_ts,
                level: level.to_string(),
                module: module.to_string(),
                message: sanitized.clone(),
            });
        }
        if let Some(ref path) = self.log_path {
            let _g = self.file_lock.lock();
            if let Ok(meta) = fs::metadata(path) {
                if meta.len() >= 1024 * 1024 {
                    let rotated = PathBuf::from(format!("{}.1", path.display()));
                    let _ = fs::rename(path, rotated);
                }
            }
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{} [{}] [{}] {}", full_ts, level, module, sanitized);
            }
        } else {
            eprintln!("{} [{}] [{}] {}", full_ts, level, module, sanitized);
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        let ring = self.entries.lock();
        let skip = ring.len().saturating_sub(limit);
        ring.iter().skip(skip).cloned().collect()
    }
}

pub fn sanitize_log_text(input: &str) -> String {
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_KV: OnceLock<Regex> = OnceLock::new();
    static RE_SUB: OnceLock<Regex> = OnceLock::new();
    static RE_RULES: OnceLock<Regex> = OnceLock::new();

    let re_bearer = RE_BEARER.get_or_init(|| Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]+").unwrap());
    let re_kv = RE_KV.get_or_init(|| {
        Regex::new(r"(?i)(token|code|cookie|auth|api[_-]?key|key|password|secret)=[^&\s]+").unwrap()
    });
    let re_sub = RE_SUB.get_or_init(|| Regex::new(r"/sub/[0-9a-fA-F]{16,}/").unwrap());
    let re_rules = RE_RULES.get_or_init(|| Regex::new(r"/rules/[0-9a-fA-F]{16,}/").unwrap());

    let s = re_bearer.replace_all(input, "${1}<REDACTED>");
    let s = re_kv.replace_all(&s, "${1}=<REDACTED>");
    let s = re_sub.replace_all(&s, "/sub/<REDACTED>/");
    let s = re_rules.replace_all(&s, "/rules/<REDACTED>/");
    s.chars().take(600).collect()
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn expand_home(rel: &str) -> PathBuf {
    if let Some(stripped) = rel.strip_prefix("~/") {
        home_dir().join(stripped)
    } else if rel == "~" {
        home_dir()
    } else {
        PathBuf::from(rel)
    }
}

pub fn unix_now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn atomic_write_bytes(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(".{}.tmp.{}.{}", name, std::process::id(), nanos));
    let write_res = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all().ok();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let fd = stream.as_raw_fd();
    unsafe {
        let one: libc::c_int = 1;
        let idle: libc::c_int = 15;
        let intvl: libc::c_int = 10;
        let cnt: libc::c_int = 3;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "macos")]
        {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPALIVE,
                &idle as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                &intvl as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                &cnt as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (idle, intvl, cnt);
    }
}

pub fn raise_nofile_limit() {
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            let target: libc::rlim_t = if rl.rlim_max == libc::RLIM_INFINITY || rl.rlim_max > 10240 {
                10240
            } else {
                rl.rlim_max
            };
            if target > rl.rlim_cur {
                rl.rlim_cur = target;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
        }
    }
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || o[0] == 127
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
}

pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_s, bits_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(bits) = bits_s.trim().parse::<u32>() else {
        return false;
    };
    let Ok(net_ip) = net_s.trim().parse::<IpAddr>() else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if bits > 32 {
                return false;
            }
            if bits == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - bits);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if bits > 128 {
                return false;
            }
            if bits == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - bits);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

pub fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let a = authority.trim();
    if a.is_empty() {
        return None;
    }
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let end = rest.find(']')?;
        let h = &rest[..end];
        let after = &rest[end + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        (h.to_string(), p)
    } else if a.matches(':').count() == 1 {
        let (h, ps) = a.rsplit_once(':')?;
        let p = ps.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (a.to_string(), default_port)
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port))
}

#[allow(deprecated)]
pub fn build_strict_tls_config(alpn_http1: bool) -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    if alpn_http1 {
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Arc::new(cfg)
}

#[derive(Debug)]
struct NoCertVerifier;

#[allow(deprecated)]
impl rustls::client::danger::ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
pub fn build_insecure_tls_config() -> Arc<rustls::ClientConfig> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
    .with_no_client_auth();
    Arc::new(cfg)
}

pub async fn is_tcp_port_open(host: &str, port: u16, timeout_ms: u64) -> bool {
    let addr = format_host_port(host, port);
    tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn bind_socket_to_iface(sock: &tokio::net::TcpSocket, addr: std::net::SocketAddr, iface: &str) {
    use std::ffi::CString;
    let Ok(c_if) = CString::new(iface) else {
        return;
    };
    let idx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if idx == 0 {
        return;
    }
    let fd = sock.as_raw_fd();
    unsafe {
        if addr.is_ipv4() {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                &idx as *const libc::c_uint as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        } else {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
                &idx as *const libc::c_uint as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        }
    }
}

pub async fn connect_direct_tcp(
    host: &str,
    port: u16,
    physical_iface: Option<&str>,
) -> std::io::Result<TcpStream> {
    let valid_iface = physical_iface
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("utun") && !s.starts_with("lo") && !s.starts_with("bridge"));
    let Some(iface) = valid_iface else {
        return TcpStream::connect(format_host_port(host, port)).await;
    };
    let addrs: Vec<std::net::SocketAddr> = match tokio::net::lookup_host((host, port)).await {
        Ok(it) => it.collect(),
        Err(_) => return TcpStream::connect(format_host_port(host, port)).await,
    };
    if addrs.is_empty() {
        return TcpStream::connect(format_host_port(host, port)).await;
    }
    let mut last_err: Option<std::io::Error> = None;
    for addr in &addrs {
        if addr.ip().is_loopback() || is_private_ip(addr.ip()) {
            match TcpStream::connect(*addr).await {
                Ok(s) => return Ok(s),
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let sock_res = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()
            } else {
                tokio::net::TcpSocket::new_v6()
            };
            if let Ok(sock) = sock_res {
                bind_socket_to_iface(&sock, *addr, iface);
                if let Ok(s) = sock.connect(*addr).await {
                    return Ok(s);
                }
            }
        }
        match TcpStream::connect(*addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "direct connect failed")
    }))
}

pub fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0;
    while pos < raw.len() {
        let Some(rel_end) = find_crlf(&raw[pos..]) else {
            break;
        };
        let line = &raw[pos..pos + rel_end];
        let size_part = line.split(|&b| b == b';').next().unwrap_or(b"");
        let size_str = std::str::from_utf8(size_part).unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    out
}

pub fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub struct AppState {
    pub cfg: RuntimeConfig,
    pub started_at: Instant,
    pub log: Arc<LogHub>,
    pub smart: Arc<smart_proxy::UpstreamManager>,
    pub accel: Arc<ai_accel::AiAccelState>,
    pub guard: Arc<net_guard::NetGuardState>,
    pub learner: Arc<ai_learner::LearnerState>,
    pub updater: Arc<updater::UpdaterState>,
    pub vps_traffic: Arc<vps_traffic::VpsTrafficState>,
    pub shutdown_tx: watch::Sender<bool>,
    pub shutdown_rx: watch::Receiver<bool>,
    pub flush_notify: Notify,
    pub cleaned_up: AtomicBool,
}

impl AppState {
    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown_rx.borrow()
    }

    pub async fn build_overview(self: &Arc<Self>) -> Value {
        let pid = std::process::id();
        let rss_mb = query_rss_mb(pid).await;
        let smart_st = self.smart.status_value().await;
        let hedge_open = match &self.cfg.hedge_addr {
            Some((h, p)) => is_tcp_port_open(h, *p, 200).await,
            None => false,
        };
        let accel_st = self.accel.status_value(&self.cfg.host, self.cfg.accel_port);
        let net_info = self.guard.current_network_json().await;
        let guard_st = self.guard.status_json();
        let mihomo_st = mihomo::query_overview().await;
        let learner_st = self.learner.status_json();
        let logs = self.log.recent(60);

        let mut smart_obj = smart_st;
        if let Some(m) = smart_obj.as_object_mut() {
            m.insert(
                "hedge_addr".to_string(),
                match &self.cfg.hedge_addr {
                    Some((h, p)) => Value::String(format_host_port(h, *p)),
                    None => Value::Null,
                },
            );
            m.insert("hedge_open".to_string(), Value::Bool(hedge_open));
        }

        let configured_count = self.cfg.client.all_clusters().len();
        let default_brand_str = if self.cfg.client.brand_name.trim().is_empty() {
            "Kuroshio".to_string()
        } else {
            self.cfg.client.brand_name.trim().to_string()
        };
        let active_res = self.guard.active_cluster_snapshot(&self.cfg.client);
        let vps_traffic_st = self.vps_traffic.snapshot_and_trigger(&active_res);
        let (brand_name, console_url, active_cluster_json) = match active_res {
            net_guard::ActiveClusterResolution::Matched {
                cluster,
                profile_name,
                ..
            } => {
                let b = if cluster.brand_name.trim().is_empty() {
                    default_brand_str.clone()
                } else {
                    cluster.brand_name.trim().to_string()
                };
                let cu = cluster.effective_web_console_url();
                let ac = json!({
                    "mode": "matched",
                    "id": cluster.id,
                    "label": cluster.label,
                    "base_domain": cluster.base_domain,
                    "profile_name": profile_name,
                    "configured_count": configured_count,
                    "is_hub": cluster.is_hub,
                });
                (b, cu, ac)
            }
            net_guard::ActiveClusterResolution::ExternalProfile { profile_name, .. } => {
                let ac = json!({
                    "mode": "external",
                    "id": "",
                    "label": profile_name,
                    "base_domain": "",
                    "profile_name": profile_name,
                    "configured_count": configured_count,
                    "is_hub": false,
                });
                (default_brand_str.clone(), String::new(), ac)
            }
            net_guard::ActiveClusterResolution::UnavailableFallback(opt) => {
                if let Some(cluster) = opt {
                    let b = if cluster.brand_name.trim().is_empty() {
                        default_brand_str.clone()
                    } else {
                        cluster.brand_name.trim().to_string()
                    };
                    let cu = cluster.effective_web_console_url();
                    let ac = json!({
                        "mode": "fallback",
                        "id": cluster.id,
                        "label": cluster.label,
                        "base_domain": cluster.base_domain,
                        "profile_name": "",
                        "configured_count": configured_count,
                        "is_hub": cluster.is_hub,
                    });
                    (b, cu, ac)
                } else {
                    let ac = json!({
                        "mode": "fallback",
                        "id": "",
                        "label": "",
                        "base_domain": "",
                        "profile_name": "",
                        "configured_count": configured_count,
                        "is_hub": false,
                    });
                    (default_brand_str.clone(), String::new(), ac)
                }
            }
        };

        json!({
            "brand_name": brand_name,
            "console_url": console_url,
            "active_cluster": active_cluster_json,
            "engine": {
                "pid": pid,
                "uptime_sec": (self.started_at.elapsed().as_secs_f64() * 10.0).round() / 10.0,
                "rss_mb": rss_mb,
                "version": VERSION,
                "auto_gzip": self.cfg.auto_gzip,
            },
            "network": net_info,
            "smart_proxy": smart_obj,
            "ai_accel": accel_st,
            "net_guard": guard_st,
            "mihomo": mihomo_st,
            "vps_traffic": vps_traffic_st,
            "ai_learner": learner_st,
            "update": self.updater.status_json(),
            "recent_logs": logs,
        })
    }
}

async fn query_rss_mb(pid: u32) -> f64 {
    let out = tokio::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .await;
    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout);
        if let Ok(kb) = s.trim().parse::<f64>() {
            return (kb / 1024.0 * 10.0).round() / 10.0;
        }
    }
    0.0
}

fn load_client_config(path_override: Option<&str>) -> ClientConfigFile {
    let path = if let Some(p) = path_override {
        expand_home(p)
    } else if let Ok(env_p) = std::env::var("KUROSHIO_CLIENT_CONFIG") {
        expand_home(&env_p)
    } else {
        expand_home("~/.config/kuroshio-client/config.json")
    };
    let mut cfg = if let Ok(txt) = fs::read_to_string(&path) {
        serde_json::from_str::<ClientConfigFile>(&txt).unwrap_or_default()
    } else {
        ClientConfigFile::default()
    };
    if cfg.upstream_ports.is_empty() {
        cfg.upstream_ports = default_upstream_ports();
    }
    if cfg.route_aliases.is_empty() {
        cfg.route_aliases
            .insert("anthropic".to_string(), "api.anthropic.com:443".to_string());
        cfg.route_aliases
            .insert("openai".to_string(), "api.openai.com:443".to_string());
    }
    cfg
}

fn parse_args() -> RuntimeConfig {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if (args[i] == "--config" || args[i] == "-c") && i + 1 < args.len() {
            cfg_path = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--version" || args[i] == "-V" {
            println!("kuroshio-gatewayd {}", VERSION);
            std::process::exit(0);
        } else {
            i += 1;
        }
    }

    let client = load_client_config(cfg_path.as_deref());
    let mut cfg = RuntimeConfig {
        host: "127.0.0.1".to_string(),
        smart_port: client.smart_proxy_port,
        accel_port: client.ai_accel_port,
        hedge_addr: if client.hedged_escape_port > 0 {
            Some(("127.0.0.1".to_string(), client.hedged_escape_port))
        } else {
            None
        },
        hedge_delay_sec: client.hedge_delay_sec.max(0.1),
        fixed_upstream: None,
        parent_pid: None,
        auto_gzip: true,
        flush_once: false,
        no_log_file: false,
        no_gui_env: false,
        client,
    };

    i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" if i + 1 < args.len() => i += 2,
            "--host" if i + 1 < args.len() => {
                cfg.host = args[i + 1].clone();
                i += 2;
            }
            "--smart-port" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse() {
                    cfg.smart_port = p;
                }
                i += 2;
            }
            "--accel-port" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse() {
                    cfg.accel_port = p;
                }
                i += 2;
            }
            "--hedge-addr" if i + 1 < args.len() => {
                let v = &args[i + 1];
                cfg.hedge_addr = if v.eq_ignore_ascii_case("none") {
                    None
                } else {
                    parse_host_port(v, 7895)
                };
                i += 2;
            }
            "--hedge-delay" if i + 1 < args.len() => {
                if let Ok(d) = args[i + 1].parse::<f64>() {
                    cfg.hedge_delay_sec = d.max(0.1);
                }
                i += 2;
            }
            "--upstream" if i + 1 < args.len() => {
                cfg.fixed_upstream = parse_host_port(&args[i + 1], 7897);
                i += 2;
            }
            "--parent-pid" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse::<i32>() {
                    if p > 1 {
                        cfg.parent_pid = Some(p);
                    }
                }
                i += 2;
            }
            "--auto-gzip" => {
                cfg.auto_gzip = true;
                i += 1;
            }
            "--no-auto-gzip" => {
                cfg.auto_gzip = false;
                i += 1;
            }
            "--flush-once" => {
                cfg.flush_once = true;
                i += 1;
            }
            "--no-log-file" => {
                cfg.no_log_file = true;
                i += 1;
            }
            "--no-gui-env" => {
                cfg.no_gui_env = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    cfg
}

fn pid_file_path() -> PathBuf {
    expand_home("~/.local/state/kuroshio-gateway/gatewayd.pid")
}

fn write_pid_file() {
    let p = pid_file_path();
    let _ = atomic_write_bytes(&p, format!("{}\n", std::process::id()).as_bytes(), 0o600);
}

fn remove_pid_file() {
    let p = pid_file_path();
    if let Ok(txt) = fs::read_to_string(&p) {
        if txt.trim().parse::<u32>().ok() == Some(std::process::id()) {
            let _ = fs::remove_file(&p);
        }
    }
}

fn is_pid_alive(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    unsafe {
        if libc::kill(pid, 0) == 0 {
            true
        } else {
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
    }
}

#[tokio::main(worker_threads = 4)]
async fn main() {
    raise_nofile_limit();

    let cfg = parse_args();
    let log_path = if cfg.no_log_file {
        None
    } else {
        Some(expand_home("~/.local/state/kuroshio-gateway/gateway.log"))
    };
    let log = Arc::new(LogHub::new(log_path));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let smart = Arc::new(smart_proxy::UpstreamManager::new(&cfg, log.clone()));
    let accel = Arc::new(ai_accel::AiAccelState::new(
        Some((cfg.host.clone(), cfg.smart_port)),
        cfg.auto_gzip,
        &cfg.client.route_aliases,
        log.clone(),
    ));
    let guard = Arc::new(net_guard::NetGuardState::new(
        log.clone(),
        cfg.client.all_base_domains(),
    ));
    let learner = Arc::new(ai_learner::LearnerState::new(log.clone()));
    let updater = Arc::new(updater::UpdaterState::new(log.clone()));
    let vps_traffic = Arc::new(vps_traffic::VpsTrafficState::new(log.clone()));

    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        started_at: Instant::now(),
        log: log.clone(),
        smart,
        accel,
        guard,
        learner,
        updater,
        vps_traffic,
        shutdown_tx: shutdown_tx.clone(),
        shutdown_rx: shutdown_rx.clone(),
        flush_notify: Notify::new(),
        cleaned_up: AtomicBool::new(false),
    });

    if cfg.flush_once {
        net_guard::export_gui_proxy_env(&state).await;
        let ns = net_guard::query_network_state().await;
        net_guard::heal_after_switch(&state, "manual-cli-flush", ns).await;
        return;
    }

    if !cfg.no_gui_env && !cfg.no_log_file {
        write_pid_file();
    }
    let loaded_clusters = cfg.client.all_clusters();
    let loaded_domains: Vec<String> = cfg.client.all_base_domains();
    log.info(
        "core",
        format!(
            "kuroshio-gatewayd v{} started (brand={}, pid={}, smart={}:{}, accel={}:{}, no_gui_env={}, clusters={} [{}])",
            VERSION,
            cfg.client.brand_name,
            std::process::id(),
            cfg.host,
            cfg.smart_port,
            cfg.host,
            cfg.accel_port,
            cfg.no_gui_env,
            loaded_clusters.len(),
            loaded_domains.join(", ")
        ),
    );

    let st_smart = state.clone();
    let h_smart = tokio::spawn(async move {
        if let Err(e) = smart_proxy::serve(st_smart.clone()).await {
            st_smart
                .log
                .error("smart_proxy", format!("server exited with error: {}", e));
            let _ = st_smart.shutdown_tx.send(true);
        }
    });

    let st_accel = state.clone();
    let h_accel = tokio::spawn(async move {
        if let Err(e) = ai_accel::serve(st_accel.clone()).await {
            st_accel
                .log
                .error("ai_accel", format!("server exited with error: {}", e));
            let _ = st_accel.shutdown_tx.send(true);
        }
    });

    let st_guard = state.clone();
    let h_guard = tokio::spawn(async move {
        net_guard::run(st_guard).await;
    });

    let st_learner = state.clone();
    let h_learner = tokio::spawn(async move {
        ai_learner::run(st_learner).await;
    });

    let st_updater = state.clone();
    let h_updater = tokio::spawn(async move {
        updater::run(st_updater).await;
    });

    if let Some(ppid) = cfg.parent_pid {
        let tx = shutdown_tx.clone();
        let l = log.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                let cur_ppid = unsafe { libc::getppid() };
                if cur_ppid == 1 || !is_pid_alive(ppid) {
                    l.warn(
                        "core",
                        format!("parent PID {} exited (ppid={}); shutting down", ppid, cur_ppid),
                    );
                    let _ = tx.send(true);
                    break;
                }
            }
        });
    }

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("register SIGTERM");
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .expect("register SIGINT");
    let mut rx_wait = shutdown_rx.clone();

    tokio::select! {
        _ = sigterm.recv() => {
            log.info("core", "received SIGTERM, shutting down gracefully...");
            let _ = shutdown_tx.send(true);
        }
        _ = sigint.recv() => {
            log.info("core", "received SIGINT, shutting down gracefully...");
            let _ = shutdown_tx.send(true);
        }
        _ = rx_wait.changed() => {
            log.info("core", "shutdown signal triggered internally");
        }
    }

    let _ = tokio::time::timeout(Duration::from_millis(800), async {
        h_smart.abort();
        h_accel.abort();
        let _ = tokio::join!(h_guard, h_learner, h_updater);
    })
    .await;

    if !state.cleaned_up.swap(true, Ordering::SeqCst) {
        if !cfg.no_gui_env {
            let fallback_port = net_guard::resolve_shutdown_fallback_port(&state).await;
            net_guard::cleanup_gui_proxy_env_on_shutdown(fallback_port, &log).await;
            remove_pid_file();
        }
    }
    log.info("core", "kuroshio-gatewayd stopped cleanly");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_clusters_merges_overrides_and_fallbacks() {
        let cfg = ClientConfigFile {
            brand_name: "TestBrand".to_string(),
            cluster_label: "Top JP".to_string(),
            base_domain: ".Example.COM.".to_string(),
            edge_host: "edge.example.com".to_string(),
            landing_host: "jp.example.com".to_string(),
            console_base_url: "https://edge.example.com/ops".to_string(),
            cf_probe_seeds: vec!["198.51.100.1".to_string()],
            clusters: vec![
                ClusterProfileConfig {
                    label: "Override JP".to_string(),
                    base_domain: "example.com".to_string(),
                    edge_host: "edge2.example.com".to_string(),
                    landing_host: "jp2.example.com".to_string(),
                    console_urls: vec!["https://edge2.example.com/ops/".to_string()],
                    ..Default::default()
                },
                ClusterProfileConfig {
                    base_domain: "EXAMPLE.ORG".to_string(),
                    edge_host: "edge.example.org".to_string(),
                    landing_host: "us.example.org".to_string(),
                    console_base_url: "https://edge.example.org/ops".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let list = cfg.all_clusters();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, "example.com");
        assert_eq!(list[0].label, "Override JP");
        assert_eq!(list[0].edge_host, "edge2.example.com");
        assert_eq!(list[0].brand_name, "TestBrand");
        assert_eq!(list[0].cf_probe_seeds, vec!["198.51.100.1"]);
        assert_eq!(
            list[0].effective_console_urls(),
            vec!["https://edge2.example.com/ops"]
        );

        assert_eq!(list[1].id, "example.org");
        assert_eq!(list[1].label, "us.example.org");
        assert_eq!(list[1].brand_name, "TestBrand");
        assert_eq!(list[1].cf_probe_seeds, vec!["198.51.100.1"]);

        assert_eq!(
            cfg.all_base_domains(),
            vec!["example.com".to_string(), "example.org".to_string()]
        );
    }
}
