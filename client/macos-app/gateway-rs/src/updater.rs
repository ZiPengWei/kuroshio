use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Local;
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use url::Url;

use crate::{atomic_write_bytes, expand_home, sanitize_log_text, AppState, LogHub, VERSION};

pub const DEFAULT_UPDATE_REPO: &str = "ZiPengWei/kuroshio";

const INITIAL_CHECK_DELAY: Duration = Duration::from_secs(30);
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 3600);
const NOTES_MAX_CHARS: usize = 800;
const MAX_REDIRECTS: usize = 5;
const MAX_API_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SHA256_BYTES: u64 = 16 * 1024;
const MAX_ZIP_BYTES: u64 = 250 * 1024 * 1024;
const APP_BUNDLE_NAME: &str = "Kuroshio Gateway.app";

const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateState {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub state: String,
    pub message: String,
    pub release_url: String,
    pub published_at: String,
    pub notes_preview: String,
    pub asset_name: String,
    pub asset_url: String,
    pub sha256_url: String,
    pub checked_at: String,
    pub error: String,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self {
            current_version: VERSION.to_string(),
            latest_version: String::new(),
            has_update: false,
            state: "idle".to_string(),
            message: String::new(),
            release_url: String::new(),
            published_at: String::new(),
            notes_preview: String::new(),
            asset_name: String::new(),
            asset_url: String::new(),
            sha256_url: String::new(),
            checked_at: String::new(),
            error: String::new(),
        }
    }
}

pub struct UpdaterState {
    inner: Mutex<UpdateState>,
    op_in_flight: AtomicBool,
    log: Arc<LogHub>,
}

impl UpdaterState {
    pub fn new(log: Arc<LogHub>) -> Self {
        Self {
            inner: Mutex::new(UpdateState::default()),
            op_in_flight: AtomicBool::new(false),
            log,
        }
    }

    pub fn snapshot(&self) -> UpdateState {
        self.inner.lock().clone()
    }

    pub fn status_json(&self) -> Value {
        serde_json::to_value(self.snapshot()).unwrap_or_else(|_| json!({}))
    }

    fn update<F: FnOnce(&mut UpdateState)>(&self, f: F) -> UpdateState {
        let mut guard = self.inner.lock();
        f(&mut guard);
        guard.clone()
    }
}

struct OpGuard<'a>(&'a AtomicBool);

impl Drop for OpGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRelease {
    pub tag_name: String,
    pub has_update: bool,
    pub release_url: String,
    pub published_at: String,
    pub notes_preview: String,
    pub asset_name: String,
    pub asset_url: String,
    pub sha256_url: String,
}

pub fn expected_zip_asset_name() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "Kuroshio-Gateway-macOS-arm64.zip"
    } else {
        "Kuroshio-Gateway-macOS-x86_64.zip"
    }
}

pub fn sanitize_update_repo(raw: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").unwrap());
    let s = raw.trim();
    if re.is_match(s)
        && !s
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        s.to_string()
    } else {
        DEFAULT_UPDATE_REPO.to_string()
    }
}

pub fn is_valid_version_tag(tag: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^v\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?$").unwrap());
    if !re.is_match(tag) {
        return false;
    }
    if let Some((_, pre)) = tag.split_once('-') {
        if pre.split('.').any(|seg| seg.is_empty()) {
            return false;
        }
    }
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<Vec<String>>,
}

fn parse_semver(raw: &str) -> Option<SemVer> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9.]+))?$").unwrap());
    let cap = re.captures(raw.trim())?;
    let major = cap[1].parse::<u64>().ok()?;
    let minor = cap[2].parse::<u64>().ok()?;
    let patch = cap[3].parse::<u64>().ok()?;
    let pre = match cap.get(4) {
        Some(m) => {
            let parts: Vec<String> = m.as_str().split('.').map(|s| s.to_string()).collect();
            if parts.iter().any(|p| p.is_empty()) {
                return None;
            }
            Some(parts)
        }
        None => None,
    };
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

fn compare_semver(a: &SemVer, b: &SemVer) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch)) {
        Ordering::Equal => match (&a.pre, &b.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(pa), Some(pb)) => {
                for (sa, sb) in pa.iter().zip(pb.iter()) {
                    if sa == sb {
                        continue;
                    }
                    let na = sa.parse::<u64>().ok();
                    let nb = sb.parse::<u64>().ok();
                    return match (na, nb) {
                        (Some(va), Some(vb)) => va.cmp(&vb),
                        (Some(_), None) => Ordering::Less,
                        (None, Some(_)) => Ordering::Greater,
                        (None, None) => sa.cmp(sb),
                    };
                }
                pa.len().cmp(&pb.len())
            }
        },
        other => other,
    }
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    if !is_valid_version_tag(latest) {
        return false;
    }
    let (Some(cur), Some(lat)) = (parse_semver(current), parse_semver(latest)) else {
        return false;
    };
    compare_semver(&lat, &cur) == std::cmp::Ordering::Greater
}

fn has_control_or_whitespace(raw: &str) -> bool {
    raw.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn is_loopback_http_url(raw: &str, parsed: &Url) -> bool {
    if parsed.scheme() != "http" {
        return false;
    }
    if !(raw.starts_with("http://127.0.0.1:") || raw.starts_with("http://localhost:")) {
        return false;
    }
    matches!(parsed.host_str(), Some("127.0.0.1") | Some("localhost"))
        && parsed.port().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

fn is_allowed_api_url_inner(raw: &str, allow_loopback: bool) -> bool {
    if raw.is_empty() || has_control_or_whitespace(raw) {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if allow_loopback && is_loopback_http_url(raw, &parsed) {
        return true;
    }
    if parsed.scheme() != "https" || !raw.starts_with("https://api.github.com") {
        return false;
    }
    if !(raw.starts_with("https://api.github.com/") || raw.starts_with("https://api.github.com:443/")) {
        return false;
    }
    if let Some(port) = parsed.port() {
        if port != 443 {
            return false;
        }
    }
    parsed
        .host_str()
        .map(|h| h.eq_ignore_ascii_case("api.github.com"))
        .unwrap_or(false)
}

pub fn is_allowed_api_url(raw: &str) -> bool {
    is_allowed_api_url_inner(raw, false)
}

fn is_allowed_download_url_inner(raw: &str, allow_loopback: bool) -> bool {
    if raw.is_empty() || has_control_or_whitespace(raw) {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if allow_loopback && is_loopback_http_url(raw, &parsed) {
        return true;
    }
    if parsed.scheme() != "https" {
        return false;
    }
    if let Some(port) = parsed.port() {
        if port != 443 {
            return false;
        }
    }
    let prefix_ok = raw.starts_with("https://github.com/")
        || raw.starts_with("https://github.com:443/")
        || raw.starts_with("https://objects.githubusercontent.com/")
        || raw.starts_with("https://objects.githubusercontent.com:443/")
        || raw.starts_with("https://release-assets.githubusercontent.com/")
        || raw.starts_with("https://release-assets.githubusercontent.com:443/");
    if !prefix_ok {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    ALLOWED_DOWNLOAD_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
}

pub fn is_allowed_download_url(raw: &str) -> bool {
    is_allowed_download_url_inner(raw, false)
}

fn is_safe_release_page_url(raw: &str) -> bool {
    if raw.is_empty() || has_control_or_whitespace(raw) {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.host_str().map(|h| !h.is_empty()).unwrap_or(false)
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

pub fn verify_sha256_file(file_path: &Path, expected_text: &str) -> Result<(), String> {
    let expected = expected_text
        .lines()
        .map(str::trim)
        .find(|ln| !ln.is_empty())
        .and_then(|ln| ln.split_whitespace().next())
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| "SHA-256 校验文件内容为空".to_string())?;
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("SHA-256 校验值格式非法".to_string());
    }

    let mut file = File::open(file_path).map_err(|e| format!("打开待校验文件失败: {}", e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取待校验文件失败: {}", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();

    if actual.len() != expected.len() {
        return Err("SHA-256 校验不匹配".to_string());
    }
    let mut diff: u8 = 0;
    for (a, b) in actual.bytes().zip(expected.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(format!(
            "SHA-256 校验不匹配（预期 {}…，实际 {}…）",
            &expected[..12],
            &actual[..12]
        ));
    }
    Ok(())
}

pub fn parse_release_json(
    current_version: &str,
    body: &str,
    expected_zip_name: &str,
) -> Result<ParsedRelease, String> {
    parse_release_json_inner(current_version, body, expected_zip_name, false)
}

fn parse_release_json_inner(
    current_version: &str,
    body: &str,
    expected_zip_name: &str,
    allow_loopback: bool,
) -> Result<ParsedRelease, String> {
    let v: Value =
        serde_json::from_str(body).map_err(|e| format!("解析 Release JSON 失败: {}", e))?;
    let tag_name = v
        .get("tag_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if !is_valid_version_tag(&tag_name) {
        return Err(format!("Release 版本号非法: {}", sanitize_log_text(&tag_name)));
    }

    let has_update = is_newer_version(current_version, &tag_name);
    let raw_release_url = v
        .get("html_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let release_url = if is_safe_release_page_url(raw_release_url) {
        raw_release_url.to_string()
    } else {
        String::new()
    };
    let published_at = v
        .get("published_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let notes_preview: String = v
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .chars()
        .take(NOTES_MAX_CHARS)
        .collect();

    let expected_sha_name = format!("{}.sha256", expected_zip_name);
    let mut asset_name = String::new();
    let mut asset_url = String::new();
    let mut sha256_url = String::new();

    if let Some(assets) = v.get("assets").and_then(Value::as_array) {
        for item in assets {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let dl_url = item
                .get("browser_download_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if name == expected_zip_name {
                if !is_allowed_download_url_inner(dl_url, allow_loopback) {
                    return Err("安装包下载 URL 不在允许白名单内".to_string());
                }
                asset_name = name.to_string();
                asset_url = dl_url.to_string();
            } else if name == expected_sha_name {
                if !is_allowed_download_url_inner(dl_url, allow_loopback) {
                    return Err("SHA-256 校验文件 URL 不在允许白名单内".to_string());
                }
                sha256_url = dl_url.to_string();
            }
        }
    }

    if has_update && (asset_url.is_empty() || sha256_url.is_empty()) {
        return Err(format!(
            "Release {} 缺少 {} 或对应 .sha256 资产",
            tag_name, expected_zip_name
        ));
    }

    Ok(ParsedRelease {
        tag_name,
        has_update,
        release_url,
        published_at,
        notes_preview,
        asset_name,
        asset_url,
        sha256_url,
    })
}

pub fn locate_app_bundle_from_path(exe_path: &Path) -> Option<PathBuf> {
    let macos_dir = exe_path.parent()?;
    if macos_dir.file_name().and_then(|s| s.to_str()) != Some("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name().and_then(|s| s.to_str()) != Some("Contents") {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    if app_dir.extension().and_then(|s| s.to_str()) != Some("app") {
        return None;
    }
    Some(app_dir.to_path_buf())
}

fn locate_current_app_bundle() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前可执行路径: {}", e))?;
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    let Some(app_dir) = locate_app_bundle_from_path(&exe) else {
        return Err("非 .app 包运行态，请使用 build-app.sh 安装".to_string());
    };
    if !app_dir.is_dir() {
        return Err("非 .app 包运行态，请使用 build-app.sh 安装".to_string());
    }
    Ok(app_dir)
}

fn ensure_parent_dir_writable(app_dir: &Path) -> Result<(), String> {
    let parent = app_dir
        .parent()
        .ok_or_else(|| "无法定位 .app 父目录".to_string())?;
    if !parent.is_dir() {
        return Err(format!("目标父目录不存在: {}", parent.display()));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = parent.join(format!(".kuroshio-write-probe.{}.{}", std::process::id(), nanos));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|e| format!("无权写入应用目录 {}: {}", parent.display(), e))?;
    let _ = f.flush();
    drop(f);
    let _ = fs::remove_file(&probe);
    Ok(())
}

fn escape_curl_cfg(s: &str) -> Result<String, String> {
    if s.contains('\r') || s.contains('\n') || s.contains('\0') {
        return Err("请求参数含非法控制字符".to_string());
    }
    Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn is_loopback_target(url: &str) -> bool {
    url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:")
}

fn resolve_api_url(update_repo: &str) -> Result<String, String> {
    if let Ok(override_url) = std::env::var("KUROSHIO_UPDATE_API_URL") {
        let trimmed = override_url.trim();
        if !trimmed.is_empty() {
            if !is_allowed_api_url(trimmed) {
                return Err("KUROSHIO_UPDATE_API_URL 不在允许白名单内".to_string());
            }
            return Ok(trimmed.to_string());
        }
    }
    let repo = sanitize_update_repo(update_repo);
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo);
    if !is_allowed_api_url(&url) {
        return Err("构造的更新 API URL 非法".to_string());
    }
    Ok(url)
}

fn parse_curl_response_headers(raw: &str) -> (u16, Option<String>) {
    let mut status: u16 = 0;
    let mut location: Option<String> = None;
    for block in raw.split("\r\n\r\n") {
        let trimmed = block.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut lines = trimmed.lines();
        if let Some(first) = lines.next() {
            if first.starts_with("HTTP/") {
                if let Some(code) = first.split_whitespace().nth(1).and_then(|s| s.parse().ok()) {
                    status = code;
                    location = None;
                }
                for ln in lines {
                    if let Some((k, v)) = ln.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("location") {
                            let val = v.trim();
                            if !val.is_empty() {
                                location = Some(val.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    // 兼容仅 LF 分隔的响应头
    if status == 0 {
        for block in raw.split("\n\n") {
            let mut lines = block.trim().lines();
            if let Some(first) = lines.next() {
                if first.starts_with("HTTP/") {
                    if let Some(code) =
                        first.split_whitespace().nth(1).and_then(|s| s.parse().ok())
                    {
                        status = code;
                        location = None;
                    }
                    for ln in lines {
                        if let Some((k, v)) = ln.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("location") {
                                let val = v.trim();
                                if !val.is_empty() {
                                    location = Some(val.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (status, location)
}

fn validate_redirect_target<F>(
    initial_url: &str,
    resolved: &str,
    validator: &F,
) -> Result<(), String>
where
    F: Fn(&str) -> bool,
{
    if initial_url.starts_with("https://") && !resolved.starts_with("https://") {
        return Err("拒绝从 HTTPS 降级重定向至非 HTTPS（不在允许白名单内）".to_string());
    }
    if !validator(resolved) {
        return Err("重定向目标不在允许白名单内".to_string());
    }
    Ok(())
}

async fn run_curl_single_hop(
    url: &str,
    out_file: &Path,
    hdr_file: &Path,
    proxy_addr: Option<&str>,
    accept_header: Option<&str>,
    max_filesize: u64,
    timeout_sec: u64,
    allow_loopback: bool,
) -> Result<(u16, Option<String>), String> {
    let proto = if url.starts_with("https://") {
        "=https"
    } else if allow_loopback && is_loopback_target(url) {
        "=http"
    } else {
        return Err("拒绝非 HTTPS 请求（不在允许白名单内）".to_string());
    };

    let mut cfg = format!(
        "url = \"{}\"\noutput = \"{}\"\ndump-header = \"{}\"\nmax-time = {}\nconnect-timeout = 10\nmax-filesize = {}\nsilent\nshow-error\n",
        escape_curl_cfg(url)?,
        escape_curl_cfg(&out_file.to_string_lossy())?,
        escape_curl_cfg(&hdr_file.to_string_lossy())?,
        timeout_sec,
        max_filesize
    );
    cfg.push_str(&format!(
        "user-agent = \"kuroshio-gatewayd/{}\"\n",
        escape_curl_cfg(VERSION)?
    ));
    if let Some(accept) = accept_header {
        cfg.push_str(&format!(
            "header = \"Accept: {}\"\n",
            escape_curl_cfg(accept)?
        ));
    }
    if let Some(proxy) = proxy_addr {
        cfg.push_str(&format!("proxy = \"{}\"\n", escape_curl_cfg(proxy)?));
    } else {
        cfg.push_str("noproxy = \"*\"\n");
    }

    let mut child = Command::new("/usr/bin/curl")
        .args(["--proto", proto, "-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动 curl 失败: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }

    let output = tokio::time::timeout(
        Duration::from_secs(timeout_sec + 5),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| "curl 请求超时".to_string())?
    .map_err(|e| format!("执行 curl 失败: {}", e))?;

    if !output.status.success() {
        let err_txt = sanitize_log_text(&String::from_utf8_lossy(&output.stderr));
        return Err(if err_txt.trim().is_empty() {
            format!("curl 退出码 {}", output.status.code().unwrap_or(-1))
        } else {
            format!("curl 失败: {}", err_txt.trim())
        });
    }

    let hdr_txt = fs::read_to_string(hdr_file).unwrap_or_default();
    let (status, location) = parse_curl_response_headers(&hdr_txt);
    Ok((status, location))
}

async fn curl_fetch_with_whitelist<F>(
    initial_url: &str,
    dest_path: &Path,
    smart_port: u16,
    accept_header: Option<&str>,
    max_filesize: u64,
    timeout_sec: u64,
    allow_loopback: bool,
    validator: F,
) -> Result<(), String>
where
    F: Fn(&str) -> bool,
{
    if !validator(initial_url) {
        return Err("请求目标不在允许白名单内".to_string());
    }
    let try_modes: Vec<Option<String>> = if allow_loopback && is_loopback_target(initial_url) {
        vec![None]
    } else {
        vec![Some(format!("http://127.0.0.1:{}", smart_port)), None]
    };

    let mut last_err = String::from("下载失败");
    for proxy_opt in try_modes {
        let mut current_url = initial_url.to_string();
        let mut ok_mode = false;

        for hop in 0..=MAX_REDIRECTS {
            if !validator(&current_url) {
                return Err(format!(
                    "重定向目标不在允许白名单内: {}",
                    sanitize_log_text(&current_url)
                ));
            }
            let hdr_path = dest_path.with_extension(format!("hdr.{}", std::process::id()));
            let _ = fs::remove_file(dest_path);
            let _ = fs::remove_file(&hdr_path);
            let res = run_curl_single_hop(
                &current_url,
                dest_path,
                &hdr_path,
                proxy_opt.as_deref(),
                accept_header,
                max_filesize,
                timeout_sec,
                allow_loopback,
            )
            .await;
            let _ = fs::remove_file(&hdr_path);

            match res {
                Ok((status, loc_opt)) if matches!(status, 301 | 302 | 303 | 307 | 308) => {
                    if hop == MAX_REDIRECTS {
                        last_err = "重定向次数超过上限".to_string();
                        break;
                    }
                    let Some(loc) = loc_opt else {
                        last_err = format!("HTTP {} 缺少 Location 响应头", status);
                        break;
                    };
                    let resolved = Url::parse(&current_url)
                        .and_then(|base| base.join(&loc))
                        .map(|u| u.to_string())
                        .map_err(|e| format!("解析重定向 URL 失败: {}", e))?;
                    if let Err(e) = validate_redirect_target(initial_url, &resolved, &validator) {
                        let _ = fs::remove_file(dest_path);
                        return Err(e);
                    }
                    current_url = resolved;
                    continue;
                }
                Ok((status, _)) if (200..300).contains(&status) => {
                    if let Ok(meta) = fs::metadata(dest_path) {
                        if meta.len() > max_filesize {
                            let _ = fs::remove_file(dest_path);
                            return Err("响应体积超过安全上限".to_string());
                        }
                    }
                    let _ = fs::set_permissions(dest_path, fs::Permissions::from_mode(0o600));
                    ok_mode = true;
                    break;
                }
                Ok((status, _)) => {
                    let _ = fs::remove_file(dest_path);
                    last_err = format!("服务器返回 HTTP {}", status);
                    break;
                }
                Err(e) => {
                    let _ = fs::remove_file(dest_path);
                    last_err = e;
                    break;
                }
            }
        }

        if ok_mode {
            return Ok(());
        }
    }
    Err(last_err)
}

fn temp_file_path(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), nanos))
}

fn now_ts() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub async fn check_for_updates(state: Arc<AppState>, manual: bool) -> UpdateState {
    let api_url = match resolve_api_url(&state.cfg.client.update_repo) {
        Ok(u) => u,
        Err(msg) => {
            if manual {
                state.updater.log.warn("updater", &msg);
            }
            return state.updater.update(|s| {
                s.state = "failed".to_string();
                s.error = msg.clone();
                s.message = msg;
                s.checked_at = now_ts();
            });
        }
    };
    check_for_updates_with_api(state, &api_url, expected_zip_asset_name(), manual).await
}

pub async fn check_for_updates_with_api(
    state: Arc<AppState>,
    api_url: &str,
    expected_zip: &str,
    manual: bool,
) -> UpdateState {
    check_for_updates_with_api_inner(state, api_url, expected_zip, manual, false).await
}

async fn check_for_updates_with_api_inner(
    state: Arc<AppState>,
    api_url: &str,
    expected_zip: &str,
    manual: bool,
    allow_loopback: bool,
) -> UpdateState {
    if !is_allowed_api_url_inner(api_url, allow_loopback) {
        let msg = "更新 API URL 不在允许白名单内".to_string();
        return state.updater.update(|s| {
            s.state = "failed".to_string();
            s.error = msg.clone();
            s.message = msg;
            s.checked_at = now_ts();
        });
    }

    if state
        .updater
        .op_in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return state.updater.snapshot();
    }
    let _guard = OpGuard(&state.updater.op_in_flight);

    let prev = state.updater.snapshot();
    state.updater.update(|s| {
        s.current_version = VERSION.to_string();
        s.state = "checking".to_string();
        s.message = "正在检查新版本…".to_string();
        s.error.clear();
    });

    let tmp_json = temp_file_path("kuroshio-update-api");
    let fetch_res = curl_fetch_with_whitelist(
        api_url,
        &tmp_json,
        state.cfg.smart_port,
        Some("application/vnd.github+json"),
        MAX_API_BYTES,
        15,
        allow_loopback,
        |u| is_allowed_api_url_inner(u, allow_loopback),
    )
    .await;

    let body_res = match fetch_res {
        Ok(()) => fs::read_to_string(&tmp_json).map_err(|e| format!("读取更新响应失败: {}", e)),
        Err(e) => Err(e),
    };
    let _ = fs::remove_file(&tmp_json);

    let parsed = match body_res {
        Ok(body) => parse_release_json_inner(VERSION, &body, expected_zip, allow_loopback),
        Err(e) => Err(e),
    };

    match parsed {
        Ok(rel) => {
            let checked_at = now_ts();
            let updated = state.updater.update(|s| {
                s.current_version = VERSION.to_string();
                s.latest_version = rel.tag_name.clone();
                s.has_update = rel.has_update;
                s.release_url = rel.release_url;
                s.published_at = rel.published_at;
                s.notes_preview = rel.notes_preview;
                s.asset_name = rel.asset_name;
                s.asset_url = rel.asset_url;
                s.sha256_url = rel.sha256_url;
                s.checked_at = checked_at;
                s.error.clear();
                if rel.has_update {
                    s.state = "available".to_string();
                    s.message = format!("发现新版本 {}", rel.tag_name);
                } else {
                    s.state = "up_to_date".to_string();
                    s.message = format!("当前已是最新版本 v{}", VERSION);
                }
            });
            if rel.has_update {
                state.updater.log.info(
                    "updater",
                    format!(
                        "发现新版本 {}（当前 v{}，asset={}）",
                        rel.tag_name, VERSION, updated.asset_name
                    ),
                );
            } else if manual {
                state
                    .updater
                    .log
                    .info("updater", format!("当前已是最新版本 v{}", VERSION));
            }
            updated
        }
        Err(err) => {
            let safe_err = sanitize_log_text(&err);
            state
                .updater
                .log
                .warn("updater", format!("检查更新失败: {}", safe_err));
            state.updater.update(|s| {
                // 静默检查失败且此前已有可用更新时保留更新信息，但手动检查明确展示失败
                if !manual && prev.has_update {
                    s.state = "available".to_string();
                    s.message = prev.message.clone();
                    s.error = safe_err;
                } else {
                    s.state = "failed".to_string();
                    s.error = safe_err.clone();
                    s.message = format!("检查更新失败：{}", safe_err);
                }
                s.checked_at = now_ts();
            })
        }
    }
}

pub fn run(state: Arc<AppState>) -> impl std::future::Future<Output = ()> + Send {
    async move {
        if state.cfg.no_gui_env {
            return;
        }
        let mut rx = state.shutdown_rx.clone();
        tokio::select! {
            _ = tokio::time::sleep(INITIAL_CHECK_DELAY) => {}
            _ = rx.changed() => {
                if *rx.borrow() {
                    return;
                }
            }
        }
        check_for_updates(state.clone(), false).await;

        let mut ticker = tokio::time::interval(CHECK_INTERVAL);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    check_for_updates(state.clone(), false).await;
                }
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

pub fn start_install_update_async(state: Arc<AppState>) -> bool {
    if state.updater.op_in_flight.load(Ordering::SeqCst) {
        return false;
    }
    tokio::spawn(async move {
        let _ = install_update(state).await;
    });
    true
}

fn ensure_dir_0700(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("创建目录失败 {}: {}", dir.display(), e))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("设置目录权限失败 {}: {}", dir.display(), e))?;
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

async fn run_cmd_checked(program: &str, args: &[&str], label: &str) -> Result<(), String> {
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        Command::new(program).args(args).output(),
    )
    .await
    .map_err(|_| format!("{} 超时", label))?
    .map_err(|e| format!("执行 {} 失败: {}", label, e))?;
    if !out.status.success() {
        let stderr = sanitize_log_text(&String::from_utf8_lossy(&out.stderr));
        return Err(if stderr.trim().is_empty() {
            format!("{} 失败 (code={})", label, out.status.code().unwrap_or(-1))
        } else {
            format!("{} 失败: {}", label, stderr.trim())
        });
    }
    Ok(())
}

pub fn apply_update_script_body() -> &'static str {
    r#"#!/bin/sh
set -u

TARGET_APP="$1"
STAGED_APP="$2"
WORK_DIR="$3"
PARENT_PID="$4"
DAEMON_PID="$5"
LAST_UPDATE_JSON="$6"
PENDING_JSON="$7"
NEW_VERSION="$8"
PREV_VERSION="$9"
BACKUP_APP="${TARGET_APP}.bak"
LOG_FILE="$(dirname "$LAST_UPDATE_JSON")/updater.log"

log() {
  printf '%s [updater] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE" 2>/dev/null || true
}

cleanup() {
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

wait_exit() {
  pid="$1"
  if [ -z "$pid" ] || [ "$pid" -le 1 ] 2>/dev/null; then
    return 0
  fi
  i=0
  while [ "$i" -lt 60 ]; do
    if ! kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  return 1
}

rollback() {
  reason="$1"
  log "替换失败(${reason})，执行自动回滚"
  if [ -d "$BACKUP_APP" ]; then
    rm -rf "$TARGET_APP" 2>/dev/null || true
    mv "$BACKUP_APP" "$TARGET_APP" 2>/dev/null || true
  fi
  /usr/bin/open -g -a "$TARGET_APP" >/dev/null 2>&1 || true
  exit 1
}

# 给 GUI 留出短暂窗口刷新「正在重启」状态
sleep 0.4

log "开始替换: ${PREV_VERSION} -> ${NEW_VERSION}, target=${TARGET_APP}"

# 先关闭父 GUI App，避免把主动退出误判为 daemon 崩溃
if [ -n "$PARENT_PID" ] && [ "$PARENT_PID" -gt 1 ] 2>/dev/null; then
  kill -TERM "$PARENT_PID" 2>/dev/null || true
  wait_exit "$PARENT_PID" || true
fi

if [ -n "$DAEMON_PID" ] && [ "$DAEMON_PID" -gt 1 ] 2>/dev/null && kill -0 "$DAEMON_PID" 2>/dev/null; then
  kill -TERM "$DAEMON_PID" 2>/dev/null || true
  wait_exit "$DAEMON_PID" || true
fi

if [ -n "$PARENT_PID" ] && [ "$PARENT_PID" -gt 1 ] 2>/dev/null && kill -0 "$PARENT_PID" 2>/dev/null; then
  kill -KILL "$PARENT_PID" 2>/dev/null || true
  sleep 0.2
fi

if [ -n "$DAEMON_PID" ] && [ "$DAEMON_PID" -gt 1 ] 2>/dev/null && kill -0 "$DAEMON_PID" 2>/dev/null; then
  kill -KILL "$DAEMON_PID" 2>/dev/null || true
  sleep 0.2
fi

if [ ! -d "$STAGED_APP" ]; then
  log "暂存新版目录不存在，取消替换"
  /usr/bin/open -g -a "$TARGET_APP" >/dev/null 2>&1 || true
  exit 1
fi

rm -rf "$BACKUP_APP" 2>/dev/null || true

if ! mv "$TARGET_APP" "$BACKUP_APP"; then
  log "移动旧版至备份路径失败"
  /usr/bin/open -g -a "$TARGET_APP" >/dev/null 2>&1 || true
  exit 1
fi

if ! /usr/bin/ditto "$STAGED_APP" "$TARGET_APP"; then
  rollback "ditto 复制新版失败"
fi

if ! /usr/bin/xattr -cr "$TARGET_APP"; then
  rollback "xattr 清理失败"
fi

if ! /usr/bin/codesign --verify --deep --strict "$TARGET_APP" >/dev/null 2>&1; then
  rollback "codesign 验签失败"
fi

rm -rf "$BACKUP_APP" 2>/dev/null || true
if [ -f "$PENDING_JSON" ]; then
  chmod 600 "$PENDING_JSON" 2>/dev/null || true
  mv "$PENDING_JSON" "$LAST_UPDATE_JSON" 2>/dev/null || true
fi

log "替换成功，正在后台启动新版: ${TARGET_APP}"
/usr/bin/open -g -a "$TARGET_APP" >/dev/null 2>&1 || true
exit 0
"#
}

fn fail_install(state: &Arc<AppState>, work_dir: Option<&Path>, msg: impl Into<String>) -> Result<(), String> {
    if let Some(dir) = work_dir {
        let _ = fs::remove_dir_all(dir);
    }
    let err = sanitize_log_text(&msg.into());
    state.updater.log.error("updater", format!("安装更新失败: {}", err));
    state.updater.update(|s| {
        s.state = "failed".to_string();
        s.error = err.clone();
        s.message = err.clone();
    });
    Err(err)
}

pub async fn install_update(state: Arc<AppState>) -> Result<(), String> {
    if state.updater.op_in_flight.load(Ordering::SeqCst) {
        return Err("更新任务正在进行中".to_string());
    }

    let mut snap = state.updater.snapshot();
    if !snap.has_update || snap.asset_url.is_empty() || snap.sha256_url.is_empty() {
        snap = check_for_updates(state.clone(), true).await;
        if !snap.has_update {
            if snap.state == "failed" {
                return Err(snap.error);
            }
            return Ok(());
        }
    }

    if state
        .updater
        .op_in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("更新任务正在进行中".to_string());
    }
    let _guard = OpGuard(&state.updater.op_in_flight);

    // 安全门禁：版本号与下载 URL 白名单
    if !is_valid_version_tag(&snap.latest_version) {
        return fail_install(&state, None, format!("非法版本号: {}", snap.latest_version));
    }
    if !is_newer_version(VERSION, &snap.latest_version) {
        state.updater.update(|s| {
            s.has_update = false;
            s.state = "up_to_date".to_string();
            s.message = format!("当前已是最新版本 v{}", VERSION);
            s.error.clear();
        });
        return Ok(());
    }
    if !is_allowed_download_url(&snap.asset_url) || !is_allowed_download_url(&snap.sha256_url) {
        return fail_install(&state, None, "下载链接未通过域名白名单校验");
    }

    // 在下载前提前检查运行态，避免白下载大包
    let target_app = match locate_current_app_bundle() {
        Ok(p) => p,
        Err(e) => return fail_install(&state, None, e),
    };
    if let Err(e) = ensure_parent_dir_writable(&target_app) {
        return fail_install(&state, None, e);
    }

    let updates_root = expand_home("~/.local/state/kuroshio-gateway/updates");
    let work_dir = updates_root.join(&snap.latest_version);
    if let Err(e) = ensure_dir_0700(&updates_root) {
        return fail_install(&state, None, e);
    }
    let _ = fs::remove_dir_all(&work_dir);
    if let Err(e) = ensure_dir_0700(&work_dir) {
        return fail_install(&state, Some(&work_dir), e);
    }

    let zip_name = if snap.asset_name.is_empty() {
        expected_zip_asset_name().to_string()
    } else {
        snap.asset_name.clone()
    };
    if zip_name.contains('/') || zip_name.contains("..") {
        return fail_install(&state, Some(&work_dir), "资产文件名非法");
    }
    let zip_path = work_dir.join(&zip_name);
    let sha_path = work_dir.join(format!("{}.sha256", zip_name));

    state.updater.update(|s| {
        s.state = "downloading".to_string();
        s.message = format!("正在下载 {}…", snap.latest_version);
        s.error.clear();
    });
    state
        .updater
        .log
        .info("updater", format!("开始下载更新包 {} ({})", snap.latest_version, zip_name));

    if let Err(e) = curl_fetch_with_whitelist(
        &snap.sha256_url,
        &sha_path,
        state.cfg.smart_port,
        None,
        MAX_SHA256_BYTES,
        30,
        false,
        is_allowed_download_url,
    )
    .await
    {
        return fail_install(&state, Some(&work_dir), format!("下载 SHA-256 校验文件失败: {}", e));
    }
    if let Err(e) = curl_fetch_with_whitelist(
        &snap.asset_url,
        &zip_path,
        state.cfg.smart_port,
        None,
        MAX_ZIP_BYTES,
        180,
        false,
        is_allowed_download_url,
    )
    .await
    {
        return fail_install(&state, Some(&work_dir), format!("下载更新包失败: {}", e));
    }

    state.updater.update(|s| {
        s.state = "verifying".to_string();
        s.message = "正在校验 SHA-256 完整性…".to_string();
        s.error.clear();
    });

    let sha_text = match fs::read_to_string(&sha_path) {
        Ok(t) => t,
        Err(e) => return fail_install(&state, Some(&work_dir), format!("读取 SHA-256 文件失败: {}", e)),
    };
    if let Err(e) = verify_sha256_file(&zip_path, &sha_text) {
        return fail_install(&state, Some(&work_dir), e);
    }

    let extracted_dir = work_dir.join("extracted");
    if let Err(e) = ensure_dir_0700(&extracted_dir) {
        return fail_install(&state, Some(&work_dir), e);
    }
    let zip_s = zip_path.to_string_lossy().into_owned();
    let ext_s = extracted_dir.to_string_lossy().into_owned();
    if let Err(e) = run_cmd_checked("/usr/bin/ditto", &["-x", "-k", &zip_s, &ext_s], "解压更新包").await
    {
        return fail_install(&state, Some(&work_dir), e);
    }

    let staged_app = extracted_dir.join(APP_BUNDLE_NAME);
    let staged_gui = staged_app.join("Contents/MacOS/KuroshioGateway");
    let staged_daemon = staged_app.join("Contents/MacOS/kuroshio-gatewayd");
    if !staged_app.is_dir() || !is_executable_file(&staged_gui) || !is_executable_file(&staged_daemon)
    {
        return fail_install(&state, Some(&work_dir), "更新包结构异常，缺少可执行主程序或引擎");
    }

    state.updater.update(|s| {
        s.state = "verifying".to_string();
        s.message = "正在校验应用签名…".to_string();
    });

    let staged_s = staged_app.to_string_lossy().into_owned();
    if let Err(e) = run_cmd_checked("/usr/bin/xattr", &["-cr", &staged_s], "清理隔离属性").await {
        return fail_install(&state, Some(&work_dir), e);
    }
    if let Err(e) = run_cmd_checked(
        "/usr/bin/codesign",
        &["--verify", "--deep", "--strict", &staged_s],
        "校验代码签名",
    )
    .await
    {
        return fail_install(&state, Some(&work_dir), e);
    }

    state.updater.update(|s| {
        s.state = "installing".to_string();
        s.message = "准备原子替换应用…".to_string();
    });

    let last_update_json = expand_home("~/.local/state/kuroshio-gateway/last-update.json");
    let pending_json = work_dir.join("last-update.pending.json");
    let meta = json!({
        "from_version": format!("v{}", VERSION),
        "to_version": snap.latest_version,
        "updated_at": now_ts(),
        "target": target_app.to_string_lossy(),
    });
    if let Err(e) = atomic_write_bytes(
        &pending_json,
        &serde_json::to_vec_pretty(&meta).unwrap_or_default(),
        0o600,
    ) {
        return fail_install(&state, Some(&work_dir), format!("写入更新记录失败: {}", e));
    }

    let script_path = work_dir.join("apply-update.sh");
    if let Err(e) = atomic_write_bytes(&script_path, apply_update_script_body().as_bytes(), 0o700) {
        return fail_install(&state, Some(&work_dir), format!("生成替换脚本失败: {}", e));
    }

    state.updater.update(|s| {
        s.state = "restarting".to_string();
        s.message = format!("即将重启至 {}…", snap.latest_version);
    });
    state.updater.log.info(
        "updater",
        format!(
            "校验通过，启动后台原子替换脚本: {} -> {} ({})",
            VERSION,
            snap.latest_version,
            target_app.display()
        ),
    );

    let parent_pid = state.cfg.parent_pid.unwrap_or(0).to_string();
    let daemon_pid = std::process::id().to_string();
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg(&script_path)
        .arg(&target_app)
        .arg(&staged_app)
        .arg(&work_dir)
        .arg(&parent_pid)
        .arg(&daemon_pid)
        .arg(&last_update_json)
        .arg(&pending_json)
        .arg(&snap.latest_version)
        .arg(format!("v{}", VERSION))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    if let Err(e) = cmd.spawn() {
        return fail_install(&state, Some(&work_dir), format!("启动替换脚本失败: {}", e));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn version_tag_and_semver_comparison() {
        assert!(is_valid_version_tag("v1.3.8"));
        assert!(is_valid_version_tag("v2.0.0-rc.1"));
        assert!(is_valid_version_tag("v10.20.30-alpha1"));
        assert!(!is_valid_version_tag("1.3.8"));
        assert!(!is_valid_version_tag("v1.3"));
        assert!(!is_valid_version_tag("v1.3.8-"));
        assert!(!is_valid_version_tag("v1.3.8-a..b"));
        assert!(!is_valid_version_tag("v1.3.8;rm -rf /"));
        assert!(!is_valid_version_tag("../v1.3.8"));

        assert!(is_newer_version("1.3.7", "v1.3.8"));
        assert!(is_newer_version("v1.3.7", "v1.4.0"));
        assert!(is_newer_version("1.3.7", "v2.0.0-beta.1"));
        assert!(is_newer_version("1.4.0-rc.1", "v1.4.0"));
        assert!(is_newer_version("1.4.0-rc.2", "v1.4.0-rc.10"));
        assert!(!is_newer_version("1.3.7", "v1.3.7"));
        assert!(!is_newer_version("1.3.8", "v1.3.7"));
        assert!(!is_newer_version("1.4.0", "v1.4.0-rc.1"));
        assert!(!is_newer_version("1.3.7", "1.3.8"));
    }

    #[test]
    fn update_repo_validation() {
        assert_eq!(sanitize_update_repo("ZiPengWei/kuroshio"), "ZiPengWei/kuroshio");
        assert_eq!(sanitize_update_repo("org_1/repo-2.0"), "org_1/repo-2.0");
        assert_eq!(sanitize_update_repo("../evil/repo"), DEFAULT_UPDATE_REPO);
        assert_eq!(sanitize_update_repo("owner/repo/extra"), DEFAULT_UPDATE_REPO);
        assert_eq!(sanitize_update_repo("bad repo"), DEFAULT_UPDATE_REPO);
        assert_eq!(sanitize_update_repo(""), DEFAULT_UPDATE_REPO);
    }

    #[test]
    fn url_whitelist_prevents_ssrf() {
        // 生产模式：API URL 严格锁定 https://api.github.com/（默认 443 端口），严禁回环 HTTP 与第三方 HTTPS 域名
        assert!(is_allowed_api_url("https://api.github.com/repos/ZiPengWei/kuroshio/releases/latest"));
        assert!(is_allowed_api_url("https://api.github.com:443/repos/ZiPengWei/kuroshio/releases/latest"));
        assert!(!is_allowed_api_url("https://evil.example.com/repos/ZiPengWei/kuroshio/releases/latest"));
        assert!(!is_allowed_api_url("https://api.github.com.evil.com/releases/latest"));
        assert!(!is_allowed_api_url("https://api.github.com:8443/releases/latest"));
        assert!(!is_allowed_api_url("http://api.github.com/releases/latest"));
        assert!(!is_allowed_api_url("http://127.0.0.1:8080/releases/latest"));
        assert!(!is_allowed_api_url("http://localhost:12345/api"));
        assert!(!is_allowed_api_url("http://127.0.0.1:80@evil.com/releases/latest"));
        assert!(!is_allowed_api_url("http://example.com/releases/latest"));
        assert!(!is_allowed_api_url("file:///etc/passwd"));
        assert!(!is_allowed_api_url("http://127.0.0.1.evil.com:8080/x"));
        assert!(!is_allowed_api_url("https://user:pass@api.github.com/x"));
        assert!(!is_allowed_api_url("https://api.github.com/a\nurl=http://evil"));

        // 测试模式允许经严格解析的回环 HTTP，但仍拒绝第三方 HTTPS 与 userinfo 伪造
        assert!(is_allowed_api_url_inner("http://127.0.0.1:8080/releases/latest", true));
        assert!(is_allowed_api_url_inner("http://localhost:12345/api", true));
        assert!(!is_allowed_api_url_inner("http://127.0.0.1:80@evil.com/x", true));
        assert!(!is_allowed_api_url_inner("https://evil.example.com/releases/latest", true));

        // 生产模式：下载 URL 仅限 GitHub HTTPS 白名单域名，严禁回环 HTTP
        assert!(is_allowed_download_url("https://github.com/ZiPengWei/kuroshio/releases/download/v1.4.0/Kuroshio-Gateway-macOS-arm64.zip"));
        assert!(is_allowed_download_url("https://github.com:443/ZiPengWei/kuroshio/releases/download/v1.4.0/app.zip"));
        assert!(is_allowed_download_url("https://objects.githubusercontent.com/github-production-release-asset-1/test.zip"));
        assert!(is_allowed_download_url("https://release-assets.githubusercontent.com/a/b.zip"));
        assert!(!is_allowed_download_url("http://127.0.0.1:54321/app.zip"));
        assert!(!is_allowed_download_url("http://localhost:54321/app.zip"));
        assert!(!is_allowed_download_url("http://127.0.0.1:80@evil.com/app.zip"));
        assert!(!is_allowed_download_url("https://github.com.evil.com/app.zip"));
        assert!(!is_allowed_download_url("https://evil.example.com/app.zip"));
        assert!(!is_allowed_download_url("https://api.github.com/app.zip"));
        assert!(!is_allowed_download_url("http://github.com/app.zip"));
        assert!(!is_allowed_download_url("https://github.com:8443/app.zip"));
        assert!(!is_allowed_download_url("https://user@github.com/app.zip"));
        assert!(!is_allowed_download_url("http://169.254.169.254/latest/meta-data"));

        // 即使在测试回环白名单开启时，HTTPS 起始请求也严禁降级重定向至 http://127.0.0.1
        assert!(validate_redirect_target(
            "https://github.com/ZiPengWei/kuroshio/releases/download/v1.4.0/app.zip",
            "http://127.0.0.1:8080/app.zip",
            &|u| is_allowed_download_url_inner(u, true)
        )
        .is_err());
        assert!(validate_redirect_target(
            "https://github.com/ZiPengWei/kuroshio/releases/download/v1.4.0/app.zip",
            "https://objects.githubusercontent.com/github-production-release-asset-1/app.zip",
            &is_allowed_download_url
        )
        .is_ok());
    }

    #[test]
    fn parse_release_json_and_sha256_verification() {
        let long_notes = "中".repeat(950);
        let body = json!({
            "tag_name": "v1.4.0",
            "html_url": "https://github.com/ZiPengWei/kuroshio/releases/tag/v1.4.0",
            "published_at": "2026-12-25T06:00:00Z",
            "body": long_notes,
            "assets": [
                {
                    "name": "Kuroshio-Gateway-macOS-arm64.zip",
                    "browser_download_url": "https://github.com/ZiPengWei/kuroshio/releases/download/v1.4.0/Kuroshio-Gateway-macOS-arm64.zip"
                },
                {
                    "name": "Kuroshio-Gateway-macOS-arm64.zip.sha256",
                    "browser_download_url": "https://github.com/ZiPengWei/kuroshio/releases/download/v1.4.0/Kuroshio-Gateway-macOS-arm64.zip.sha256"
                },
                {
                    "name": "Kuroshio-Gateway-macOS-x86_64.zip",
                    "browser_download_url": "https://github.com/ZiPengWei/kuroshio/releases/download/v1.4.0/Kuroshio-Gateway-macOS-x86_64.zip"
                },
                {
                    "name": "Kuroshio-Gateway-macOS-x86_64.zip.sha256",
                    "browser_download_url": "https://github.com/ZiPengWei/kuroshio/releases/download/v1.4.0/Kuroshio-Gateway-macOS-x86_64.zip.sha256"
                }
            ]
        })
        .to_string();

        let parsed =
            parse_release_json("1.3.7", &body, "Kuroshio-Gateway-macOS-arm64.zip").unwrap();
        assert!(parsed.has_update);
        assert_eq!(parsed.tag_name, "v1.4.0");
        assert_eq!(parsed.notes_preview.chars().count(), 800);
        assert!(parsed.asset_url.ends_with("arm64.zip"));
        assert!(parsed.sha256_url.ends_with("arm64.zip.sha256"));

        let parsed_x64 =
            parse_release_json("1.3.7", &body, "Kuroshio-Gateway-macOS-x86_64.zip").unwrap();
        assert!(parsed_x64.asset_url.ends_with("x86_64.zip"));

        // 拒绝非法下载域名
        let bad_body = body.replace("https://github.com/ZiPengWei", "https://evil.example.com/ZiPengWei");
        assert!(parse_release_json("1.3.7", &bad_body, "Kuroshio-Gateway-macOS-arm64.zip").is_err());

        // SHA-256 通过与 1 字节篡改拒绝
        let tmp = temp_file_path("kuroshio-sha-test");
        fs::write(&tmp, b"hello kuroshio update").unwrap();
        let digest = {
            let mut h = Sha256::new();
            h.update(b"hello kuroshio update");
            h.finalize()
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>()
        };
        let sha_line = format!("{}  Kuroshio-Gateway-macOS-arm64.zip\n", digest);
        assert!(verify_sha256_file(&tmp, &sha_line).is_ok());

        fs::write(&tmp, b"hello kuroshio updatE").unwrap();
        assert!(verify_sha256_file(&tmp, &sha_line).is_err());
        assert!(verify_sha256_file(&tmp, "not-a-hash  file.zip").is_err());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn locate_app_bundle_handles_spaces_and_non_bundle() {
        let std_app = Path::new("/Applications/Kuroshio Gateway.app/Contents/MacOS/kuroshio-gatewayd");
        assert_eq!(
            locate_app_bundle_from_path(std_app),
            Some(PathBuf::from("/Applications/Kuroshio Gateway.app"))
        );

        let spaced = Path::new("/tmp/test user/我的应用/Kuroshio Gateway.app/Contents/MacOS/kuroshio-gatewayd");
        assert_eq!(
            locate_app_bundle_from_path(spaced),
            Some(PathBuf::from("/tmp/test user/我的应用/Kuroshio Gateway.app"))
        );

        let dev_bin = Path::new("/opt/kuroshio/target/release/kuroshio-gatewayd");
        assert_eq!(locate_app_bundle_from_path(dev_bin), None);
    }

    #[test]
    fn apply_script_passes_shell_syntax_check() {
        let tmp = temp_file_path("kuroshio-script-check");
        fs::write(&tmp, apply_update_script_body()).unwrap();
        let status = std::process::Command::new("/bin/sh")
            .args(["-n"])
            .arg(&tmp)
            .status()
            .unwrap();
        let _ = fs::remove_file(&tmp);
        assert!(status.success());
    }

    fn make_test_state() -> Arc<AppState> {
        let log = Arc::new(LogHub::new(None));
        let cfg = crate::RuntimeConfig {
            client: crate::ClientConfigFile::default(),
            host: "127.0.0.1".to_string(),
            smart_port: 0,
            accel_port: 0,
            hedge_addr: None,
            hedge_delay_sec: 1.0,
            fixed_upstream: None,
            parent_pid: None,
            auto_gzip: true,
            flush_once: false,
            no_log_file: true,
            no_gui_env: true,
        };
        let (tx, rx) = tokio::sync::watch::channel(false);
        Arc::new(AppState {
            smart: Arc::new(crate::smart_proxy::UpstreamManager::new(&cfg, log.clone())),
            accel: Arc::new(crate::ai_accel::AiAccelState::new(
                None,
                true,
                &cfg.client.route_aliases,
                log.clone(),
            )),
            guard: Arc::new(crate::net_guard::NetGuardState::new(log.clone(), Vec::new())),
            learner: Arc::new(crate::ai_learner::LearnerState::new(log.clone())),
            updater: Arc::new(UpdaterState::new(log.clone())),
            vps_traffic: Arc::new(crate::vps_traffic::VpsTrafficState::new(log.clone())),
            cfg,
            started_at: std::time::Instant::now(),
            log,
            shutdown_tx: tx,
            shutdown_rx: rx,
            flush_notify: tokio::sync::Notify::new(),
            cleaned_up: AtomicBool::new(false),
        })
    }

    async fn spawn_mock_server(body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://127.0.0.1:{}/repos/example/kuroshio/releases/latest", port)
    }

    #[tokio::test]
    async fn check_for_updates_mock_http_end_to_end() {
        let zip_name = expected_zip_asset_name();
        let payload = json!({
            "tag_name": "v9.9.9",
            "html_url": "https://github.com/ZiPengWei/kuroshio/releases/tag/v9.9.9",
            "published_at": "2026-12-25T06:00:00Z",
            "body": "新增一键自更新功能",
            "assets": [
                {
                    "name": zip_name,
                    "browser_download_url": format!("http://127.0.0.1:65000/{}", zip_name)
                },
                {
                    "name": format!("{}.sha256", zip_name),
                    "browser_download_url": format!("http://127.0.0.1:65000/{}.sha256", zip_name)
                }
            ]
        })
        .to_string();

        let state = make_test_state();
        let url = spawn_mock_server(payload).await;
        // 生产模式必须拒绝回环 HTTP API
        let prod_res = check_for_updates_with_api(state.clone(), &url, zip_name, true).await;
        assert_eq!(prod_res.state, "failed");
        assert!(prod_res.error.contains("白名单"));

        let res = check_for_updates_with_api_inner(state.clone(), &url, zip_name, true, true).await;
        assert_eq!(res.state, "available");
        assert!(res.has_update);
        assert_eq!(res.latest_version, "v9.9.9");
        assert_eq!(res.asset_name, zip_name);
        assert_eq!(res.notes_preview, "新增一键自更新功能");
        assert!(!res.checked_at.is_empty());

        // 同版本返回 up_to_date
        let same_payload = json!({
            "tag_name": format!("v{}", VERSION),
            "html_url": "https://github.com/ZiPengWei/kuroshio/releases/tag/current",
            "published_at": "2026-12-25T06:00:00Z",
            "body": "当前版本",
            "assets": []
        })
        .to_string();
        let same_url = spawn_mock_server(same_payload).await;
        let res_same =
            check_for_updates_with_api_inner(state, &same_url, zip_name, true, true).await;
        assert_eq!(res_same.state, "up_to_date");
        assert!(!res_same.has_update);
    }

    #[tokio::test]
    async fn redirect_to_disallowed_host_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let start_url = format!("http://127.0.0.1:{}/download.zip", port);
        let tmp = temp_file_path("kuroshio-redirect-test");
        // 生产模式直接拒绝回环 HTTP 入口
        let prod_err = curl_fetch_with_whitelist(
            &start_url,
            &tmp,
            0,
            None,
            MAX_ZIP_BYTES,
            10,
            false,
            is_allowed_download_url,
        )
        .await;
        assert!(prod_err.is_err());
        assert!(prod_err.unwrap_err().contains("白名单"));

        // 测试模式下允许发起回环请求，但 302 重定向到元数据 IP 仍被逐跳白名单拦截
        let res = curl_fetch_with_whitelist(
            &start_url,
            &tmp,
            0,
            None,
            MAX_ZIP_BYTES,
            10,
            true,
            |u| is_allowed_download_url_inner(u, true),
        )
        .await;
        let _ = fs::remove_file(&tmp);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("白名单"));
    }
}
