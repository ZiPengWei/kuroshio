use std::fs;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::{decode_chunked_body, expand_home, find_header_end};

const MIN_RATE_SAMPLE_SECS: f64 = 0.25;
const MAX_RATE_SAMPLE_SECS: f64 = 15.0;

#[derive(Clone, Debug, PartialEq, Eq)]
struct TrafficRateSampler {
    last_at: Instant,
    last_up: u64,
    last_down: u64,
    last_up_rate: u64,
    last_down_rate: u64,
}

static TRAFFIC_SAMPLER: OnceLock<Mutex<Option<TrafficRateSampler>>> = OnceLock::new();

fn sampler_cell() -> &'static Mutex<Option<TrafficRateSampler>> {
    TRAFFIC_SAMPLER.get_or_init(|| Mutex::new(None))
}

fn compute_traffic_rates(
    prev: Option<&TrafficRateSampler>,
    now: Instant,
    upload_total: u64,
    download_total: u64,
) -> (TrafficRateSampler, u64, u64) {
    let Some(p) = prev else {
        let base = TrafficRateSampler {
            last_at: now,
            last_up: upload_total,
            last_down: download_total,
            last_up_rate: 0,
            last_down_rate: 0,
        };
        return (base, 0, 0);
    };

    if now < p.last_at {
        return (p.clone(), p.last_up_rate, p.last_down_rate);
    }

    let dt = now.duration_since(p.last_at).as_secs_f64();
    if dt < MIN_RATE_SAMPLE_SECS {
        return (p.clone(), p.last_up_rate, p.last_down_rate);
    }
    if dt > MAX_RATE_SAMPLE_SECS {
        let reset = TrafficRateSampler {
            last_at: now,
            last_up: upload_total,
            last_down: download_total,
            last_up_rate: 0,
            last_down_rate: 0,
        };
        return (reset, 0, 0);
    }

    let up_rate = if upload_total >= p.last_up {
        ((upload_total - p.last_up) as f64 / dt).round() as u64
    } else {
        0
    };
    let down_rate = if download_total >= p.last_down {
        ((download_total - p.last_down) as f64 / dt).round() as u64
    } else {
        0
    };

    let next = TrafficRateSampler {
        last_at: now,
        last_up: upload_total,
        last_down: download_total,
        last_up_rate: up_rate,
        last_down_rate: down_rate,
    };
    (next, up_rate, down_rate)
}

fn update_global_traffic_rates(upload_total: u64, download_total: u64) -> (u64, u64) {
    let mut guard = sampler_cell().lock();
    let (next, up_rate, down_rate) =
        compute_traffic_rates(guard.as_ref(), Instant::now(), upload_total, download_total);
    *guard = Some(next);
    (up_rate, down_rate)
}

fn reset_global_traffic_sampler() {
    *sampler_cell().lock() = None;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MihomoClientKind {
    ClashVerge,
    ClashParty,
    Unknown,
}

impl MihomoClientKind {
    pub fn display_name(self) -> &'static str {
        match self {
            MihomoClientKind::ClashVerge => "Clash Verge",
            MihomoClientKind::ClashParty => "Clash Party",
            MihomoClientKind::Unknown => "Mihomo",
        }
    }
}

#[derive(Clone, Debug)]
pub struct MihomoClientPaths {
    #[allow(dead_code)]
    pub kind: MihomoClientKind,
    #[allow(dead_code)]
    pub data_dir: PathBuf,
    pub profiles_index: PathBuf,
    pub profiles_dir: PathBuf,
    pub runtime_yaml: PathBuf,
    pub config_yamls: Vec<PathBuf>,
    pub ruleset_dirs: Vec<PathBuf>,
}

fn push_unique_path(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list.iter().any(|p| p == &path) {
        list.push(path);
    }
}

pub fn is_party_mihomo_sock_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if !low.ends_with(".sock") || low.contains("helper") {
        return false;
    }
    low.starts_with("mihomo-party") || low.starts_with("clash-party")
}

fn file_mtime(path: &Path) -> SystemTime {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn push_sock_candidate(
    out: &mut Vec<(PathBuf, MihomoClientKind, SystemTime)>,
    path: PathBuf,
    kind: MihomoClientKind,
) {
    if !path.exists() || out.iter().any(|(p, _, _)| p == &path) {
        return;
    }
    let mtime = file_mtime(&path);
    out.push((path, kind, mtime));
}

fn collect_socket_candidates() -> Vec<(PathBuf, MihomoClientKind, SystemTime)> {
    let mut cands = Vec::new();
    let uid = unsafe { libc::getuid() };

    // 1) Clash Verge Rev 候选
    push_sock_candidate(
        &mut cands,
        PathBuf::from(format!(
            "/var/run/clash-verge-service/users/{}/verge-mihomo.sock",
            uid
        )),
        MihomoClientKind::ClashVerge,
    );
    push_sock_candidate(
        &mut cands,
        std::env::temp_dir().join("verge-mihomo.sock"),
        MihomoClientKind::ClashVerge,
    );
    let users_dir = Path::new("/var/run/clash-verge-service/users");
    if let Ok(rd) = fs::read_dir(users_dir) {
        for e in rd.flatten() {
            push_sock_candidate(
                &mut cands,
                e.path().join("verge-mihomo.sock"),
                MihomoClientKind::ClashVerge,
            );
        }
    }
    let vf = Path::new("/var/folders");
    if let Ok(rd1) = fs::read_dir(vf) {
        for e1 in rd1.flatten() {
            if let Ok(rd2) = fs::read_dir(e1.path()) {
                for e2 in rd2.flatten() {
                    push_sock_candidate(
                        &mut cands,
                        e2.path().join("T").join("verge-mihomo.sock"),
                        MihomoClientKind::ClashVerge,
                    );
                }
            }
        }
    }

    // 2) Clash Party（原 Mihomo Party）候选（严格排除 helper socket）
    let mut party_dirs = vec![PathBuf::from("/tmp")];
    let tmp_dir = std::env::temp_dir();
    if tmp_dir != Path::new("/tmp") {
        party_dirs.push(tmp_dir);
    }
    for dir in party_dirs {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if is_party_mihomo_sock_name(&name) {
                    push_sock_candidate(&mut cands, p, MihomoClientKind::ClashParty);
                }
            }
        }
    }
    let run_party_dir = Path::new("/run/clash-party");
    if let Ok(rd) = fs::read_dir(run_party_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if name.ends_with(".sock") && !name.contains("helper") {
                push_sock_candidate(&mut cands, e.path(), MihomoClientKind::ClashParty);
            }
        }
    }

    cands
}

fn pick_live_socket(
    mut candidates: Vec<(PathBuf, MihomoClientKind, SystemTime)>,
) -> Option<(PathBuf, MihomoClientKind)> {
    // 按 mtime 降序排列，优先命中最新启动的客户端
    candidates.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    for (path, kind, _) in candidates {
        if StdUnixStream::connect(&path).is_ok() {
            return Some((path, kind));
        }
    }
    None
}

pub fn find_mihomo_socket_with_kind() -> Option<(PathBuf, MihomoClientKind)> {
    pick_live_socket(collect_socket_candidates())
}

pub fn find_mihomo_socket() -> Option<PathBuf> {
    find_mihomo_socket_with_kind().map(|(p, _)| p)
}

fn clash_verge_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        expand_home("~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev")
    }
    #[cfg(not(target_os = "macos"))]
    {
        expand_home("~/.local/share/io.github.clash-verge-rev.clash-verge-rev")
    }
}

fn clash_party_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    let cands = [
        "~/Library/Application Support/mihomo-party",
        "~/Library/Application Support/clash-party",
    ];
    #[cfg(not(target_os = "macos"))]
    let cands = ["~/.config/mihomo-party", "~/.config/clash-party"];
    for raw in cands {
        let p = expand_home(raw);
        if p.is_dir() {
            return p;
        }
    }
    expand_home(cands[0])
}

fn strip_simple_yaml_scalar(raw: &str) -> String {
    let val = raw.split('#').next().unwrap_or("").trim();
    let unquoted = val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(val)
        .trim();
    if matches!(unquoted.to_ascii_lowercase().as_str(), "null" | "~") {
        String::new()
    } else {
        unquoted.to_string()
    }
}

fn parse_clash_party_diff_work_dir(config_yaml_txt: &str) -> bool {
    for line in config_yaml_txt.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("diffWorkDir:") {
            return strip_simple_yaml_scalar(rest).eq_ignore_ascii_case("true");
        }
    }
    false
}

fn parse_yaml_top_current(yaml_txt: &str) -> Option<String> {
    for line in yaml_txt.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("current:") {
            let v = strip_simple_yaml_scalar(rest);
            return (!v.is_empty()).then_some(v);
        }
    }
    None
}

pub fn resolve_clash_party_runtime_yaml(data_dir: &Path) -> PathBuf {
    let default_rt = data_dir.join("work").join("config.yaml");
    let app_cfg = fs::read_to_string(data_dir.join("config.yaml")).unwrap_or_default();
    if !parse_clash_party_diff_work_dir(&app_cfg) {
        return default_rt;
    }
    let prof_txt = fs::read_to_string(data_dir.join("profile.yaml")).unwrap_or_default();
    let Some(cur_id) = parse_yaml_top_current(&prof_txt) else {
        return default_rt;
    };
    let safe_id = cur_id.trim();
    if safe_id.is_empty() || safe_id.contains('/') || safe_id.contains('\\') || safe_id.contains("..") {
        return default_rt;
    }
    let per_profile = data_dir.join("work").join(safe_id).join("config.yaml");
    if per_profile.exists() {
        per_profile
    } else {
        default_rt
    }
}

fn build_verge_paths() -> MihomoClientPaths {
    let data_dir = clash_verge_data_dir();
    let runtime_yaml = data_dir.join("clash-verge.yaml");
    let mut ruleset_dirs = Vec::new();
    push_unique_path(&mut ruleset_dirs, data_dir.join("ruleset"));
    MihomoClientPaths {
        kind: MihomoClientKind::ClashVerge,
        profiles_index: data_dir.join("profiles.yaml"),
        profiles_dir: data_dir.join("profiles"),
        config_yamls: vec![runtime_yaml.clone(), data_dir.join("verge.yaml")],
        runtime_yaml,
        ruleset_dirs,
        data_dir,
    }
}

fn build_party_paths() -> MihomoClientPaths {
    let data_dir = clash_party_data_dir();
    let runtime_yaml = resolve_clash_party_runtime_yaml(&data_dir);
    let mut config_yamls = Vec::new();
    push_unique_path(&mut config_yamls, runtime_yaml.clone());
    push_unique_path(&mut config_yamls, data_dir.join("mihomo.yaml"));
    push_unique_path(&mut config_yamls, data_dir.join("work").join("config.yaml"));

    let mut ruleset_dirs = Vec::new();
    if let Some(parent) = runtime_yaml.parent() {
        push_unique_path(&mut ruleset_dirs, parent.join("ruleset"));
    }
    push_unique_path(&mut ruleset_dirs, data_dir.join("work").join("ruleset"));
    push_unique_path(&mut ruleset_dirs, data_dir.join("rules"));

    MihomoClientPaths {
        kind: MihomoClientKind::ClashParty,
        profiles_index: data_dir.join("profile.yaml"),
        profiles_dir: data_dir.join("profiles"),
        runtime_yaml,
        config_yamls,
        ruleset_dirs,
        data_dir,
    }
}

pub fn detect_active_client_kind() -> MihomoClientKind {
    if let Some((_, kind)) = find_mihomo_socket_with_kind() {
        return kind;
    }
    let verge_idx = clash_verge_data_dir().join("profiles.yaml");
    let party_idx = clash_party_data_dir().join("profile.yaml");
    let v_ok = verge_idx.is_file();
    let p_ok = party_idx.is_file();
    match (v_ok, p_ok) {
        (true, false) => MihomoClientKind::ClashVerge,
        (false, true) => MihomoClientKind::ClashParty,
        (true, true) => {
            if file_mtime(&party_idx) > file_mtime(&verge_idx) {
                MihomoClientKind::ClashParty
            } else {
                MihomoClientKind::ClashVerge
            }
        }
        (false, false) => MihomoClientKind::Unknown,
    }
}

pub fn active_client_paths() -> MihomoClientPaths {
    match detect_active_client_kind() {
        MihomoClientKind::ClashParty => build_party_paths(),
        MihomoClientKind::ClashVerge | MihomoClientKind::Unknown => build_verge_paths(),
    }
}

pub fn ordered_runtime_yaml_candidates() -> Vec<PathBuf> {
    let verge = build_verge_paths();
    let party = build_party_paths();
    let mut out = Vec::new();
    match detect_active_client_kind() {
        MihomoClientKind::ClashParty => {
            push_unique_path(&mut out, party.runtime_yaml);
            push_unique_path(&mut out, party.data_dir.join("work").join("config.yaml"));
            push_unique_path(&mut out, verge.runtime_yaml);
        }
        _ => {
            push_unique_path(&mut out, verge.runtime_yaml);
            push_unique_path(&mut out, party.runtime_yaml);
            push_unique_path(&mut out, party.data_dir.join("work").join("config.yaml"));
        }
    }
    push_unique_path(&mut out, expand_home("~/.config/mihomo/config.yaml"));
    out
}

pub fn ordered_ruleset_dirs() -> Vec<PathBuf> {
    let verge = build_verge_paths();
    let party = build_party_paths();
    let mut out = Vec::new();
    let (first, second) = match detect_active_client_kind() {
        MihomoClientKind::ClashParty => (party.ruleset_dirs, verge.ruleset_dirs),
        _ => (verge.ruleset_dirs, party.ruleset_dirs),
    };
    for p in first.into_iter().chain(second) {
        push_unique_path(&mut out, p);
    }
    push_unique_path(&mut out, expand_home("~/.config/mihomo/ruleset"));
    out
}

pub async fn mihomo_request(
    method: &str,
    path: &str,
    payload: Option<&Value>,
    timeout_sec: f64,
) -> (u16, String) {
    let Some(sock_path) = find_mihomo_socket() else {
        return (0, String::new());
    };
    let dur = Duration::from_secs_f64(timeout_sec.max(0.5));
    match tokio::time::timeout(dur, mihomo_request_inner(&sock_path, method, path, payload)).await {
        Ok(Ok(res)) => res,
        _ => (0, String::new()),
    }
}

async fn mihomo_request_inner(
    sock_path: &Path,
    method: &str,
    path: &str,
    payload: Option<&Value>,
) -> std::io::Result<(u16, String)> {
    let mut stream = UnixStream::connect(sock_path).await?;
    let body_bytes = payload.map(|v| serde_json::to_vec(v).unwrap_or_default());

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n",
        method, path
    );
    if let Some(ref b) = body_bytes {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    if let Some(ref b) = body_bytes {
        stream.write_all(b).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    stream.read_to_end(&mut raw).await?;
    if raw.is_empty() {
        return Ok((0, String::new()));
    }

    let Some(sep) = find_header_end(&raw) else {
        return Ok((0, String::new()));
    };
    let head_slice = &raw[..sep + 4];
    let body_slice = &raw[sep + 4..];

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let _ = resp.parse(head_slice);
    let status = resp.code.unwrap_or(0);

    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            let v = std::str::from_utf8(h.value).unwrap_or("").to_ascii_lowercase();
            if v.contains("chunked") {
                is_chunked = true;
            }
        } else if h.name.eq_ignore_ascii_case("content-length") {
            if let Ok(n) = std::str::from_utf8(h.value).unwrap_or("").trim().parse::<usize>() {
                content_len = Some(n);
            }
        }
    }

    let decoded = if is_chunked {
        decode_chunked_body(body_slice)
    } else if let Some(n) = content_len {
        body_slice[..n.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };

    Ok((status, String::from_utf8_lossy(&decoded).into_owned()))
}

fn resolve_leaf_and_delay(
    proxies: &serde_json::Map<String, Value>,
    start: &str,
) -> (String, String, Option<i64>) {
    let mut cur = start.to_string();
    let first_now = proxies
        .get(start)
        .and_then(|v| v.get("now"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    for _ in 0..8 {
        let Some(node) = proxies.get(&cur) else {
            break;
        };
        if let Some(next) = node.get("now").and_then(|v| v.as_str()) {
            if !next.is_empty() && next != cur {
                cur = next.to_string();
                continue;
            }
        }
        break;
    }

    let delay_ms = proxies
        .get(&cur)
        .and_then(|v| v.get("history"))
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.last())
        .and_then(|h| h.get("delay"))
        .and_then(|d| d.as_i64())
        .filter(|&d| d > 0);

    (first_now, cur, delay_ms)
}

fn parse_valid_port_value(v: &Value) -> Option<u16> {
    v.as_u64()
        .filter(|&p| (1..=65535).contains(&p))
        .map(|p| p as u16)
}

/// 从 Mihomo `GET /configs` JSON 提取支持 HTTP CONNECT 的代理端口（优先 `mixed-port`，回退 `port`，严禁使用 `socks-port`）。
pub fn parse_mihomo_proxy_port_from_configs_json(body: &str) -> Option<u16> {
    let val: Value = serde_json::from_str(body).ok()?;
    val.get("mixed-port")
        .and_then(parse_valid_port_value)
        .or_else(|| val.get("port").and_then(parse_valid_port_value))
}

pub async fn query_live_proxy_port() -> Option<u16> {
    let (status, body) = mihomo_request("GET", "/configs", None, 0.8).await;
    if status != 200 {
        return None;
    }
    parse_mihomo_proxy_port_from_configs_json(&body)
}

/// 解析 Clash/Mihomo/Verge 配置文件中的顶层代理端口（忽略缩进字段、注释与 `socks-port`）。
pub fn parse_yaml_proxy_ports(text: &str) -> Vec<u16> {
    let mut mixed_port: Option<u16> = None;
    let mut verge_mixed_port: Option<u16> = None;
    let mut http_port: Option<u16> = None;

    for raw_line in text.lines() {
        // 仅接受列首顶层键，避免误采缩进在 proxies/listeners 下的 `port: 443`
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            continue;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = raw_line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        if !matches!(k, "mixed-port" | "verge_mixed_port" | "port") {
            continue;
        }
        let val_raw = rest.split('#').next().unwrap_or("").trim();
        let val_clean = val_raw.trim_matches(|c| c == '"' || c == '\'').trim();
        let Ok(p) = val_clean.parse::<u16>() else {
            continue;
        };
        if p == 0 {
            continue;
        }
        match k {
            "mixed-port" if mixed_port.is_none() => mixed_port = Some(p),
            "verge_mixed_port" if verge_mixed_port.is_none() => verge_mixed_port = Some(p),
            "port" if http_port.is_none() => http_port = Some(p),
            _ => {}
        }
    }

    let mut out = Vec::new();
    for cand in [mixed_port, verge_mixed_port, http_port].into_iter().flatten() {
        if !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

pub fn read_clash_configured_ports() -> Vec<u16> {
    let verge = build_verge_paths();
    let party = build_party_paths();
    let mut candidates = Vec::new();
    let (first, second) = match detect_active_client_kind() {
        MihomoClientKind::ClashParty => (party.config_yamls, verge.config_yamls),
        _ => (verge.config_yamls, party.config_yamls),
    };
    for p in first.into_iter().chain(second) {
        push_unique_path(&mut candidates, p);
    }
    push_unique_path(&mut candidates, expand_home("~/.config/mihomo/config.yaml"));

    let mut ports = Vec::new();
    for path in candidates {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for p in parse_yaml_proxy_ports(&text) {
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    ports
}

pub async fn query_overview() -> Value {
    let active_kind = find_mihomo_socket_with_kind().map(|(_, k)| k);
    let (cfg_res, proxy_res, conn_res) = tokio::join!(
        mihomo_request("GET", "/configs", None, 1.5),
        mihomo_request("GET", "/proxies", None, 1.5),
        mihomo_request("GET", "/connections", None, 1.5),
    );

    if cfg_res.0 != 200 {
        reset_global_traffic_sampler();
        return json!({
            "online": false,
            "client_name": "",
            "tun_enable": false,
            "mixed_port": 0,
            "active_connections": 0,
            "ai_active_connections": 0,
            "tun_active_connections": 0,
            "upload_total": 0u64,
            "download_total": 0u64,
            "upload_rate_bps": 0u64,
            "download_rate_bps": 0u64,
            "groups": []
        });
    }

    let cfg_val: Value = serde_json::from_str(&cfg_res.1).unwrap_or(Value::Null);
    let mode = cfg_val
        .get("mode")
        .and_then(|m| m.as_str())
        .unwrap_or("rule")
        .to_ascii_lowercase();
    let tun_enable = cfg_val
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let mixed_port = cfg_val
        .get("mixed-port")
        .and_then(parse_valid_port_value)
        .or_else(|| cfg_val.get("port").and_then(parse_valid_port_value))
        .unwrap_or(0) as u64;

    let (
        active_connections,
        ai_active_connections,
        tun_active_connections,
        upload_total,
        download_total,
        upload_rate_bps,
        download_rate_bps,
    ) = if conn_res.0 == 200 {
        serde_json::from_str::<Value>(&conn_res.1)
            .ok()
            .map(|v| {
                let up_total = v.get("uploadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
                let down_total = v.get("downloadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
                let (up_rate, down_rate) = update_global_traffic_rates(up_total, down_total);
                let (total_cnt, ai_cnt, tun_cnt) = v
                    .get("connections")
                    .and_then(|c| c.as_array())
                    .map(|arr| {
                        let ai_cnt = arr
                            .iter()
                            .filter(|item| {
                                item.get("chains")
                                    .and_then(|ch| ch.as_array())
                                    .map(|chains| {
                                        chains.iter().filter_map(|s| s.as_str()).any(|s| {
                                            let low = s.to_ascii_lowercase();
                                            s.contains("AI 服务")
                                                || s.contains("AI 零丢包")
                                                || s.starts_with("🤖 AI")
                                                || s.starts_with("🛡️ AI")
                                                || low.contains("openai")
                                                || low.contains("claude")
                                                || low.contains("gemini")
                                        })
                                    })
                                    .unwrap_or(false)
                            })
                            .count();
                        let tun_cnt = arr
                            .iter()
                            .filter(|item| {
                                item.get("metadata")
                                    .and_then(|m| m.get("type"))
                                    .and_then(|t| t.as_str())
                                    == Some("Tun")
                            })
                            .count();
                        (arr.len(), ai_cnt, tun_cnt)
                    })
                    .unwrap_or((0, 0, 0));
                (
                    total_cnt,
                    ai_cnt,
                    tun_cnt,
                    up_total,
                    down_total,
                    up_rate,
                    down_rate,
                )
            })
            .unwrap_or((0, 0, 0, 0, 0, 0, 0))
    } else {
        (0, 0, 0, 0, 0, 0, 0)
    };

    let groups_out = if proxy_res.0 == 200 {
        serde_json::from_str::<Value>(&proxy_res.1)
            .ok()
            .and_then(|pv| {
                pv.get("proxies")
                    .and_then(|p| p.as_object())
                    .map(select_overview_groups)
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    json!({
        "online": true,
        "client_name": active_kind.unwrap_or(MihomoClientKind::Unknown).display_name(),
        "mode": mode,
        "tun_enable": tun_enable,
        "mixed_port": mixed_port,
        "active_connections": active_connections,
        "ai_active_connections": ai_active_connections,
        "tun_active_connections": tun_active_connections,
        "upload_total": upload_total,
        "download_total": download_total,
        "upload_rate_bps": upload_rate_bps,
        "download_rate_bps": download_rate_bps,
        "groups": groups_out,
    })
}

pub fn select_overview_groups(pmap: &serde_json::Map<String, Value>) -> Vec<Value> {
    let preferred = [
        "🤖 AI 服务",
        "⚡ 自动最优",
        "⚡ 实时远程直出",
        "📺 视频与大流量分流",
        "📈 量化行情高速容灾",
    ];
    let mut out = Vec::new();
    for g in preferred {
        if pmap.contains_key(g) {
            let (now, leaf, delay_ms) = resolve_leaf_and_delay(pmap, g);
            out.push(json!({
                "name": g,
                "now": now,
                "leaf": leaf,
                "delay_ms": delay_ms,
            }));
        }
    }
    if !out.is_empty() {
        return out;
    }
    // 外部第三方订阅：自动按类型选取最多 4 个顶层非隐藏 Selector / URLTest / Fallback 策略组
    for (name, info) in pmap {
        if matches!(
            name.as_str(),
            "GLOBAL" | "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS"
        ) {
            continue;
        }
        if info.get("hidden").and_then(|b| b.as_bool()) == Some(true) {
            continue;
        }
        let ty = info.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if matches!(ty, "Selector" | "URLTest" | "Fallback") {
            let (now, leaf, delay_ms) = resolve_leaf_and_delay(pmap, name);
            out.push(json!({
                "name": name,
                "now": now,
                "leaf": leaf,
                "delay_ms": delay_ms,
            }));
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_overview_groups_supports_kuroshio_and_external_profiles() {
        let mut kuroshio = serde_json::Map::new();
        kuroshio.insert(
            "🤖 AI 服务".to_string(),
            json!({"type": "Selector", "now": "NodeJP"}),
        );
        kuroshio.insert(
            "⚡ 实时远程直出".to_string(),
            json!({"type": "Fallback", "hidden": true, "now": "NodeHK"}),
        );
        kuroshio.insert(
            "NodeJP".to_string(),
            json!({"type": "Vless", "history": [{"delay": 75}]}),
        );
        kuroshio.insert(
            "NodeHK".to_string(),
            json!({"type": "Vless", "history": [{"delay": 25}]}),
        );
        let res = select_overview_groups(&kuroshio);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0]["name"], "🤖 AI 服务");
        assert_eq!(res[0]["delay_ms"], 75);
        assert_eq!(res[1]["name"], "⚡ 实时远程直出");
        assert_eq!(res[1]["delay_ms"], 25);

        let mut external = serde_json::Map::new();
        external.insert("GLOBAL".to_string(), json!({"type": "Selector", "now": "Proxy"}));
        external.insert(
            "HiddenGrp".to_string(),
            json!({"type": "URLTest", "hidden": true, "now": "Leaf1"}),
        );
        external.insert(
            "MainProxy".to_string(),
            json!({"type": "Selector", "now": "Leaf1"}),
        );
        external.insert(
            "OpenAI".to_string(),
            json!({"type": "Selector", "now": "Leaf1"}),
        );
        external.insert(
            "Leaf1".to_string(),
            json!({"type": "Shadowsocks", "history": [{"delay": 60}]}),
        );
        let ext_res = select_overview_groups(&external);
        let names: Vec<&str> = ext_res
            .iter()
            .filter_map(|v| v.get("name").and_then(|s| s.as_str()))
            .collect();
        assert_eq!(names, vec!["MainProxy", "OpenAI"]);
    }

    #[test]
    fn compute_traffic_rates_covers_initial_normal_burst_stale_and_rollback() {
        let t0 = Instant::now();

        // 首次采样：返回 (0, 0) 并建立基线
        let (s1, up1, down1) = compute_traffic_rates(None, t0, 1_000, 2_000);
        assert_eq!((up1, down1), (0, 0));
        assert_eq!(s1.last_up, 1_000);
        assert_eq!(s1.last_down, 2_000);
        assert_eq!(s1.last_up_rate, 0);
        assert_eq!(s1.last_down_rate, 0);

        // 正常增量（间隔 2.0s）：按差值除以 dt 计算
        let t1 = t0 + Duration::from_secs(2);
        let (s2, up2, down2) = compute_traffic_rates(Some(&s1), t1, 5_000, 12_000);
        assert_eq!((up2, down2), (2_000, 5_000));
        assert_eq!(s2.last_at, t1);
        assert_eq!(s2.last_up, 5_000);
        assert_eq!(s2.last_down, 12_000);

        // 短突发（间隔 0.1s < 0.25s）：复用上次速率且不覆盖基线
        let t_burst = t1 + Duration::from_millis(100);
        let (s_burst, up_b, down_b) = compute_traffic_rates(Some(&s2), t_burst, 9_000, 30_000);
        assert_eq!((up_b, down_b), (2_000, 5_000));
        assert_eq!(s_burst, s2);

        // 陈旧窗口（间隔 20.0s > 15.0s）：重置基线并返回 (0, 0)
        let t_stale = t1 + Duration::from_secs(20);
        let (s_stale, up_s, down_s) = compute_traffic_rates(Some(&s2), t_stale, 25_000, 52_000);
        assert_eq!((up_s, down_s), (0, 0));
        assert_eq!(s_stale.last_at, t_stale);
        assert_eq!(s_stale.last_up, 25_000);
        assert_eq!(s_stale.last_down, 52_000);

        // 计数器回退清零（Mihomo 重启）：安全归 0 不下溢并更新基线
        let t_rb = t_stale + Duration::from_secs(2);
        let (s_rb, up_rb, down_rb) = compute_traffic_rates(Some(&s_stale), t_rb, 400, 800);
        assert_eq!((up_rb, down_rb), (0, 0));
        assert_eq!(s_rb.last_at, t_rb);
        assert_eq!(s_rb.last_up, 400);
        assert_eq!(s_rb.last_down, 800);
    }

    #[test]
    fn parse_mihomo_configs_and_yaml_proxy_ports() {
        assert_eq!(
            parse_mihomo_proxy_port_from_configs_json(
                r#"{"mixed-port": 17897, "port": 17899, "socks-port": 17891}"#
            ),
            Some(17897)
        );
        assert_eq!(
            parse_mihomo_proxy_port_from_configs_json(
                r#"{"mixed-port": 0, "port": 17890, "socks-port": 17891}"#
            ),
            Some(17890)
        );
        assert_eq!(
            parse_mihomo_proxy_port_from_configs_json(r#"{"mixed-port": 0, "socks-port": 10808}"#),
            None
        );
        assert_eq!(
            parse_mihomo_proxy_port_from_configs_json(r#"{"mixed-port": 70000}"#),
            None
        );
        assert_eq!(parse_mihomo_proxy_port_from_configs_json("not-json"), None);

        let yaml = r#"
# mixed-port: 9999
mixed-port: '17897' # custom mixed port
socks-port: 17891
proxies:
  - name: node1
    port: 443
verge_mixed_port: 17898
port: 17899
"#;
        assert_eq!(parse_yaml_proxy_ports(yaml), vec![17897, 17898, 17899]);
        let only_socks = "socks-port: 10808\n  port: 443\n";
        assert!(parse_yaml_proxy_ports(only_socks).is_empty());
    }

    #[test]
    fn clash_party_socket_filter_runtime_path_and_live_probe() {
        assert!(is_party_mihomo_sock_name("mihomo-party-501-12345.sock"));
        assert!(is_party_mihomo_sock_name("mihomo-party.sock"));
        assert!(is_party_mihomo_sock_name("clash-party-501-99.sock"));
        assert!(!is_party_mihomo_sock_name("mihomo-party-helper.sock"));
        assert!(!is_party_mihomo_sock_name("clash-party-helper.sock"));
        assert!(!is_party_mihomo_sock_name("helper.sock"));
        assert!(!is_party_mihomo_sock_name("random.sock"));

        let base = std::env::temp_dir().join(format!("kuroshio-party-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("work").join("prof-abc")).unwrap();
        fs::write(base.join("work").join("config.yaml"), "mixed-port: 17890\n").unwrap();
        fs::write(
            base.join("work").join("prof-abc").join("config.yaml"),
            "mixed-port: 17891\n",
        )
        .unwrap();
        fs::write(base.join("profile.yaml"), "current: 'prof-abc'\nitems: []\n").unwrap();

        fs::write(base.join("config.yaml"), "diffWorkDir: false\n").unwrap();
        assert_eq!(
            resolve_clash_party_runtime_yaml(&base),
            base.join("work").join("config.yaml")
        );
        fs::write(base.join("config.yaml"), "diffWorkDir: true\n").unwrap();
        assert_eq!(
            resolve_clash_party_runtime_yaml(&base),
            base.join("work").join("prof-abc").join("config.yaml")
        );

        // 创建死 socket（绑定后立即关闭并保留文件）与活跃 socket
        let dead_sock = base.join("mihomo-party-501-old.sock");
        {
            let _l = std::os::unix::net::UnixListener::bind(&dead_sock).unwrap();
        }
        let live_sock = base.join("mihomo-party-501-live.sock");
        let _live_listener = std::os::unix::net::UnixListener::bind(&live_sock).unwrap();
        let now = SystemTime::now();
        let picked = pick_live_socket(vec![
            (dead_sock, MihomoClientKind::ClashParty, now + Duration::from_secs(60)),
            (live_sock.clone(), MihomoClientKind::ClashParty, now),
        ]);
        assert_eq!(picked, Some((live_sock, MihomoClientKind::ClashParty)));
        drop(_live_listener);
        let _ = fs::remove_dir_all(&base);
    }
}
