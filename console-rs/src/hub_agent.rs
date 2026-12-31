//! Kuroshio Hub 出站 WebSocket Agent（100% 纯 Rust TLS，零 C 编译器依赖）。
//! 仅当 `console-config.json` 中 `hub.enabled == true` 时启动。

use crate::ai_routes::{load_learned_ai, LearnedAiStore, LearnedDomain};
use crate::cf_telemetry::{ingest_telemetry, CfTelemetryReq};
use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, atomic_write_mode, read_json_file, read_text_trimmed};
use crate::redact::read_log_tail;
use crate::settings::{
    load_effective_settings, save_user_settings, write_singbox_sync_trigger, PersonalSettings,
};
use crate::system::{collect_overview, persist_tick};
use crate::time_util::{format_ts_cst_min, now_unix};
use crate::traffic_ledger::LedgerConfigUpdateReq;
use crate::update::{read_update_status, write_update_trigger};
use crate::{run_subscription_rebuild, AppState};
use axum::http::{HeaderMap, HeaderValue as AxumHeaderValue};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

const HUB_SYNC_STATE_FILE: &str = "hub-sync-state.json";
const MAX_BACKOFF_SEC: u64 = 30;
const MIN_STABLE_SESSION_SECS: u64 = 30;
const MAX_SUB_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;

fn next_reconnect_backoff(cur_backoff: u64, connected_secs: u64) -> (u64, u64) {
    if connected_secs >= MIN_STABLE_SESSION_SECS {
        (1, 2)
    } else {
        let wait = cur_backoff.clamp(1, MAX_BACKOFF_SEC);
        let next = (wait * 2).min(MAX_BACKOFF_SEC);
        (wait, next)
    }
}

#[cfg(unix)]
fn configure_hub_tcp_keepalive(stream: &TcpStream) {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let one: libc::c_int = 1;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            let idle: libc::c_int = 15;
            let intvl: libc::c_int = 10;
            let cnt: libc::c_int = 3;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                &idle as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                &intvl as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                &cnt as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

#[cfg(not(unix))]
fn configure_hub_tcp_keepalive(_stream: &TcpStream) {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HubSyncState {
    #[serde(default)]
    applied_config_rev: u64,
    #[serde(default)]
    updated_at: i64,
}

fn load_applied_rev(cfg: &ConsoleRuntimeConfig) -> u64 {
    read_json_file::<HubSyncState>(&cfg.state_path(HUB_SYNC_STATE_FILE))
        .map(|s| s.applied_config_rev)
        .unwrap_or(0)
}

fn save_applied_rev(cfg: &ConsoleRuntimeConfig, rev: u64) -> Result<(), String> {
    let st = HubSyncState {
        applied_config_rev: rev,
        updated_at: now_unix(),
    };
    atomic_write_json(&cfg.state_path(HUB_SYNC_STATE_FILE), &st, 0o644)
        .map_err(|e| e.to_string())
}

/// 严格校验 Hub URL（仅允许 https:// / wss://，拒绝 userinfo 与控制字符）并构建 Agent WS 地址。
pub fn build_hub_ws_url(raw_hub_url: &str, cluster_id: &str) -> Result<(String, String, u16), String> {
    let trimmed = raw_hub_url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("Hub URL 为空或包含非法控制字符".to_string());
    }
    let cid = cluster_id.trim().to_ascii_lowercase();
    if cid.is_empty()
        || cid.len() > 24
        || !cid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!("cluster_id 非法: {cid}"));
    }

    let parsed = Url::parse(trimmed).map_err(|e| format!("Hub URL 解析失败: {e}"))?;
    let ws_scheme = match parsed.scheme() {
        "https" | "wss" => "wss",
        other => return Err(format!("Hub URL 必须使用 https:// 或 wss://（当前: {other}）")),
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Hub URL 禁止包含 userinfo".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Hub URL 缺少主机名".to_string())?
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let base_path = parsed.path().trim_end_matches('/');
    let host_port = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let ws_url = format!("{ws_scheme}://{host_port}{base_path}/agent/ws?cluster_id={cid}");
    Ok((ws_url, host, port))
}

fn build_tls_connector() -> Result<TlsConnector, String> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS 版本配置失败: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

fn load_client_profile_for_hello(cfg: &ConsoleRuntimeConfig) -> Option<(Value, String)> {
    let raw = read_text_trimmed(&cfg.hub.client_profile_file)?;
    if raw.is_empty() || raw.len() > 256 * 1024 {
        return None;
    }
    let val: Value = serde_json::from_str(&raw).ok()?;
    if !val.is_object() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let hash_hex = format!("{:x}", hasher.finalize());
    Some((val, hash_hex))
}

fn save_sub_snapshot(cfg: &ConsoleRuntimeConfig, params: &Value) -> Result<Value, String> {
    let clash_yaml = params
        .get("clash_yaml")
        .and_then(Value::as_str)
        .ok_or_else(|| "缺少 clash_yaml".to_string())?;
    if clash_yaml.trim().is_empty() || clash_yaml.len() > MAX_SUB_SNAPSHOT_BYTES {
        return Err("clash_yaml 为空或超出 2 MiB 上限".to_string());
    }
    let nodes_txt = params
        .get("nodes_txt")
        .and_then(Value::as_str)
        .unwrap_or("");
    if nodes_txt.len() > MAX_SUB_SNAPSHOT_BYTES {
        return Err("nodes_txt 超出 2 MiB 上限".to_string());
    }
    let single_clash_yaml = params
        .get("single_clash_yaml")
        .and_then(Value::as_str)
        .unwrap_or("");
    if single_clash_yaml.len() > MAX_SUB_SNAPSHOT_BYTES {
        return Err("single_clash_yaml 超出 2 MiB 上限".to_string());
    }
    let updated_at = params
        .get("updated_at")
        .and_then(Value::as_i64)
        .unwrap_or_else(now_unix);

    let dir = cfg.hub.sub_fallback_dir.trim();
    if dir.is_empty() || dir.contains("..") {
        return Err("sub_fallback_dir 配置非法".to_string());
    }
    let dir_path = Path::new(dir);
    fs::create_dir_all(dir_path).map_err(|e| format!("创建兜底目录失败: {e}"))?;

    let clash_path = dir_path.join("clash.yaml");
    atomic_write_mode(&clash_path.to_string_lossy(), clash_yaml.as_bytes(), 0o640)
        .map_err(|e| format!("写入 clash.yaml 失败: {e}"))?;
    if !nodes_txt.is_empty() {
        let nodes_path = dir_path.join("nodes.txt");
        atomic_write_mode(&nodes_path.to_string_lossy(), nodes_txt.as_bytes(), 0o640)
            .map_err(|e| format!("写入 nodes.txt 失败: {e}"))?;
    }
    if !single_clash_yaml.is_empty() {
        let single_path = dir_path.join("single-clash.yaml");
        atomic_write_mode(&single_path.to_string_lossy(), single_clash_yaml.as_bytes(), 0o640)
            .map_err(|e| format!("写入 single-clash.yaml 失败: {e}"))?;
    }
    let meta_path = dir_path.join("meta.json");
    let meta = json!({
        "updated_at": updated_at,
        "saved_at": now_unix(),
        "clash_bytes": clash_yaml.len(),
        "nodes_bytes": nodes_txt.len(),
        "single_clash_bytes": single_clash_yaml.len(),
    });
    atomic_write_json(&meta_path.to_string_lossy(), &meta, 0o640)
        .map_err(|e| format!("写入 meta.json 失败: {e}"))?;

    Ok(json!({ "saved": true, "updated_at": updated_at, "clash_bytes": clash_yaml.len() }))
}

fn build_hello_or_heartbeat(state: &AppState, msg_type: &str) -> Value {
    let overview = collect_overview(&state.cfg, &state.ledger, &state.sampler, &state.caches, false);
    let update = read_update_status(&state.cfg);
    let (settings, _) = load_effective_settings(&state.cfg);
    let mut payload = json!({
        "type": msg_type,
        "console_version": env!("CARGO_PKG_VERSION"),
        "relays_configured": state.cfg.relays_configured,
        "applied_config_rev": load_applied_rev(&state.cfg),
        "overview": overview,
        "update": update,
        "settings": settings,
    });
    if msg_type == "hello" {
        if let Some((profile, hash)) = load_client_profile_for_hello(&state.cfg) {
            payload["client_profile"] = profile;
            payload["client_profile_hash"] = Value::String(hash);
        }
    }
    payload
}

async fn apply_sync_bundle(cfg: &ConsoleRuntimeConfig, params: &Value) -> Result<Value, String> {
    let revision = params
        .get("revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut sub_needed = false;
    let mut cf_seeds_changed = false;
    let mut singbox_changed = false;

    if let Some(settings_val) = params.get("settings") {
        let mut incoming: PersonalSettings = serde_json::from_value(settings_val.clone())
            .map_err(|e| format!("解析下发 settings 失败: {e}"))?;
        // 保留本机项目品牌兜底（若下发未显式覆盖）
        if incoming.project.brand_name.trim().is_empty() {
            incoming.project.brand_name = cfg.brand_name.clone();
        }
        if incoming.project.sub_profile_name.trim().is_empty() {
            incoming.project.sub_profile_name = cfg.sub_profile_name.clone();
        }
        if incoming.project.region_badge.trim().is_empty() {
            incoming.project.region_badge = cfg.region_badge.clone();
        }
        let (_, had_override) = load_effective_settings(cfg);
        let (_, diff) = save_user_settings(cfg, incoming, "kuroshio-hub")?;
        sub_needed = diff.sub_changed || !had_override;
        cf_seeds_changed = diff.cf_seeds_changed;
        singbox_changed = diff.singbox_changed;
    }

    if let Some(ai_val) = params.get("ai_routes").and_then(Value::as_object) {
        let mut store = LearnedAiStore {
            domains: BTreeMap::new(),
            ignored: Vec::new(),
        };
        if let Some(dom_obj) = ai_val.get("domains").and_then(Value::as_object) {
            for (k, v) in dom_obj {
                let Some(obj) = v.as_object() else {
                    continue;
                };
                let route = obj
                    .get("route")
                    .and_then(Value::as_str)
                    .unwrap_or("landing_first")
                    .to_string();
                let updated_at = obj
                    .get("updated_at")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(now_unix);
                let first_seen = obj
                    .get("first_seen")
                    .and_then(Value::as_i64)
                    .unwrap_or(updated_at);
                store.domains.insert(
                    k.to_ascii_lowercase(),
                    LearnedDomain {
                        route,
                        rtt_ms: obj.get("rtt_ms").and_then(Value::as_f64).unwrap_or(0.0),
                        locked: obj.get("locked").and_then(Value::as_bool).unwrap_or(false),
                        retest: obj.get("retest").and_then(Value::as_bool).unwrap_or(false),
                        process: obj.get("process").and_then(Value::as_str).unwrap_or("").to_string(),
                        evidence: obj.get("evidence").and_then(Value::as_str).unwrap_or("").to_string(),
                        winner_reason: obj
                            .get("winner_reason")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        bench: obj.get("bench").cloned().unwrap_or(Value::Null),
                        first_seen,
                        updated_at,
                        updated_at_str: format_ts_cst_min(updated_at),
                    },
                );
            }
        }
        if let Some(ign_arr) = ai_val.get("ignored").and_then(Value::as_array) {
            for item in ign_arr {
                if let Some(s) = item.as_str() {
                    let clean = s.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        store.ignored.push(clean);
                    }
                }
            }
        }
        atomic_write_json(&cfg.state_path("learned-ai.json"), &store, 0o644)
            .map_err(|e| format!("写入 learned-ai.json 失败: {e}"))?;
        sub_needed = true;
    }

    let (sub_rebuilt, sub_msg) = if sub_needed {
        run_subscription_rebuild(cfg, !cf_seeds_changed).await
    } else {
        (false, "skipped".to_string())
    };
    let singbox_triggered = if singbox_changed {
        write_singbox_sync_trigger(cfg, "kuroshio-hub").unwrap_or(false)
    } else {
        false
    };

    if revision > 0 {
        save_applied_rev(cfg, revision)?;
    }

    Ok(json!({
        "applied_rev": revision,
        "sub_rebuilt": sub_rebuilt,
        "sub_message": sub_msg,
        "singbox_triggered": singbox_triggered,
    }))
}

async fn handle_rpc(state: Arc<AppState>, op: &str, params: &Value) -> Result<Value, String> {
    match op {
        "get_overview" => {
            let include_nodes = params
                .get("include_nodes")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            Ok(collect_overview(
                &state.cfg,
                &state.ledger,
                &state.sampler,
                &state.caches,
                include_nodes,
            ))
        }
        "get_history" => {
            let range = if params.get("range").and_then(Value::as_str) == Some("7d") {
                "7d"
            } else {
                "24h"
            };
            Ok(json!({ "points": state.history.query(range) }))
        }
        "get_logs" => {
            let source = params
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("anti-cn-guard");
            let lines = params
                .get("lines")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .clamp(10, 300) as usize;
            Ok(json!({
                "source": source,
                "lines": read_log_tail(&state.cfg, source, lines),
            }))
        }
        "get_settings" => {
            let (settings, has_override) = load_effective_settings(&state.cfg);
            Ok(json!({
                "has_override": has_override,
                "settings": settings,
                "ai_count": load_learned_ai(&state.cfg).domains.len(),
            }))
        }
        "run_action" => {
            let action = params.get("action").and_then(Value::as_str).unwrap_or("");
            let (script, label) = match action {
                "update-cf" => ("/usr/local/bin/update-cf-sub.py", "CF 三网优选与订阅刷新"),
                "run-watchdog" => ("/usr/local/bin/relay-watchdog.py", "巡检与三网回程探测"),
                "run-anticn" => ("/usr/local/bin/anti-cn-guard.py", "Anti-CN 生态原生体检"),
                other => return Err(format!("不支持的操作: {other}")),
            };
            let out = tokio::time::timeout(
                Duration::from_secs(80),
                Command::new("python3")
                    .arg(script)
                    .env("FORCE_BW_PROBE", "1")
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .map_err(|_| format!("{label} 执行超时"))?
            .map_err(|e| format!("启动 {label} 失败: {e}"))?;
            if !out.status.success() {
                let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("{label} 失败: {err_txt}"));
            }
            if action == "run-watchdog" {
                persist_tick(&state.cfg, &state.ledger, &state.history, &state.sampler);
            }
            Ok(json!({ "message": format!("{label} 已完成") }))
        }
        "update_check" => {
            let out = tokio::time::timeout(
                Duration::from_secs(20),
                Command::new("python3")
                    .arg("/usr/local/bin/kuroshio-self-update.py")
                    .arg("--check")
                    .arg("--json")
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .map_err(|_| "检查更新超时（20s）".to_string())?
            .map_err(|e| format!("启动检查更新失败: {e}"))?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(last_line) = stdout.lines().rev().find(|l| !l.trim().is_empty()) {
                if let Ok(parsed) = serde_json::from_str::<Value>(last_line) {
                    if out.status.success() {
                        return Ok(parsed);
                    }
                    let msg = parsed
                        .get("error")
                        .or_else(|| parsed.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or("检查更新失败");
                    return Err(msg.to_string());
                }
            }
            if out.status.success() {
                Ok(read_update_status(&state.cfg))
            } else {
                Err("检查更新执行失败".to_string())
            }
        }
        "update_apply" => {
            let target = params.get("target_version").and_then(Value::as_str);
            let force = params.get("force").and_then(Value::as_bool).unwrap_or(false);
            let requested_by = params
                .get("requested_by")
                .and_then(Value::as_str)
                .unwrap_or("kuroshio-hub");
            write_update_trigger(&state.cfg, target, force, requested_by).map_err(|(_, m)| m)
        }
        "update_ledger_config" => {
            let req: LedgerConfigUpdateReq = serde_json::from_value(params.clone())
                .map_err(|e| format!("流量账本参数无效: {e}"))?;
            let nodes = state.ledger.update_node_config(&req)?;
            Ok(json!({ "traffic_ledger": nodes }))
        }
        "sync_config" => apply_sync_bundle(&state.cfg, params).await,
        "save_sub_snapshot" => save_sub_snapshot(&state.cfg, params),
        "ingest_cf_telemetry" => {
            let isp = params
                .get("isp")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .trim()
                .to_ascii_lowercase();
            let samples_val = params.get("samples").cloned().unwrap_or(json!([]));
            let req: CfTelemetryReq = serde_json::from_value(json!({ "samples": samples_val }))
                .map_err(|e| format!("CF 遥测样本格式非法: {e}"))?;
            let mut headers = HeaderMap::new();
            if let Ok(hv) = AxumHeaderValue::from_str(&isp) {
                headers.insert("x-kuroshio-isp", hv);
            }
            let accepted = ingest_telemetry(&state.cfg, &headers, &req)?;
            let (rebuilt, msg) = run_subscription_rebuild(&state.cfg, false).await;
            Ok(json!({ "accepted": accepted, "isp": isp, "rebuilt": rebuilt, "message": msg }))
        }
        other => Err(format!("未知 RPC 操作: {other}")),
    }
}

async fn run_single_session(state: Arc<AppState>, tls: &TlsConnector) -> (u64, Result<(), String>) {
    let hub = &state.cfg.hub;
    let (ws_url, host, port) = match build_hub_ws_url(&hub.url, &hub.cluster_id) {
        Ok(v) => v,
        Err(e) => return (0, Err(e)),
    };
    let Some(token) = read_text_trimmed(&hub.token_file).filter(|s| !s.is_empty()) else {
        return (
            0,
            Err(format!("Hub Agent Token 文件为空或不存在: {}", hub.token_file)),
        );
    };

    let tcp = match tokio::time::timeout(Duration::from_secs(12), TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return (0, Err(format!("连接 {host}:{port} 失败: {e}"))),
        Err(_) => return (0, Err(format!("连接 {host}:{port} 超时"))),
    };
    let _ = tcp.set_nodelay(true);
    configure_hub_tcp_keepalive(&tcp);

    let server_name = match ServerName::try_from(host.clone()) {
        Ok(s) => s,
        Err(_) => return (0, Err(format!("非法 TLS 主机名: {host}"))),
    };
    let tls_stream = match tokio::time::timeout(Duration::from_secs(12), tls.connect(server_name, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return (0, Err(format!("TLS 握手失败: {e}"))),
        Err(_) => return (0, Err("TLS 握手超时".to_string())),
    };

    let mut req = match ws_url.into_client_request() {
        Ok(r) => r,
        Err(e) => return (0, Err(format!("构造 WS 请求失败: {e}"))),
    };
    let auth_val = match HeaderValue::from_str(&format!("Bearer {token}")) {
        Ok(v) => v,
        Err(_) => return (0, Err("Agent Token 含非法字符".to_string())),
    };
    req.headers_mut().insert("Authorization", auth_val);

    let (ws_stream, _) = match tokio::time::timeout(
        Duration::from_secs(12),
        tokio_tungstenite::client_async_with_config(req, tls_stream, None),
    )
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return (0, Err(format!("WebSocket 握手失败: {e}"))),
        Err(_) => return (0, Err("WebSocket 握手超时".to_string())),
    };

    let connected_at = std::time::Instant::now();
    let mut last_inbound = std::time::Instant::now();
    eprintln!(
        "kuroshio-hub-agent: connected to wss://{}:{}/agent/ws?cluster_id={}",
        host, port, hub.cluster_id
    );

    let (mut sink, mut stream) = ws_stream.split();
    let hello = build_hello_or_heartbeat(&state, "hello");
    if let Err(e) = sink.send(Message::Text(hello.to_string().into())).await {
        return (connected_at.elapsed().as_secs(), Err(format!("发送 hello 失败: {e}")));
    }

    let hb_secs = hub.heartbeat_sec.clamp(10, 300);
    let read_idle_limit = Duration::from_secs(hb_secs * 2 + 15);
    let mut hb_timer = tokio::time::interval(Duration::from_secs(hb_secs));
    hb_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    hb_timer.tick().await; // 跳过首 tick（刚发过 hello）

    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(32);

    loop {
        tokio::select! {
            _ = hb_timer.tick() => {
                if last_inbound.elapsed() > read_idle_limit {
                    return (
                        connected_at.elapsed().as_secs(),
                        Err("Hub WebSocket 长期无响应（心跳超时）".to_string()),
                    );
                }
                let hb = build_hello_or_heartbeat(&state, "heartbeat");
                if let Err(e) = sink.send(Message::Text(hb.to_string().into())).await {
                    return (connected_at.elapsed().as_secs(), Err(format!("发送 heartbeat 失败: {e}")));
                }
                if let Err(e) = sink.send(Message::Text(r#"{"type":"ping"}"#.to_string().into())).await {
                    return (connected_at.elapsed().as_secs(), Err(format!("发送 ping 失败: {e}")));
                }
            }
            Some(out_msg) = rx.recv() => {
                if let Err(e) = sink.send(Message::Text(out_msg.into())).await {
                    return (connected_at.elapsed().as_secs(), Err(format!("发送 RPC 响应失败: {e}")));
                }
            }
            incoming = stream.next() => {
                let Some(frame) = incoming else {
                    return (connected_at.elapsed().as_secs(), Err("WebSocket 连接已由远端关闭".to_string()));
                };
                match frame {
                    Ok(Message::Text(txt)) => {
                        last_inbound = std::time::Instant::now();
                        let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                            continue;
                        };
                        if val.get("type").and_then(Value::as_str) == Some("rpc_req") {
                            let id = val.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                            let op = val.get("op").and_then(Value::as_str).unwrap_or("").to_string();
                            let params = val.get("params").cloned().unwrap_or(json!({}));
                            if id.is_empty() || op.is_empty() {
                                continue;
                            }
                            let st = Arc::clone(&state);
                            let tx_c = tx.clone();
                            tokio::spawn(async move {
                                let res = handle_rpc(st, &op, &params).await;
                                let payload = match res {
                                    Ok(data) => json!({ "type": "rpc_res", "id": id, "ok": true, "data": data }),
                                    Err(error) => json!({ "type": "rpc_res", "id": id, "ok": false, "error": error }),
                                };
                                let _ = tx_c.send(payload.to_string()).await;
                            });
                        }
                    }
                    Ok(Message::Ping(data)) => {
                        last_inbound = std::time::Instant::now();
                        let _ = sink.send(Message::Pong(data)).await;
                    }
                    Ok(Message::Pong(_)) => {
                        last_inbound = std::time::Instant::now();
                    }
                    Ok(Message::Close(_)) => {
                        return (connected_at.elapsed().as_secs(), Err("收到 WebSocket Close 帧".to_string()));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        return (connected_at.elapsed().as_secs(), Err(format!("读取 WS 帧失败: {e}")));
                    }
                }
            }
        }
    }
}

pub fn spawn_hub_agent(state: Arc<AppState>) {
    tokio::spawn(async move {
        let tls = match build_tls_connector() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("kuroshio-hub-agent: TLS init failed: {e}");
                return;
            }
        };
        let mut backoff = 2u64;
        loop {
            let (connected_secs, res) = run_single_session(Arc::clone(&state), &tls).await;
            let (wait_sec, next_backoff) = next_reconnect_backoff(backoff, connected_secs);
            backoff = next_backoff;
            match res {
                Ok(()) => {}
                Err(err) => {
                    eprintln!("kuroshio-hub-agent: disconnected ({err}), retrying in {wait_sec}s");
                }
            }
            tokio::time::sleep(Duration::from_secs(wait_sec)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthManager;
    use crate::system::{LiveSampler, MetricsCaches};
    use crate::telemetry_history::TelemetryHistory;
    use crate::traffic_ledger::TrafficLedger;
    use std::fs;

    #[test]
    fn validates_hub_ws_url_strictly() {
        assert!(build_hub_ws_url("http://hub.example.invalid", "jp").is_err());
        assert!(build_hub_ws_url("https://user:pass@hub.example.invalid", "jp").is_err());
        assert!(build_hub_ws_url("https://hub.example.invalid", "bad/id").is_err());
        let (u, h, p) = build_hub_ws_url("https://hub.example.invalid/", "jp").unwrap();
        assert_eq!(u, "wss://hub.example.invalid/agent/ws?cluster_id=jp");
        assert_eq!(h, "hub.example.invalid");
        assert_eq!(p, 443);
    }

    #[test]
    fn resets_reconnect_backoff_after_stable_session() {
        // 稳定长连接（>=30s，例如 CF 边缘 100min 正常回收）立即重置为 1s 重连
        assert_eq!(next_reconnect_backoff(30, 6000), (1, 2));
        assert_eq!(next_reconnect_backoff(16, 30), (1, 2));
        // 短命失败会话按指数退避并封顶 30s
        assert_eq!(next_reconnect_backoff(2, 0), (2, 4));
        assert_eq!(next_reconnect_backoff(4, 5), (4, 8));
        assert_eq!(next_reconnect_backoff(16, 29), (16, 30));
        assert_eq!(next_reconnect_backoff(30, 0), (30, 30));
    }

    #[tokio::test]
    async fn handle_rpc_sync_config_and_rejects_unknown_op() {
        let dir = format!("/tmp/kuroshio-hub-agent-test-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.base_domain = "example.com".to_string();
        cfg.update_sub_script = "/nonexistent/update-cf-sub.py".to_string();
        cfg.hub.sub_fallback_dir = format!("{dir}/sub-fallback");

        let state = Arc::new(AppState {
            auth: AuthManager::new(&cfg),
            ledger: TrafficLedger::new(&cfg),
            history: TelemetryHistory::new(&cfg),
            sampler: LiveSampler::new(),
            caches: MetricsCaches::new(),
            cfg,
        });

        let bad = handle_rpc(Arc::clone(&state), "shell_exec", &json!({})).await;
        assert!(bad.is_err());

        let sync_params = json!({
            "revision": 420001,
            "settings": {
                "routing": {
                    "direct_bypass_domains": ["example.org", "intra"],
                    "solo_ai_primary": "hysteria2"
                }
            },
            "ai_routes": {
                "domains": {
                    "api.example.net": {
                        "route": "landing_first",
                        "locked": true,
                        "updated_at": 1700000000
                    }
                },
                "ignored": ["ignore.example.net"]
            }
        });
        let res = handle_rpc(Arc::clone(&state), "sync_config", &sync_params)
            .await
            .unwrap();
        assert_eq!(res["applied_rev"], 420001);
        assert_eq!(load_applied_rev(&state.cfg), 420001);
        let ai = load_learned_ai(&state.cfg);
        assert!(ai.domains.contains_key("api.example.net"));
        assert_eq!(ai.ignored, vec!["ignore.example.net".to_string()]);
        let (eff, has_ov) = load_effective_settings(&state.cfg);
        assert!(has_ov);
        assert_eq!(eff.routing.solo_ai_primary, "hysteria2");

        // Stage 2: save_sub_snapshot 正常落盘与超限拒绝
        let snap_res = handle_rpc(
            Arc::clone(&state),
            "save_sub_snapshot",
            &json!({
                "clash_yaml": "mixed-port: 7897\nproxies: []\n",
                "nodes_txt": "dmxlc3M6Ly8=\n",
                "single_clash_yaml": "mixed-port: 7897\n",
                "updated_at": 1700000123
            }),
        )
        .await
        .unwrap();
        assert_eq!(snap_res["saved"], true);
        assert!(fs::read_to_string(format!("{dir}/sub-fallback/clash.yaml"))
            .unwrap()
            .contains("mixed-port: 7897"));
        assert!(fs::read_to_string(format!("{dir}/sub-fallback/nodes.txt")).is_ok());
        assert!(fs::read_to_string(format!("{dir}/sub-fallback/meta.json")).is_ok());

        let oversized = "x".repeat(MAX_SUB_SNAPSHOT_BYTES + 1);
        let too_big = handle_rpc(
            Arc::clone(&state),
            "save_sub_snapshot",
            &json!({ "clash_yaml": oversized }),
        )
        .await;
        assert!(too_big.is_err());

        // Stage 3: ingest_cf_telemetry 写入合法 CF 样本并拒绝非 CF IP
        let tele_ok = handle_rpc(
            Arc::clone(&state),
            "ingest_cf_telemetry",
            &json!({
                "isp": "ct",
                "samples": [
                    { "ip": "104.18.12.34", "rtt_ms": 48.5 },
                    { "ip": "198.51.100.10", "rtt_ms": 10.0 }
                ]
            }),
        )
        .await
        .unwrap();
        assert_eq!(tele_ok["accepted"], 1);
        assert_eq!(tele_ok["isp"], "ct");
        let saved_tele = fs::read_to_string(format!("{dir}/cf-client-telemetry.json")).unwrap();
        assert!(saved_tele.contains("104.18.12.34"));
        assert!(!saved_tele.contains("198.51.100.10"));

        let tele_bad = handle_rpc(
            Arc::clone(&state),
            "ingest_cf_telemetry",
            &json!({
                "isp": "ct",
                "samples": [{ "ip": "198.51.100.10", "rtt_ms": 10.0 }]
            }),
        )
        .await;
        assert!(tele_bad.is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
