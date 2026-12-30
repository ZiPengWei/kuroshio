mod ai_routes;
mod auth;
mod cf_telemetry;
mod config;
mod fs_util;
mod hub_agent;
mod notify;
mod redact;
mod settings;
mod system;
mod telemetry_history;
mod time_util;
mod traffic_ledger;
mod update;

use crate::ai_routes::{
    delete_ai_route_ex, load_learned_ai, render_rule_provider_yaml, report_ai_route,
    retest_ai_routes, unignore_ai_route, upsert_ai_route, verify_bearer_token, AiRouteReportReq,
};
use crate::auth::{build_session_cookie, extract_cookie, AuthManager, COOKIE_NAME};
use crate::cf_telemetry::{ingest_telemetry, CfTelemetryReq};
use crate::config::ConsoleRuntimeConfig;
use crate::notify::{get_notify_view, save_notify_config, trigger_test_notify, NotifyUpdateReq};
use crate::redact::read_log_tail;
use crate::settings::{
    default_settings_from_cfg, load_effective_settings, reset_user_settings, save_user_settings,
    write_singbox_sync_trigger, PersonalSettings,
};
use crate::system::{
    build_meta, build_public_meta, collect_overview, generate_qr_svg, persist_tick, LiveSampler,
    MetricsCaches,
};
use crate::telemetry_history::TelemetryHistory;
use crate::traffic_ledger::{LedgerConfigUpdateReq, TrafficLedger};
use crate::update::{read_update_status, write_update_trigger};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::process::Command;

pub(crate) struct AppState {
    pub(crate) cfg: ConsoleRuntimeConfig,
    pub(crate) auth: AuthManager,
    pub(crate) ledger: TrafficLedger,
    pub(crate) history: TelemetryHistory,
    pub(crate) sampler: LiveSampler,
    pub(crate) caches: MetricsCaches,
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    remember: bool,
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
    #[serde(default)]
    new_username: Option<String>,
}

#[derive(Deserialize)]
struct OverviewQuery {
    #[serde(default)]
    nodes: Option<u8>,
}

#[derive(Deserialize)]
struct RangeQuery {
    #[serde(default = "default_range")]
    range: String,
}
fn default_range() -> String {
    "24h".to_string()
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default = "default_log_source")]
    source: String,
    #[serde(default = "default_log_lines")]
    lines: usize,
}
fn default_log_source() -> String {
    "anti-cn-guard".to_string()
}
fn default_log_lines() -> usize {
    100
}

#[derive(Deserialize)]
struct QrQuery {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    data: Option<String>,
}

#[derive(Deserialize)]
struct DeleteAiQuery {
    #[serde(default)]
    ignore: bool,
}

#[derive(Deserialize)]
struct UpsertAiReq {
    domain: String,
    route: String,
    #[serde(default = "default_true")]
    locked: bool,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct RetestAiReq {
    #[serde(default)]
    domain: Option<String>,
}

#[derive(Deserialize)]
struct UnignoreAiReq {
    domain: String,
}

#[derive(Deserialize, Default)]
struct UpdateApplyReq {
    #[serde(default)]
    target_version: Option<String>,
    #[serde(default)]
    force: bool,
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "ok": false, "error": msg }))).into_response()
}

fn require_auth(state: &AppState, headers: &HeaderMap, need_csrf: bool) -> Result<auth::SessionInfo, Response> {
    if !state.auth.is_origin_allowed(headers) {
        return Err(json_err(StatusCode::FORBIDDEN, "Origin 不在允许列表"));
    }
    let Some(sess) = state.auth.validate_session(headers) else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "未登录或会话已过期"));
    };
    if need_csrf && !state.auth.validate_csrf(headers, &sess) {
        return Err(json_err(StatusCode::FORBIDDEN, "CSRF 校验失败"));
    }
    Ok(sess)
}

async fn serve_index(State(state): State<Arc<AppState>>) -> Response {
    let html = fs::read_to_string(&state.cfg.static_index)
        .unwrap_or_else(|_| "<!doctype html><h1>Kuroshio Console index.html not found</h1>".to_string());
    let mut resp = Html(html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn api_auth_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let initialized = state.auth.is_initialized();
    let sess = state.auth.validate_session(&headers);
    let anti_cn: Option<serde_json::Value> =
        crate::fs_util::read_json_file(&state.cfg.state_path("anti-cn-state.json"));
    let cf_state: Option<serde_json::Value> =
        crate::fs_util::read_json_file(&state.cfg.state_path("cf-preferred-state.json"));
    let body = match sess {
        Some(s) => json!({
            "ok": true,
            "initialized": initialized,
            "authenticated": true,
            "username": s.username,
            "csrf_token": s.csrf_token,
            "meta": build_meta(&state.cfg, &anti_cn, &cf_state),
        }),
        None => json!({
            "ok": true,
            "initialized": initialized,
            "authenticated": false,
            "username": "",
            "csrf_token": "",
            "meta": build_public_meta(&state.cfg, &anti_cn, &cf_state),
        }),
    };
    let mut resp = Json(body).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn api_setup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    if !state.auth.is_origin_allowed(&headers) {
        return json_err(StatusCode::FORBIDDEN, "Origin 不在允许列表");
    }
    if state.auth.is_initialized() {
        return json_err(StatusCode::CONFLICT, "管理员密码已初始化，请直接登录");
    }
    if let Err(e) = state.auth.update_credentials(req.username.as_deref(), &req.password, None) {
        return json_err(StatusCode::BAD_REQUEST, &e);
    }
    let (sid, info, ttl) = state.auth.create_session(req.remember);
    let mut resp = Json(json!({ "ok": true, "csrf_token": info.csrf_token, "username": info.username })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&build_session_cookie(&sid, ttl)).unwrap(),
    );
    resp
}

async fn api_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    if !state.auth.is_origin_allowed(&headers) {
        return json_err(StatusCode::FORBIDDEN, "Origin 不在允许列表");
    }
    let ip = state.auth.client_ip(&headers);
    if let Err(msg) = state.auth.check_rate_limit(&ip) {
        return json_err(StatusCode::TOO_MANY_REQUESTS, &msg);
    }
    if !state.auth.verify_credentials(req.username.as_deref(), &req.password) {
        state.auth.record_failure(&ip);
        return json_err(StatusCode::UNAUTHORIZED, "账号或密码错误");
    }
    let (sid, info, ttl) = state.auth.create_session(req.remember);
    let mut resp = Json(json!({ "ok": true, "csrf_token": info.csrf_token, "username": info.username })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&build_session_cookie(&sid, ttl)).unwrap(),
    );
    resp
}

async fn api_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    state.auth.destroy_session(&headers);
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&build_session_cookie("", 0)).unwrap(),
    );
    resp
}

async fn api_change_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    if !state.auth.verify_password(&req.current_password) {
        return json_err(StatusCode::UNAUTHORIZED, "原密码不正确");
    }
    let cur_sid = extract_cookie(&headers, COOKIE_NAME);
    match state.auth.update_credentials(req.new_username.as_deref(), &req.new_password, cur_sid.as_deref()) {
        Ok(new_csrf) => {
            if new_csrf.is_empty() {
                let (sid, info, ttl) = state.auth.create_session(false);
                let mut resp = Json(json!({ "ok": true, "csrf_token": info.csrf_token, "username": info.username })).into_response();
                resp.headers_mut().insert(
                    header::SET_COOKIE,
                    HeaderValue::from_str(&build_session_cookie(&sid, ttl)).unwrap(),
                );
                resp
            } else {
                Json(json!({ "ok": true, "csrf_token": new_csrf, "username": state.auth.get_username() })).into_response()
            }
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_overview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<OverviewQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, false) {
        return r;
    }
    let include_nodes = q.nodes.unwrap_or(1) != 0;
    Json(json!({
        "ok": true,
        "data": collect_overview(&state.cfg, &state.ledger, &state.sampler, &state.caches, include_nodes),
    }))
    .into_response()
}

async fn api_telemetry_history(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, false) {
        return r;
    }
    let range = if q.range == "7d" { "7d" } else { "24h" };
    let pts = state.history.query(range);
    Json(json!({ "ok": true, "range": range, "points": pts })).into_response()
}

async fn api_traffic_ledger_summary(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !verify_bearer_token(&state.cfg, &headers) {
        return json_err(StatusCode::UNAUTHORIZED, "Bearer Token 无效");
    }
    let nodes = state.ledger.snapshot();
    let mut resp = Json(json!({ "ok": true, "nodes": nodes })).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn api_traffic_ledger_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LedgerConfigUpdateReq>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    match state.ledger.update_node_config(&req) {
        Ok(nodes) => Json(json!({ "ok": true, "traffic_ledger": nodes })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_notify_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers, false) {
        return r;
    }
    Json(json!({ "ok": true, "notify": get_notify_view(&state.cfg) })).into_response()
}

async fn api_notify_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<NotifyUpdateReq>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    match save_notify_config(&state.cfg, &req) {
        Ok(v) => Json(json!({ "ok": true, "notify": v })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_notify_test(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    match trigger_test_notify(&state.cfg) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg, "notify": get_notify_view(&state.cfg) })).into_response(),
        Err(e) => json_err(StatusCode::BAD_GATEWAY, &e),
    }
}

async fn run_script_action(
    state: Arc<AppState>,
    headers: HeaderMap,
    script_path: &'static str,
    label: &'static str,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    match Command::new("python3").arg(script_path).env("FORCE_BW_PROBE", "1").output().await {
        Ok(o) if o.status.success() => Json(json!({ "ok": true, "message": format!("{} 已完成", label) })).into_response(),
        Ok(o) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("{} 失败: {}", label, String::from_utf8_lossy(&o.stderr).trim()),
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("执行异常: {}", e)),
    }
}

async fn api_action_cf(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    run_script_action(state, headers, "/usr/local/bin/update-cf-sub.py", "CF 三网优选与订阅刷新").await
}

async fn api_action_watchdog(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    let label = if state.cfg.relays_configured > 0 {
        "中转池巡检与三网回程探测"
    } else {
        "国内三网回程延迟探测"
    };
    match Command::new("python3")
        .arg("/usr/local/bin/relay-watchdog.py")
        .env("FORCE_BW_PROBE", "1")
        .output()
        .await
    {
        Ok(o) if o.status.success() => {
            persist_tick(&state.cfg, &state.ledger, &state.history, &state.sampler);
            Json(json!({ "ok": true, "message": format!("{} 已完成", label) })).into_response()
        }
        Ok(o) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("{} 失败: {}", label, String::from_utf8_lossy(&o.stderr).trim()),
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("执行异常: {}", e)),
    }
}

async fn api_action_anticn(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    run_script_action(state, headers, "/usr/local/bin/anti-cn-guard.py", "Anti-CN 生态原生体检").await
}

fn no_store_json(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub(crate) async fn run_subscription_rebuild(cfg: &ConsoleRuntimeConfig, fast: bool) -> (bool, String) {
    let script = cfg.update_sub_script.trim();
    if script.is_empty() || !std::path::Path::new(script).is_file() {
        return (false, "未找到订阅生成脚本".to_string());
    }
    let mut cmd = Command::new("python3");
    cmd.arg(script);
    let timeout_secs = if fast {
        cmd.arg("--fast");
        15
    } else {
        30
    };
    cmd.kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
        Ok(Ok(o)) if o.status.success() => (true, "ok".to_string()),
        Ok(Ok(o)) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            (false, if err.is_empty() { format!("exit {:?}", o.status.code()) } else { err.chars().take(180).collect() })
        }
        Ok(Err(e)) => (false, e.to_string()),
        Err(_) => (false, format!("timeout ({timeout_secs}s)")),
    }
}

async fn api_settings_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers, false) {
        return r;
    }
    let (settings, has_override) = load_effective_settings(&state.cfg);
    let defaults = default_settings_from_cfg(&state.cfg);
    no_store_json(
        StatusCode::OK,
        json!({
            "ok": true,
            "has_override": has_override,
            "settings": settings,
            "defaults": defaults,
            "relays_configured": state.cfg.relays_configured,
        }),
    )
}

async fn api_settings_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PersonalSettings>,
) -> Response {
    let sess = match require_auth(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (_, had_override) = load_effective_settings(&state.cfg);
    let (saved, diff) = match save_user_settings(&state.cfg, req, &sess.username) {
        Ok(res) => res,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
    };

    let need_sub = diff.sub_changed || !had_override;
    let (sub_rebuilt, sub_msg) = if need_sub {
        run_subscription_rebuild(&state.cfg, !diff.cf_seeds_changed).await
    } else {
        (false, "skipped".to_string())
    };
    let singbox_triggered = if diff.singbox_changed {
        write_singbox_sync_trigger(&state.cfg, &sess.username).unwrap_or(false)
    } else {
        false
    };
    let mut parts = Vec::new();
    if need_sub {
        parts.push(if sub_rebuilt {
            "订阅已即时重渲染".to_string()
        } else {
            format!("订阅重渲染未完成（{sub_msg}）")
        });
    }
    if diff.singbox_changed {
        parts.push(if singbox_triggered {
            "已触发 sing-box 同步".to_string()
        } else {
            "将在下次巡检时同步 sing-box".to_string()
        });
    }
    if parts.is_empty() {
        parts.push("配置已保存".to_string());
    }
    no_store_json(
        StatusCode::OK,
        json!({
            "ok": true,
            "has_override": true,
            "settings": saved,
            "apply": {
                "sub_rebuilt": sub_rebuilt,
                "sub_message": sub_msg,
                "singbox_triggered": singbox_triggered,
                "message": parts.join(" · "),
            },
        }),
    )
}

async fn api_settings_reset(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let sess = match require_auth(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let defaults = match reset_user_settings(&state.cfg) {
        Ok(d) => d,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    let (sub_rebuilt, sub_msg) = run_subscription_rebuild(&state.cfg, true).await;
    let singbox_triggered = write_singbox_sync_trigger(&state.cfg, &sess.username).unwrap_or(false);
    no_store_json(
        StatusCode::OK,
        json!({
            "ok": true,
            "has_override": false,
            "settings": defaults,
            "apply": {
                "sub_rebuilt": sub_rebuilt,
                "sub_message": sub_msg,
                "singbox_triggered": singbox_triggered,
                "message": if sub_rebuilt {
                    "已恢复集群默认并重渲染订阅"
                } else {
                    "已恢复集群默认"
                },
            },
        }),
    )
}

async fn api_update_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers, false) {
        return r;
    }
    Json(json!({ "ok": true, "update": read_update_status(&state.cfg) })).into_response()
}

async fn api_update_check(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    let mut cmd = Command::new("python3");
    cmd.arg("/usr/local/bin/kuroshio-self-update.py")
        .arg("--check")
        .arg("--json")
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(20), cmd.output()).await {
        Ok(Ok(o)) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            if let Some(last_line) = stdout.lines().rev().find(|l| !l.trim().is_empty()) {
                if let Ok(parsed) = serde_json::from_str::<Value>(last_line) {
                    if o.status.success() {
                        return Json(json!({ "ok": true, "update": parsed })).into_response();
                    }
                    let msg = parsed
                        .get("error")
                        .or_else(|| parsed.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or("检查更新失败");
                    return json_err(StatusCode::BAD_GATEWAY, msg);
                }
            }
            if o.status.success() {
                Json(json!({ "ok": true, "update": read_update_status(&state.cfg) })).into_response()
            } else {
                let err_txt = String::from_utf8_lossy(&o.stderr).trim().to_string();
                let msg = if err_txt.is_empty() {
                    "检查更新执行失败".to_string()
                } else {
                    format!("检查更新失败: {}", err_txt)
                };
                json_err(StatusCode::BAD_GATEWAY, &msg)
            }
        }
        Ok(Err(e)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("启动检查更新失败: {}", e)),
        Err(_) => json_err(StatusCode::GATEWAY_TIMEOUT, "检查更新超时（20s）"),
    }
}

async fn api_update_apply(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req: Option<Json<UpdateApplyReq>>,
) -> Response {
    let sess = match require_auth(&state, &headers, true) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let body = req.map(|j| j.0).unwrap_or_default();
    match write_update_trigger(
        &state.cfg,
        body.target_version.as_deref(),
        body.force,
        &sess.username,
    ) {
        Ok(update_state) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "ok": true,
                "message": "已提交在线自更新任务",
                "update": update_state,
            })),
        )
            .into_response(),
        Err((status, msg)) => json_err(status, &msg),
    }
}

async fn api_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, false) {
        return r;
    }
    let lines = read_log_tail(&state.cfg, &q.source, q.lines);
    Json(json!({ "ok": true, "source": q.source, "lines": lines })).into_response()
}

async fn api_qr(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<QrQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, false) {
        return r;
    }
    let meta = build_meta(&state.cfg, &None, &None);
    let content = if let Some(raw) = q.data.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if raw.len() > 2048 {
            return json_err(StatusCode::BAD_REQUEST, "二维码内容过长");
        }
        raw.to_string()
    } else {
        match q.target.as_deref().unwrap_or("cf") {
            "direct" => meta["sub_url_direct"].as_str().unwrap_or("").to_string(),
            "nodes_cf" => meta["nodes_url_cf"].as_str().unwrap_or("").to_string(),
            "nodes_direct" => meta["nodes_url_direct"].as_str().unwrap_or("").to_string(),
            _ => meta["sub_url_cf"].as_str().unwrap_or("").to_string(),
        }
    };
    match generate_qr_svg(&content) {
        Ok(svg) => ([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_ai_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !verify_bearer_token(&state.cfg, &headers) {
        return json_err(StatusCode::UNAUTHORIZED, "Bearer Token 无效");
    }
    let store = load_learned_ai(&state.cfg);
    let domains: Vec<String> = store.domains.keys().cloned().collect();
    let count = domains.len();
    Json(json!({ "ok": true, "domains": domains, "count": count })).into_response()
}

async fn api_ai_report(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AiRouteReportReq>,
) -> Response {
    if !verify_bearer_token(&state.cfg, &headers) {
        return json_err(StatusCode::UNAUTHORIZED, "Bearer Token 无效");
    }
    match report_ai_route(&state.cfg, &req) {
        Ok(store) => Json(json!({ "ok": true, "count": store.domains.len() })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_ai_upsert(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpsertAiReq>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    match upsert_ai_route(&state.cfg, &req.domain, &req.route, req.locked) {
        Ok(store) => Json(json!({ "ok": true, "ai_routes": store })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_ai_retest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RetestAiReq>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    match retest_ai_routes(&state.cfg, req.domain.as_deref()) {
        Ok(store) => Json(json!({ "ok": true, "ai_routes": store })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_ai_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(domain): Path<String>,
    Query(q): Query<DeleteAiQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    match delete_ai_route_ex(&state.cfg, &domain, q.ignore) {
        Ok(store) => Json(json!({ "ok": true, "ai_routes": store })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_ai_unignore(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UnignoreAiReq>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers, true) {
        return r;
    }
    match unignore_ai_route(&state.cfg, &req.domain) {
        Ok(store) => Json(json!({ "ok": true, "ai_routes": store })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_rule_provider(
    State(state): State<Arc<AppState>>,
    Path((token, route)): Path<(String, String)>,
) -> Response {
    let expected = state.cfg.sub_token.as_bytes();
    if expected.is_empty() || !bool::from(token.as_bytes().ct_eq(expected)) {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    let yaml = render_rule_provider_yaml(&state.cfg, &route);
    (
        [
            (header::CONTENT_TYPE, "text/yaml; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        yaml,
    )
        .into_response()
}

async fn api_cf_telemetry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CfTelemetryReq>,
) -> Response {
    if !verify_bearer_token(&state.cfg, &headers) {
        return json_err(StatusCode::UNAUTHORIZED, "Bearer Token 无效");
    }
    match ingest_telemetry(&state.cfg, &headers, &req) {
        Ok(n) => {
            let rebuilt = matches!(
                tokio::time::timeout(
                    Duration::from_secs(8),
                    Command::new("python3")
                        .arg("/usr/local/bin/update-cf-sub.py")
                        .output(),
                )
                .await,
                Ok(Ok(out)) if out.status.success()
            );
            Json(json!({ "ok": true, "accepted": n, "rebuilt": rebuilt })).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

#[tokio::main]
async fn main() {
    if std::env::args().skip(1).any(|a| a == "--version" || a == "-V") {
        println!("kuroshio-console {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let cfg = ConsoleRuntimeConfig::load();
    let listen = cfg.listen_addr.clone();
    let state = Arc::new(AppState {
        auth: AuthManager::new(&cfg),
        ledger: TrafficLedger::new(&cfg),
        history: TelemetryHistory::new(&cfg),
        sampler: LiveSampler::new(),
        caches: MetricsCaches::new(),
        cfg,
    });

    // Background 2s live CPU/NIC/sparkline sampler; persists ledger & history every 120s (60 ticks)
    let bg = Arc::clone(&state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick: u64 = 0;
        let mut last_relay_ts: i64 = 0;
        loop {
            ticker.tick().await;
            tick = tick.wrapping_add(1);
            bg.sampler.sample_2s();
            if tick % 60 == 1 {
                persist_tick(&bg.cfg, &bg.ledger, &bg.history, &bg.sampler);
            } else if tick % 10 == 0 {
                // Ingest relay counter updates promptly when relay-watchdog writes a fresh state
                let rs: Option<Value> = crate::fs_util::read_json_file(&bg.cfg.state_path("relay-state.json"));
                let rts = rs.as_ref().and_then(|v| v.get("ts")).and_then(Value::as_i64).unwrap_or(0);
                if rts > last_relay_ts && rts > 0 {
                    last_relay_ts = rts;
                    let counters = crate::system::extract_relay_counters_from_state(&rs);
                    bg.ledger.ingest_sample(&counters);
                }
            }
        }
    });

    let app = Router::new()
        .route("/console", get(serve_index))
        .route("/console/", get(serve_index))
        .route("/console/index.html", get(serve_index))
        .route("/console/api/auth/status", get(api_auth_status))
        .route("/console/api/setup", post(api_setup))
        .route("/console/api/login", post(api_login))
        .route("/console/api/logout", post(api_logout))
        .route("/console/api/change-password", post(api_change_password))
        .route("/console/api/overview", get(api_overview))
        .route("/console/api/telemetry/history", get(api_telemetry_history))
        .route("/console/api/traffic-ledger/summary", get(api_traffic_ledger_summary))
        .route("/console/api/traffic-ledger/config", post(api_traffic_ledger_config))
        .route("/console/api/notify", get(api_notify_get).post(api_notify_save))
        .route("/console/api/notify/test", post(api_notify_test))
        .route("/console/api/settings", get(api_settings_get).post(api_settings_save))
        .route("/console/api/settings/reset", post(api_settings_reset))
        .route("/console/api/actions/update-cf", post(api_action_cf))
        .route("/console/api/actions/run-watchdog", post(api_action_watchdog))
        .route("/console/api/actions/run-anticn", post(api_action_anticn))
        .route("/console/api/update/status", get(api_update_status))
        .route("/console/api/update/check", post(api_update_check))
        .route("/console/api/update/apply", post(api_update_apply))
        .route("/console/api/logs", get(api_logs))
        .route("/console/api/qr", get(api_qr))
        .route("/console/api/ai-routes/list", get(api_ai_list))
        .route("/console/api/ai-routes/report", post(api_ai_report))
        .route("/console/api/ai-routes/upsert", post(api_ai_upsert))
        .route("/console/api/ai-routes/retest", post(api_ai_retest))
        .route("/console/api/ai-routes/unignore", post(api_ai_unignore))
        .route("/console/api/ai-routes/{domain}", delete(api_ai_delete))
        .route("/console/rules/{token}/{route}", get(api_rule_provider))
        .route("/console/api/cf-telemetry", post(api_cf_telemetry))
        .with_state(Arc::clone(&state));

    // Optionally start outbound Hub WebSocket Agent (pure Rust TLS + WSS)
    if state.cfg.hub.enabled {
        hub_agent::spawn_hub_agent(Arc::clone(&state));
    }

    let listener = TcpListener::bind(&listen)
        .await
        .expect("failed to bind kuroshio-console listen_addr");
    eprintln!("kuroshio-console listening on {}", listen);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server exited unexpectedly");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn api_ai_list_enforces_bearer_auth_and_returns_domains() {
        let dir = format!("/tmp/kuroshio-console-list-test-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.base_domain = "example.com".to_string();
        fs::write(format!("{}/ai-learner-token", dir), "test-bearer-token-value\n").unwrap();
        upsert_ai_route(&cfg, "api.example.org", "landing_first", false).unwrap();

        let state = Arc::new(AppState {
            auth: AuthManager::new(&cfg),
            ledger: TrafficLedger::new(&cfg),
            history: TelemetryHistory::new(&cfg),
            sampler: LiveSampler::new(),
            caches: MetricsCaches::new(),
            cfg,
        });

        let resp_no_auth = api_ai_list(State(Arc::clone(&state)), HeaderMap::new()).await;
        assert_eq!(resp_no_auth.status(), StatusCode::UNAUTHORIZED);

        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer wrong-token"));
        let resp_bad = api_ai_list(State(Arc::clone(&state)), bad_hdrs).await;
        assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);

        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer test-bearer-token-value"),
        );
        let resp_ok = api_ai_list(State(Arc::clone(&state)), ok_hdrs).await;
        assert_eq!(resp_ok.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp_ok.into_body(), 65536).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["count"], 1);
        assert_eq!(v["domains"], json!(["api.example.org"]));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn api_update_routes_enforce_auth_csrf_validation_and_conflict() {
        let dir = format!("/tmp/kuroshio-console-upd-test-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.allowed_hosts = vec!["edge.example.com".to_string()];

        let state = Arc::new(AppState {
            auth: AuthManager::new(&cfg),
            ledger: TrafficLedger::new(&cfg),
            history: TelemetryHistory::new(&cfg),
            sampler: LiveSampler::new(),
            caches: MetricsCaches::new(),
            cfg,
        });

        // 1. 未登录访问均拒绝 401
        let st_unauth = api_update_status(State(Arc::clone(&state)), HeaderMap::new()).await;
        assert_eq!(st_unauth.status(), StatusCode::UNAUTHORIZED);
        let ck_unauth = api_update_check(State(Arc::clone(&state)), HeaderMap::new()).await;
        assert_eq!(ck_unauth.status(), StatusCode::UNAUTHORIZED);
        let ap_unauth = api_update_apply(State(Arc::clone(&state)), HeaderMap::new(), None).await;
        assert_eq!(ap_unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. 创建合法会话
        let (sid, info, _) = state.auth.create_session(false);
        let mut auth_hdrs = HeaderMap::new();
        auth_hdrs.insert(header::HOST, HeaderValue::from_static("edge.example.com"));
        auth_hdrs.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://edge.example.com"),
        );
        auth_hdrs.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{}={}", COOKIE_NAME, sid)).unwrap(),
        );

        // GET /status 不要求 CSRF
        let st_ok = api_update_status(State(Arc::clone(&state)), auth_hdrs.clone()).await;
        assert_eq!(st_ok.status(), StatusCode::OK);
        let body = axum::body::to_bytes(st_ok.into_body(), 65536).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["update"]["console_version"], env!("CARGO_PKG_VERSION"));

        // POST /apply 缺 CSRF 拒绝 403
        let ap_no_csrf = api_update_apply(State(Arc::clone(&state)), auth_hdrs.clone(), None).await;
        assert_eq!(ap_no_csrf.status(), StatusCode::FORBIDDEN);
        let ck_no_csrf = api_update_check(State(Arc::clone(&state)), auth_hdrs.clone()).await;
        assert_eq!(ck_no_csrf.status(), StatusCode::FORBIDDEN);

        // 带 CSRF
        auth_hdrs.insert(
            "x-csrf-token",
            HeaderValue::from_str(&info.csrf_token).unwrap(),
        );

        // 非法 target_version 返回 400
        let ap_bad = api_update_apply(
            State(Arc::clone(&state)),
            auth_hdrs.clone(),
            Some(Json(UpdateApplyReq {
                target_version: Some("v1.0;evil".to_string()),
                force: false,
            })),
        )
        .await;
        assert_eq!(ap_bad.status(), StatusCode::BAD_REQUEST);

        // 合法触发返回 202
        let ap_ok = api_update_apply(
            State(Arc::clone(&state)),
            auth_hdrs.clone(),
            Some(Json(UpdateApplyReq {
                target_version: Some("v1.4.0".to_string()),
                force: false,
            })),
        )
        .await;
        assert_eq!(ap_ok.status(), StatusCode::ACCEPTED);
        let ap_body = axum::body::to_bytes(ap_ok.into_body(), 65536).await.unwrap();
        let ap_v: Value = serde_json::from_slice(&ap_body).unwrap();
        assert_eq!(ap_v["ok"], true);
        assert_eq!(ap_v["update"]["state"], "queued");

        // 重复触发返回 409
        let ap_dup = api_update_apply(State(Arc::clone(&state)), auth_hdrs, None).await;
        assert_eq!(ap_dup.status(), StatusCode::CONFLICT);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn api_auth_status_redacts_sensitive_meta_and_username_when_unauthenticated() {
        use std::collections::BTreeSet;

        let dir = format!("/tmp/kuroshio-console-auth-status-test-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.base_domain = "example.invalid".to_string();
        cfg.landing_host = "lax.example.invalid".to_string();
        cfg.edge_host = "edge.example.invalid".to_string();
        cfg.ipv6_host = "v6.example.invalid".to_string();
        cfg.relay_floating_host = "relay.example.invalid".to_string();
        cfg.sub_token = "synthetic-sub-tok-9999".to_string();
        cfg.brand_name = "TestBrand".to_string();
        cfg.brand_emblem = "T".to_string();
        cfg.region_badge = "US · TEST".to_string();

        let state = Arc::new(AppState {
            auth: AuthManager::new(&cfg),
            ledger: TrafficLedger::new(&cfg),
            history: TelemetryHistory::new(&cfg),
            sampler: LiveSampler::new(),
            caches: MetricsCaches::new(),
            cfg,
        });
        state
            .auth
            .update_credentials(Some("custom_ops_user"), "TestPass123!", None)
            .unwrap();

        // 未登录态：严格脱敏且禁止缓存
        let resp_unauth = api_auth_status(State(Arc::clone(&state)), HeaderMap::new()).await;
        assert_eq!(resp_unauth.status(), StatusCode::OK);
        assert_eq!(
            resp_unauth
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let unauth_bytes = axum::body::to_bytes(resp_unauth.into_body(), 65536)
            .await
            .unwrap();
        let unauth_text = String::from_utf8(unauth_bytes.to_vec()).unwrap();
        let unauth_v: Value = serde_json::from_str(&unauth_text).unwrap();
        assert_eq!(unauth_v["ok"], true);
        assert_eq!(unauth_v["initialized"], true);
        assert_eq!(unauth_v["authenticated"], false);
        assert_eq!(unauth_v["username"], "");
        assert_eq!(unauth_v["csrf_token"], "");

        let meta_obj = unauth_v["meta"].as_object().unwrap();
        let actual_keys: BTreeSet<&str> = meta_obj.keys().map(String::as_str).collect();
        let expected_keys: BTreeSet<&str> =
            ["console_version", "brand_name", "brand_emblem", "region_badge"]
                .into_iter()
                .collect();
        assert_eq!(actual_keys, expected_keys);
        for forbidden_key in [
            "base_domain",
            "landing_host",
            "edge_host",
            "ipv6_host",
            "relay_floating_host",
            "update_repo",
            "sub_profile_name",
            "relays_configured",
            "sub_url_cf",
            "sub_url_direct",
            "nodes_url_cf",
            "nodes_url_direct",
        ] {
            assert!(!meta_obj.contains_key(forbidden_key), "leaked key: {forbidden_key}");
        }
        assert!(meta_obj.keys().all(|k| !k.starts_with("sub_url_") && !k.starts_with("nodes_url_")));
        assert!(!unauth_text.contains("synthetic-sub-tok-9999"));
        assert!(!unauth_text.contains("custom_ops_user"));
        assert!(!unauth_text.contains("example.invalid"));

        // 已登录态：返回完整元信息与会话用户名
        let (sid, info, _) = state.auth.create_session(false);
        let mut auth_hdrs = HeaderMap::new();
        auth_hdrs.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{}={}", COOKIE_NAME, sid)).unwrap(),
        );
        let resp_auth = api_auth_status(State(Arc::clone(&state)), auth_hdrs).await;
        assert_eq!(resp_auth.status(), StatusCode::OK);
        assert_eq!(
            resp_auth
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let auth_bytes = axum::body::to_bytes(resp_auth.into_body(), 65536)
            .await
            .unwrap();
        let auth_v: Value = serde_json::from_slice(&auth_bytes).unwrap();
        assert_eq!(auth_v["ok"], true);
        assert_eq!(auth_v["initialized"], true);
        assert_eq!(auth_v["authenticated"], true);
        assert_eq!(auth_v["username"], "custom_ops_user");
        assert_eq!(auth_v["csrf_token"], info.csrf_token);
        let auth_meta = auth_v["meta"].as_object().unwrap();
        for required_key in [
            "sub_url_cf",
            "sub_url_direct",
            "nodes_url_cf",
            "nodes_url_direct",
            "base_domain",
        ] {
            assert!(auth_meta.contains_key(required_key), "missing key: {required_key}");
        }
        assert_eq!(auth_v["meta"]["base_domain"], "example.invalid");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn api_traffic_ledger_summary_enforces_bearer_auth_and_returns_nodes() {
        use crate::config::LedgerNodeSeed;
        use std::collections::BTreeMap;

        let dir = format!(
            "/tmp/kuroshio-console-ledger-summary-test-{}",
            std::process::id()
        );
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.base_domain = "example.invalid".to_string();
        cfg.sub_token = "synthetic-sub-tok-ledger".to_string();
        cfg.ledger_nodes = vec![
            LedgerNodeSeed {
                id: "lax-test".to_string(),
                label: "LAX Test".to_string(),
                mode: "monthly".to_string(),
                quota_gb: 2000.0,
                accounting: "both".to_string(),
                reset_day: 1,
                reset_hour_cst: 0,
            },
            LedgerNodeSeed {
                id: "relay-test".to_string(),
                label: "Relay Test".to_string(),
                mode: "unlimited".to_string(),
                quota_gb: 0.0,
                accounting: "both".to_string(),
                reset_day: 1,
                reset_hour_cst: 0,
            },
        ];
        fs::write(
            format!("{}/ai-learner-token", dir),
            "synthetic-ledger-bearer-tok\n",
        )
        .unwrap();

        let ledger = TrafficLedger::new(&cfg);
        let gib: u64 = 1_073_741_824;
        let now = crate::time_util::now_unix();
        let mut c1 = BTreeMap::new();
        c1.insert("lax-test".to_string(), (gib, gib));
        c1.insert("relay-test".to_string(), (gib / 2, gib / 2));
        ledger.ingest_raw_counters(&c1, now);
        let mut c2 = BTreeMap::new();
        c2.insert("lax-test".to_string(), (gib * 101, gib));
        c2.insert("relay-test".to_string(), (gib / 2 + gib * 2, gib / 2 + gib * 3));
        ledger.ingest_raw_counters(&c2, now);

        let state = Arc::new(AppState {
            auth: AuthManager::new(&cfg),
            ledger,
            history: TelemetryHistory::new(&cfg),
            sampler: LiveSampler::new(),
            caches: MetricsCaches::new(),
            cfg,
        });

        let resp_no_auth =
            api_traffic_ledger_summary(State(Arc::clone(&state)), HeaderMap::new()).await;
        assert_eq!(resp_no_auth.status(), StatusCode::UNAUTHORIZED);

        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong-synthetic-token"),
        );
        let resp_bad = api_traffic_ledger_summary(State(Arc::clone(&state)), bad_hdrs).await;
        assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);

        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer synthetic-ledger-bearer-tok"),
        );
        let resp_ok = api_traffic_ledger_summary(State(Arc::clone(&state)), ok_hdrs).await;
        assert_eq!(resp_ok.status(), StatusCode::OK);
        assert_eq!(
            resp_ok
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let body = axum::body::to_bytes(resp_ok.into_body(), 65536)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(!text.contains("synthetic-ledger-bearer-tok"));
        assert!(!text.contains("synthetic-sub-tok-ledger"));
        assert!(!text.contains("example.invalid"));

        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["ok"], true);
        let nodes = v["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);

        let n0 = &nodes[0];
        assert_eq!(n0["id"], "lax-test");
        assert_eq!(n0["label"], "LAX Test");
        assert_eq!(n0["mode"], "monthly");
        assert_eq!(n0["quota_gb"], 2000.0);
        assert_eq!(n0["used_gb"], 100.0);
        assert_eq!(n0["day_used_gb"], 100.0);
        assert_eq!(n0["month_used_gb"], 100.0);
        assert_eq!(n0["pct"], 5.0);
        let n0_reset = n0["next_reset_cst"].as_str().unwrap();
        assert!(!n0_reset.is_empty() && n0_reset != "-");

        let n1 = &nodes[1];
        assert_eq!(n1["id"], "relay-test");
        assert_eq!(n1["label"], "Relay Test");
        assert_eq!(n1["mode"], "unlimited");
        assert_eq!(n1["quota_gb"], 0.0);
        assert_eq!(n1["used_gb"], 5.0);
        assert_eq!(n1["day_used_gb"], 5.0);
        assert_eq!(n1["month_used_gb"], 5.0);
        assert_eq!(n1["pct"], 0.0);
        assert_eq!(n1["next_reset_cst"], "-");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn api_settings_enforces_auth_csrf_validation_reset_and_unauth_privacy() {
        let dir = format!("/tmp/kuroshio-console-settings-test-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.base_domain = "example.invalid".to_string();
        cfg.edge_host = "edge.example.invalid".to_string();
        cfg.landing_host = "node.example.invalid".to_string();
        cfg.allowed_hosts = vec!["edge.example.invalid".to_string()];
        cfg.update_sub_script = format!("{}/missing-sub.py", dir);

        let state = Arc::new(AppState {
            auth: AuthManager::new(&cfg),
            ledger: TrafficLedger::new(&cfg),
            history: TelemetryHistory::new(&cfg),
            sampler: LiveSampler::new(),
            caches: MetricsCaches::new(),
            cfg,
        });

        // 1. Unauthenticated requests rejected 401
        assert_eq!(api_settings_get(State(Arc::clone(&state)), HeaderMap::new()).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(api_settings_reset(State(Arc::clone(&state)), HeaderMap::new()).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            api_settings_save(State(Arc::clone(&state)), HeaderMap::new(), Json(PersonalSettings::default()))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 2. Authenticated without CSRF rejected 403
        let (sid, info, _) = state.auth.create_session(false);
        let mut auth_hdrs = HeaderMap::new();
        auth_hdrs.insert(header::HOST, HeaderValue::from_static("edge.example.invalid"));
        auth_hdrs.insert(header::ORIGIN, HeaderValue::from_static("https://edge.example.invalid"));
        auth_hdrs.insert(header::COOKIE, HeaderValue::from_str(&format!("{}={}", COOKIE_NAME, sid)).unwrap());
        assert_eq!(
            api_settings_save(State(Arc::clone(&state)), auth_hdrs.clone(), Json(PersonalSettings::default()))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            api_settings_reset(State(Arc::clone(&state)), auth_hdrs.clone()).await.status(),
            StatusCode::FORBIDDEN
        );

        // 3. Authenticated with CSRF: conflict rejected 400
        auth_hdrs.insert("x-csrf-token", HeaderValue::from_str(&info.csrf_token).unwrap());
        let mut bad_req = default_settings_from_cfg(&state.cfg);
        bad_req.routing.direct_bypass_domains = vec!["portal.example.org".to_string()];
        bad_req.routing.proxy_force_domains = vec!["portal.example.org".to_string()];
        assert_eq!(
            api_settings_save(State(Arc::clone(&state)), auth_hdrs.clone(), Json(bad_req))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        // 4. Valid save returns 200, persists user-settings.json, and does NOT leak domains when unauthenticated
        let mut good_req = default_settings_from_cfg(&state.cfg);
        good_req.routing.direct_bypass_domains = vec!["portal.example.org".to_string(), "intranet".to_string()];
        good_req.project.brand_name = "CustomOps".to_string();
        let save_resp = api_settings_save(State(Arc::clone(&state)), auth_hdrs.clone(), Json(good_req)).await;
        assert_eq!(save_resp.status(), StatusCode::OK);
        assert_eq!(
            save_resp.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let save_body: Value = serde_json::from_slice(&axum::body::to_bytes(save_resp.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(save_body["ok"], true);
        assert_eq!(save_body["has_override"], true);
        assert_eq!(save_body["settings"]["routing"]["direct_bypass_domains"], json!(["portal.example.org", "intranet"]));

        let unauth_status = api_auth_status(State(Arc::clone(&state)), HeaderMap::new()).await;
        let unauth_txt = String::from_utf8(axum::body::to_bytes(unauth_status.into_body(), 65536).await.unwrap().to_vec()).unwrap();
        assert!(unauth_txt.contains("CustomOps"));
        assert!(!unauth_txt.contains("portal.example.org"));
        assert!(!unauth_txt.contains("intranet"));

        // 5. GET returns saved settings; RESET restores defaults
        let get_resp = api_settings_get(State(Arc::clone(&state)), auth_hdrs.clone()).await;
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_body: Value = serde_json::from_slice(&axum::body::to_bytes(get_resp.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(get_body["has_override"], true);

        let rst_resp = api_settings_reset(State(Arc::clone(&state)), auth_hdrs).await;
        assert_eq!(rst_resp.status(), StatusCode::OK);
        let rst_body: Value = serde_json::from_slice(&axum::body::to_bytes(rst_resp.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(rst_body["has_override"], false);
        assert_eq!(rst_body["settings"]["routing"]["direct_bypass_domains"], json!([]));
        assert_eq!(rst_body["settings"]["project"]["brand_name"], "Kuroshio");

        let _ = fs::remove_dir_all(&dir);
    }
}
