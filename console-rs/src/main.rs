mod ai_routes;
mod auth;
mod cf_telemetry;
mod config;
mod fs_util;
mod notify;
mod redact;
mod system;
mod telemetry_history;
mod time_util;
mod traffic_ledger;

use crate::ai_routes::{
    delete_ai_route_ex, render_rule_provider_yaml, report_ai_route, retest_ai_routes,
    unignore_ai_route, upsert_ai_route, verify_bearer_token, AiRouteReportReq,
};
use crate::auth::{build_session_cookie, extract_cookie, AuthManager, COOKIE_NAME};
use crate::cf_telemetry::{ingest_telemetry, CfTelemetryReq};
use crate::config::ConsoleRuntimeConfig;
use crate::notify::{get_notify_view, save_notify_config, trigger_test_notify, NotifyUpdateReq};
use crate::redact::read_log_tail;
use crate::system::{
    build_meta, collect_overview, generate_qr_svg, persist_tick, LiveSampler, MetricsCaches,
};
use crate::telemetry_history::TelemetryHistory;
use crate::traffic_ledger::{LedgerConfigUpdateReq, TrafficLedger};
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

struct AppState {
    cfg: ConsoleRuntimeConfig,
    auth: AuthManager,
    ledger: TrafficLedger,
    history: TelemetryHistory,
    sampler: LiveSampler,
    caches: MetricsCaches,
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

async fn api_auth_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Json<Value> {
    let initialized = state.auth.is_initialized();
    let sess = state.auth.validate_session(&headers);
    let anti_cn: Option<serde_json::Value> =
        crate::fs_util::read_json_file(&state.cfg.state_path("anti-cn-state.json"));
    let cf_state: Option<serde_json::Value> =
        crate::fs_util::read_json_file(&state.cfg.state_path("cf-preferred-state.json"));
    let username = sess.as_ref().map(|s| s.username.clone()).unwrap_or_else(|| state.auth.get_username());
    Json(json!({
        "ok": true,
        "initialized": initialized,
        "authenticated": sess.is_some(),
        "username": username,
        "csrf_token": sess.map(|s| s.csrf_token).unwrap_or_default(),
        "meta": build_meta(&state.cfg, &anti_cn, &cf_state),
    }))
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
    run_script_action(state, headers, "/usr/local/bin/relay-watchdog.py", "中转池巡检与三网回程探测").await
}

async fn api_action_anticn(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    run_script_action(state, headers, "/usr/local/bin/anti-cn-guard.py", "Anti-CN 生态原生体检").await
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
        .route("/console/api/traffic-ledger/config", post(api_traffic_ledger_config))
        .route("/console/api/notify", get(api_notify_get).post(api_notify_save))
        .route("/console/api/notify/test", post(api_notify_test))
        .route("/console/api/actions/update-cf", post(api_action_cf))
        .route("/console/api/actions/run-watchdog", post(api_action_watchdog))
        .route("/console/api/actions/run-anticn", post(api_action_anticn))
        .route("/console/api/logs", get(api_logs))
        .route("/console/api/qr", get(api_qr))
        .route("/console/api/ai-routes/report", post(api_ai_report))
        .route("/console/api/ai-routes/upsert", post(api_ai_upsert))
        .route("/console/api/ai-routes/retest", post(api_ai_retest))
        .route("/console/api/ai-routes/unignore", post(api_ai_unignore))
        .route("/console/api/ai-routes/{domain}", delete(api_ai_delete))
        .route("/console/rules/{token}/{route}", get(api_rule_provider))
        .route("/console/api/cf-telemetry", post(api_cf_telemetry))
        .with_state(state);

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
