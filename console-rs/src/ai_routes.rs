use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, ensure_parent, read_text_trimmed};
use crate::time_util::{format_ts_cst, format_ts_cst_min, now_unix, parse_ymdhms_cst};
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use subtle::ConstantTimeEq;

const AI_ROUTES_LOG_PATH: &str = "/var/log/ai-routes.log";
const MAX_DOMAINS: usize = 300;
const MAX_IGNORED: usize = 300;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LearnedDomain {
    pub route: String,
    #[serde(default)]
    pub rtt_ms: f64,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub retest: bool,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub winner_reason: String,
    #[serde(default)]
    pub bench: Value,
    #[serde(default)]
    pub first_seen: i64,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub updated_at_str: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LearnedAiStore {
    #[serde(default)]
    pub domains: BTreeMap<String, LearnedDomain>,
    #[serde(default)]
    pub ignored: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AiRouteReportReq {
    pub domain: String,
    pub route: String,
    #[serde(default)]
    pub rtt_ms: f64,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub winner_reason: String,
    #[serde(default)]
    pub bench: Value,
}

fn append_audit_log(msg: &str) {
    if ensure_parent(AI_ROUTES_LOG_PATH).is_err() {
        return;
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(AI_ROUTES_LOG_PATH) {
        let _ = writeln!(f, "[{}] {}", format_ts_cst(now_unix()), msg);
    }
}

pub fn verify_bearer_token(cfg: &ConsoleRuntimeConfig, headers: &HeaderMap) -> bool {
    let Some(expected) = read_text_trimmed(&cfg.state_path("ai-learner-token")) else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }
    let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(supplied) = auth.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    bool::from(supplied.as_bytes().ct_eq(expected.as_bytes()))
}

pub fn normalize_domain(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((h, _)) = s.split_once('/') {
        s = h.to_string();
    }
    if let Some((h, _)) = s.split_once('?') {
        s = h.to_string();
    }
    if let Some((h, _)) = s.split_once('#') {
        s = h.to_string();
    }
    if let Some((h, _)) = s.split_once(':') {
        s = h.to_string();
    }
    s.trim_matches('.').to_string()
}

pub fn is_valid_domain(dom: &str) -> bool {
    let d = dom.trim().to_ascii_lowercase();
    if d.len() < 4 || d.len() > 253 || !d.contains('.') {
        return false;
    }
    if d.parse::<IpAddr>().is_ok() {
        return false;
    }
    if d == "localhost" || d.ends_with(".local") || d.ends_with(".lan") || d.ends_with(".internal") || d.ends_with(".invalid") {
        return false;
    }
    d.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn best_rtt_from_bench(bench: &Value, route: &str) -> f64 {
    let Some(obj) = bench.as_object() else {
        return 0.0;
    };
    let keys: &[&str] = match route {
        "landing_first" => &["landing_first", "jp_gia"],
        "relay_direct" => &["relay_direct", "hk_gia"],
        "cf_opt" => &["cf_opt"],
        "direct" => &["direct"],
        _ => &[],
    };
    for k in keys {
        if let Some(entry) = obj.get(*k) {
            if let Some(ms) = entry.get("rtt_ms").or_else(|| entry.get("ms")).and_then(Value::as_f64) {
                if ms > 0.0 {
                    return ms;
                }
            }
            if let Some(ms) = entry.as_f64() {
                if ms > 0.0 {
                    return ms;
                }
            }
        }
    }
    0.0
}

pub fn load_learned_ai(cfg: &ConsoleRuntimeConfig) -> LearnedAiStore {
    let path = cfg.state_path("learned-ai.json");
    let Ok(raw_str) = fs::read_to_string(&path) else {
        return LearnedAiStore::default();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw_str) else {
        return LearnedAiStore::default();
    };
    let mut store: LearnedAiStore = serde_json::from_value(val.clone()).unwrap_or_default();
    if store.domains.is_empty() {
        if let Some(items) = val.get("items").and_then(Value::as_array) {
            for item in items {
                let dom = item.get("domain").and_then(Value::as_str).map(normalize_domain).unwrap_or_default();
                if dom.is_empty() {
                    continue;
                }
                let raw_route = item.get("route").and_then(Value::as_str).unwrap_or("landing_first");
                let route = canonical_route_or_auto(raw_route).unwrap_or("landing_first").to_string();
                let bench = item.get("bench").cloned().unwrap_or(Value::Null);
                let upd_str = item.get("updated_at").and_then(Value::as_str).unwrap_or("").to_string();
                let upd_ts = parse_ymdhms_cst(&upd_str).unwrap_or_else(now_unix);
                let first_str = item.get("first_seen").and_then(Value::as_str).unwrap_or("");
                let first_ts = parse_ymdhms_cst(first_str).unwrap_or(upd_ts);
                let rtt = item.get("rtt_ms").and_then(Value::as_f64).unwrap_or_else(|| best_rtt_from_bench(&bench, &route));
                store.domains.insert(
                    dom,
                    LearnedDomain {
                        route,
                        rtt_ms: (rtt * 10.0).round() / 10.0,
                        locked: item.get("locked").and_then(Value::as_bool).unwrap_or(false),
                        retest: item.get("retest").and_then(Value::as_bool).unwrap_or(false),
                        process: item.get("process").and_then(Value::as_str).unwrap_or("").to_string(),
                        evidence: item.get("evidence").and_then(Value::as_str).unwrap_or("").to_string(),
                        winner_reason: item.get("winner_reason").and_then(Value::as_str).unwrap_or("").to_string(),
                        bench,
                        first_seen: first_ts,
                        updated_at: upd_ts,
                        updated_at_str: if upd_str.is_empty() { format_ts_cst_min(upd_ts) } else { upd_str },
                    },
                );
            }
        }
    }
    store.ignored.sort();
    store.ignored.dedup();
    store
}

pub fn canonical_route(raw: &str) -> Option<&'static str> {
    let t = raw.trim().to_ascii_lowercase();
    let stripped = t.strip_suffix(".yaml").unwrap_or(&t);
    match stripped {
        "landing_first" | "jp_gia" | "learned-ai-jp" | "learned-ai-landing" => Some("landing_first"),
        "relay_direct" | "hk_gia" | "learned-ai-hk" | "learned-ai-relay" => Some("relay_direct"),
        "cf_opt" | "learned-ai-cf" => Some("cf_opt"),
        "direct" | "learned-ai-direct" => Some("direct"),
        _ => None,
    }
}

pub fn canonical_route_or_auto(raw: &str) -> Option<&'static str> {
    if raw.trim().eq_ignore_ascii_case("auto") {
        return Some("auto");
    }
    canonical_route(raw)
}

fn validate_target_domain(cfg: &ConsoleRuntimeConfig, raw: &str) -> Result<String, String> {
    let dom = normalize_domain(raw);
    if !is_valid_domain(&dom) {
        return Err("无效域名格式".to_string());
    }
    let base = cfg.base_domain.trim().to_ascii_lowercase();
    let infra_hosts: Vec<String> = [
        &cfg.edge_host,
        &cfg.landing_host,
        &cfg.ipv6_host,
        &cfg.relay_floating_host,
    ]
    .into_iter()
    .map(|h| h.trim().to_ascii_lowercase())
    .filter(|h| !h.is_empty())
    .collect();
    if (!base.is_empty() && dom == base)
        || infra_hosts
            .iter()
            .any(|h| dom == *h || dom.ends_with(&format!(".{}", h)))
    {
        return Err("禁止将集群基础设施域名写入 AI 学习规则".to_string());
    }
    Ok(dom)
}

fn sanitize_short(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn save_store(cfg: &ConsoleRuntimeConfig, store: &mut LearnedAiStore) -> Result<(), String> {
    store.ignored.sort();
    store.ignored.dedup();
    if store.ignored.len() > MAX_IGNORED {
        store.ignored.truncate(MAX_IGNORED);
    }
    atomic_write_json(&cfg.state_path("learned-ai.json"), store, 0o644).map_err(|e| e.to_string())
}

pub fn report_ai_route(cfg: &ConsoleRuntimeConfig, req: &AiRouteReportReq) -> Result<LearnedAiStore, String> {
    let dom = validate_target_domain(cfg, &req.domain)?;
    let Some(route) = canonical_route(&req.route) else {
        return Err("无效路由目标（仅支持 landing_first / relay_direct / cf_opt / direct）".to_string());
    };
    let mut store = load_learned_ai(cfg);
    if store.ignored.iter().any(|x| x == &dom) {
        return Ok(store);
    }
    let now = now_unix();
    let now_str = format_ts_cst_min(now);
    if let Some(existing) = store.domains.get_mut(&dom) {
        if !existing.locked {
            existing.route = route.to_string();
        }
        if req.rtt_ms > 0.0 {
            existing.rtt_ms = (req.rtt_ms.clamp(0.0, 60_000.0) * 10.0).round() / 10.0;
        }
        if !req.process.trim().is_empty() {
            existing.process = sanitize_short(&req.process, 64);
        }
        if !req.evidence.trim().is_empty() {
            existing.evidence = sanitize_short(&req.evidence, 140);
        }
        if !req.winner_reason.trim().is_empty() {
            existing.winner_reason = sanitize_short(&req.winner_reason, 180);
        }
        if req.bench.is_object() {
            existing.bench = req.bench.clone();
        }
        existing.retest = false;
        existing.updated_at = now;
        existing.updated_at_str = now_str;
    } else {
        if store.domains.len() >= MAX_DOMAINS {
            return Err("AI 路由记忆库已达上限 (300)".to_string());
        }
        store.domains.insert(
            dom.clone(),
            LearnedDomain {
                route: route.to_string(),
                rtt_ms: (req.rtt_ms.clamp(0.0, 60_000.0) * 10.0).round() / 10.0,
                locked: false,
                retest: false,
                process: sanitize_short(&req.process, 64),
                evidence: sanitize_short(&req.evidence, 140),
                winner_reason: sanitize_short(&req.winner_reason, 180),
                bench: req.bench.clone(),
                first_seen: now,
                updated_at: now,
                updated_at_str: now_str,
            },
        );
    }
    save_store(cfg, &mut store)?;
    append_audit_log(&format!("REPORT {} -> {} ({:.1}ms)", dom, route, req.rtt_ms));
    Ok(store)
}

pub fn upsert_ai_route(
    cfg: &ConsoleRuntimeConfig,
    raw_domain: &str,
    raw_route: &str,
    locked: bool,
) -> Result<LearnedAiStore, String> {
    let dom = validate_target_domain(cfg, raw_domain)?;
    let Some(route) = canonical_route_or_auto(raw_route) else {
        return Err("无效路由目标（支持 auto / landing_first / relay_direct / cf_opt / direct）".to_string());
    };
    let mut store = load_learned_ai(cfg);
    store.ignored.retain(|x| x != &dom);
    let now = now_unix();
    let now_str = format_ts_cst_min(now);
    let entry = store.domains.entry(dom.clone()).or_insert_with(|| LearnedDomain {
        first_seen: now,
        evidence: "手动添加".to_string(),
        ..Default::default()
    });
    entry.route = route.to_string();
    entry.locked = if route == "auto" { false } else { locked };
    entry.retest = route == "auto";
    if entry.evidence.is_empty() {
        entry.evidence = "手动配置".to_string();
    }
    entry.updated_at = now;
    entry.updated_at_str = now_str;
    let is_locked = entry.locked;
    save_store(cfg, &mut store)?;
    append_audit_log(&format!("UPSERT {} -> {} locked={}", dom, route, is_locked));
    Ok(store)
}

pub fn retest_ai_routes(cfg: &ConsoleRuntimeConfig, domain: Option<&str>) -> Result<LearnedAiStore, String> {
    let mut store = load_learned_ai(cfg);
    if let Some(raw) = domain.map(str::trim).filter(|s| !s.is_empty()) {
        let dom = normalize_domain(raw);
        let Some(entry) = store.domains.get_mut(&dom) else {
            return Err("未找到该域名记录".to_string());
        };
        entry.retest = true;
        entry.locked = false;
        append_audit_log(&format!("RETEST {}", dom));
    } else {
        for entry in store.domains.values_mut() {
            if !entry.locked {
                entry.retest = true;
            }
        }
        append_audit_log("RETEST_ALL unlocked");
    }
    save_store(cfg, &mut store)?;
    Ok(store)
}

pub fn delete_ai_route_ex(cfg: &ConsoleRuntimeConfig, domain: &str, ignore: bool) -> Result<LearnedAiStore, String> {
    let dom = normalize_domain(domain);
    let mut store = load_learned_ai(cfg);
    store.domains.remove(&dom);
    if ignore && is_valid_domain(&dom) && !store.ignored.iter().any(|x| x == &dom) {
        store.ignored.push(dom.clone());
    }
    save_store(cfg, &mut store)?;
    append_audit_log(&format!("DELETE {} ignore={}", dom, ignore));
    Ok(store)
}

pub fn unignore_ai_route(cfg: &ConsoleRuntimeConfig, domain: &str) -> Result<LearnedAiStore, String> {
    let dom = normalize_domain(domain);
    let mut store = load_learned_ai(cfg);
    store.ignored.retain(|x| x != &dom);
    save_store(cfg, &mut store)?;
    append_audit_log(&format!("UNIGNORE {}", dom));
    Ok(store)
}

pub fn render_rule_provider_yaml(cfg: &ConsoleRuntimeConfig, route: &str) -> String {
    let target = canonical_route(route).unwrap_or(route.trim());
    let store = load_learned_ai(cfg);
    let mut lines = vec!["payload:".to_string()];
    for (dom, info) in &store.domains {
        let cur = canonical_route_or_auto(&info.route).unwrap_or(info.route.as_str());
        let matched = cur == target || (target == "landing_first" && cur == "auto");
        if matched {
            lines.push(format!("  - '+.{}'", dom));
        }
    }
    if lines.len() == 1 {
        lines.push("  - '+.invalid.kuroshio.local'".to_string());
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cluster_own_base_domain_and_supports_upsert() {
        let dir = format!("/tmp/kuroshio-ai-test-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.base_domain = "example.com".to_string();
        cfg.edge_host = "edge.example.com".to_string();
        cfg.landing_host = "lax.example.com".to_string();
        cfg.ipv6_host = "v6.example.com".to_string();
        cfg.relay_floating_host = "relay.example.com".to_string();

        for blocked in [
            "example.com",
            "edge.example.com",
            "lax.example.com",
            "v6.example.com",
            "relay.example.com",
            "sub.edge.example.com",
        ] {
            let err = report_ai_route(
                &cfg,
                &AiRouteReportReq {
                    domain: blocked.to_string(),
                    route: "landing_first".to_string(),
                    rtt_ms: 42.0,
                    process: String::new(),
                    evidence: String::new(),
                    winner_reason: String::new(),
                    bench: Value::Null,
                },
            );
            assert!(err.is_err(), "expected {blocked} to be rejected");
        }

        let sub_ok = report_ai_route(
            &cfg,
            &AiRouteReportReq {
                domain: "aisub.example.com".to_string(),
                route: "landing_first".to_string(),
                rtt_ms: 42.0,
                process: "codex".to_string(),
                evidence: "/v1".to_string(),
                winner_reason: "fast".to_string(),
                bench: Value::Null,
            },
        )
        .unwrap();
        assert!(sub_ok.domains.contains_key("aisub.example.com"));
        let landing_yaml = render_rule_provider_yaml(&cfg, "landing_first");
        assert!(landing_yaml.contains("'+.aisub.example.com'"));

        let ok = upsert_ai_route(&cfg, "https://api.openai.com/v1/chat", "cf_opt", true).unwrap();
        assert!(ok.domains.contains_key("api.openai.com"));
        assert!(ok.domains["api.openai.com"].locked);
        assert_eq!(ok.domains["api.openai.com"].route, "cf_opt");

        // Locked route resists client overwrite
        let after = report_ai_route(
            &cfg,
            &AiRouteReportReq {
                domain: "api.openai.com".to_string(),
                route: "direct".to_string(),
                rtt_ms: 20.0,
                process: "codex".to_string(),
                evidence: "/v1".to_string(),
                winner_reason: "fast".to_string(),
                bench: Value::Null,
            },
        )
        .unwrap();
        assert_eq!(after.domains["api.openai.com"].route, "cf_opt");

        let yaml = render_rule_provider_yaml(&cfg, "cf_opt");
        assert!(yaml.contains("'+.api.openai.com'"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
