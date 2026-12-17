use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, read_json_file, read_text_trimmed};
use crate::time_util::now_unix;
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedDomain {
    pub route: String,
    pub rtt_ms: f64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LearnedAiStore {
    pub domains: BTreeMap<String, LearnedDomain>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AiRouteReportReq {
    pub domain: String,
    pub route: String,
    #[serde(default)]
    pub rtt_ms: f64,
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

pub fn is_valid_domain(dom: &str) -> bool {
    let d = dom.trim().to_lowercase();
    if d.len() < 4 || d.len() > 190 || !d.contains('.') {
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

pub fn load_learned_ai(cfg: &ConsoleRuntimeConfig) -> LearnedAiStore {
    read_json_file(&cfg.state_path("learned-ai.json")).unwrap_or_default()
}

pub fn canonical_route(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "landing_first" | "jp_gia" => Some("landing_first"),
        "relay_direct" | "hk_gia" => Some("relay_direct"),
        "cf_opt" => Some("cf_opt"),
        "direct" => Some("direct"),
        _ => None,
    }
}

pub fn report_ai_route(cfg: &ConsoleRuntimeConfig, req: &AiRouteReportReq) -> Result<LearnedAiStore, String> {
    let dom = req.domain.trim().to_lowercase();
    if !is_valid_domain(&dom) {
        return Err("无效域名格式".to_string());
    }
    let base = cfg.base_domain.trim().to_lowercase();
    if !base.is_empty() && (dom == base || dom.ends_with(&format!(".{}", base))) {
        return Err("禁止将集群自身主域名写入 AI 学习规则".to_string());
    }
    let Some(route) = canonical_route(&req.route) else {
        return Err("无效路由目标（仅支持 landing_first / relay_direct / cf_opt / direct）".to_string());
    };

    let mut store = load_learned_ai(cfg);
    store.domains.insert(
        dom,
        LearnedDomain {
            route: route.to_string(),
            rtt_ms: req.rtt_ms.clamp(0.0, 60_000.0),
            updated_at: now_unix(),
        },
    );
    atomic_write_json(&cfg.state_path("learned-ai.json"), &store, 0o644)
        .map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn delete_ai_route(cfg: &ConsoleRuntimeConfig, domain: &str) -> Result<LearnedAiStore, String> {
    let dom = domain.trim().to_lowercase();
    let mut store = load_learned_ai(cfg);
    store.domains.remove(&dom);
    atomic_write_json(&cfg.state_path("learned-ai.json"), &store, 0o644)
        .map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn render_rule_provider_yaml(cfg: &ConsoleRuntimeConfig, route: &str) -> String {
    let target = canonical_route(route).unwrap_or(route.trim());
    let store = load_learned_ai(cfg);
    let mut lines = vec!["payload:".to_string()];
    for (dom, info) in &store.domains {
        let cur = canonical_route(&info.route).unwrap_or(info.route.as_str());
        if cur == target {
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
    fn rejects_cluster_own_base_domain() {
        let dir = format!("/tmp/kuroshio-ai-test-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.base_domain = "example.com".to_string();

        let err = report_ai_route(
            &cfg,
            &AiRouteReportReq {
                domain: "sub.example.com".to_string(),
                route: "landing_first".to_string(),
                rtt_ms: 42.0,
            },
        );
        assert!(err.is_err());

        let ok = report_ai_route(
            &cfg,
            &AiRouteReportReq {
                domain: "api.openai.com".to_string(),
                route: "landing_first".to_string(),
                rtt_ms: 58.0,
            },
        )
        .unwrap();
        assert!(ok.domains.contains_key("api.openai.com"));
        let yaml = render_rule_provider_yaml(&cfg, "landing_first");
        assert!(yaml.contains("'+.api.openai.com'"));
        // Legacy alias remains backwards-compatible
        let ok_legacy = report_ai_route(
            &cfg,
            &AiRouteReportReq {
                domain: "api.anthropic.com".to_string(),
                route: "jp_gia".to_string(),
                rtt_ms: 51.0,
            },
        )
        .unwrap();
        assert_eq!(ok_legacy.domains["api.anthropic.com"].route, "landing_first");
        assert!(render_rule_provider_yaml(&cfg, "jp_gia").contains("'+.api.anthropic.com'"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
