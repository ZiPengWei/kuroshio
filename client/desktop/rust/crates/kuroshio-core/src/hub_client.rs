//! Kuroshio Hub 客户端：网关 JSON 导入校验、聚合 VPS 流量账本与三网 CF 优选遥测。

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use url::Url;

use crate::config::HubClientConfig;

const DEFAULT_CF_SEEDS: &[&str] = &[
    "172.64.229.50",
    "172.64.229.88",
    "104.18.42.150",
    "104.17.213.216",
    "172.64.144.141",
    "104.18.38.98",
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VpsTrafficNode {
    pub id: String,
    pub label: String,
    pub cluster_id: String,
    #[serde(default)]
    pub cluster_label: String,
    pub mode: String,
    pub quota_gb: f64,
    pub used_gb: f64,
    pub day_used_gb: f64,
    pub month_used_gb: f64,
    pub pct: f64,
    pub next_reset_cst: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CfProbeSample {
    pub ip: String,
    pub rtt_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CfOptimizeResult {
    pub samples: Vec<CfProbeSample>,
    pub best_ip: Option<String>,
    pub best_rtt_ms: Option<f64>,
    pub reported_to_hub: bool,
    pub message: String,
}

pub fn validate_https_url_field(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(format!("字段 {} 包含非法控制字符", field));
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("字段 {} URL 非法: {}", field, e))?;
    if parsed.scheme() != "https" {
        return Err(format!("字段 {} 仅允许 https:// 协议", field));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("字段 {} 禁止包含 userinfo", field));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("字段 {} 缺少主机名", field))?;
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
        return Err(format!("字段 {} 禁止指向回环地址", field));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

pub fn parse_and_validate_hub_json(raw_json: &str) -> Result<HubClientConfig, String> {
    let val: Value =
        serde_json::from_str(raw_json.trim()).map_err(|e| format!("JSON 格式错误: {}", e))?;
    let mut cfg: HubClientConfig =
        serde_json::from_value(val).map_err(|e| format!("字段结构不匹配: {}", e))?;

    cfg.console_base_url = validate_https_url_field(&cfg.console_base_url, "console_base_url")?;
    cfg.web_console_url = validate_https_url_field(&cfg.web_console_url, "web_console_url")?;
    cfg.sub_url_cf = validate_https_url_field(&cfg.sub_url_cf, "sub_url_cf")?;
    cfg.sub_url_direct = validate_https_url_field(&cfg.sub_url_direct, "sub_url_direct")?;
    cfg.api_bearer_token = cfg.api_bearer_token.trim().to_string();
    if cfg.api_bearer_token.chars().any(|c| c.is_control()) {
        return Err("api_bearer_token 包含非法控制字符".to_string());
    }
    if cfg.console_base_url.is_empty() && cfg.sub_url_cf.is_empty() {
        return Err("至少需要包含 console_base_url 或 sub_url_cf".to_string());
    }
    cfg.cf_probe_seeds.retain(|ip| ip.parse::<Ipv4Addr>().is_ok());
    Ok(cfg)
}

pub fn sanitize_ledger_nodes(val: &Value) -> Vec<VpsTrafficNode> {
    let Some(arr) = val.get("nodes").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(id) = item.get("id").and_then(|v| v.as_str()).map(|s| s.trim()) else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        out.push(VpsTrafficNode {
            id: id.to_string(),
            label: item
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or(id)
                .to_string(),
            cluster_id: item
                .get("cluster_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            cluster_label: item
                .get("cluster_label")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            mode: item
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("unlimited")
                .to_string(),
            quota_gb: item.get("quota_gb").and_then(|v| v.as_f64()).unwrap_or(0.0),
            used_gb: item.get("used_gb").and_then(|v| v.as_f64()).unwrap_or(0.0),
            day_used_gb: item.get("day_used_gb").and_then(|v| v.as_f64()).unwrap_or(0.0),
            month_used_gb: item
                .get("month_used_gb")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0),
            pct: item.get("pct").and_then(|v| v.as_f64()).unwrap_or(0.0),
            next_reset_cst: item
                .get("next_reset_cst")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        });
    }
    out
}

pub async fn fetch_vps_traffic_ledger(hub: &HubClientConfig) -> Result<Vec<VpsTrafficNode>, String> {
    if hub.console_base_url.is_empty() || hub.api_bearer_token.is_empty() {
        return Err("尚未配置 Hub 网关接入凭据".to_string());
    }
    let url = format!(
        "{}/api/traffic-ledger/summary",
        hub.console_base_url.trim_end_matches('/')
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(&url)
        .bearer_auth(&hub.api_bearer_token)
        .send()
        .await
        .map_err(|e| format!("拉取 VPS 流量账本失败: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("VPS 流量账本返回异常: HTTP {}", resp.status()));
    }
    let val = resp.json::<Value>().await.map_err(|e| e.to_string())?;
    Ok(sanitize_ledger_nodes(&val))
}

/// 并发直连 TCP:443 探测 Cloudflare 优选 IP RTT，仅在当前活跃订阅为 Hub 时回传遥测。
pub async fn probe_and_report_cf_telemetry(
    hub: &HubClientConfig,
    active_is_hub: bool,
) -> Result<CfOptimizeResult, String> {
    let mut seeds: Vec<String> = hub
        .cf_probe_seeds
        .iter()
        .filter(|s| s.parse::<Ipv4Addr>().is_ok())
        .cloned()
        .collect();
    for s in DEFAULT_CF_SEEDS {
        if !seeds.iter().any(|x| x == *s) {
            seeds.push((*s).to_string());
        }
    }
    seeds.truncate(8);

    let mut handles = Vec::new();
    for ip in seeds {
        handles.push(tokio::spawn(async move {
            let start = Instant::now();
            let res = tokio::time::timeout(
                Duration::from_millis(1600),
                TcpStream::connect((ip.as_str(), 443)),
            )
            .await;
            match res {
                Ok(Ok(_)) => Some(CfProbeSample {
                    ip,
                    rtt_ms: (start.elapsed().as_secs_f64() * 10000.0).round() / 10.0,
                }),
                _ => None,
            }
        }));
    }

    let mut samples = Vec::new();
    for h in handles {
        if let Ok(Some(s)) = h.await {
            samples.push(s);
        }
    }
    samples.sort_by(|a, b| a.rtt_ms.partial_cmp(&b.rtt_ms).unwrap_or(std::cmp::Ordering::Equal));

    let best = samples.first().cloned();
    let mut reported = false;
    let mut msg = if let Some(ref b) = best {
        format!("探测 {} 节点，最优 {} ({:.1} ms)", samples.len(), b.ip, b.rtt_ms)
    } else {
        "所有 CF 优选种子探测超时，请检查本地网络".to_string()
    };

    if active_is_hub
        && !samples.is_empty()
        && !hub.console_base_url.is_empty()
        && !hub.api_bearer_token.is_empty()
    {
        let report_url = format!(
            "{}/api/cf-telemetry",
            hub.console_base_url.trim_end_matches('/')
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(8))
            .build()
            .ok();
        if let Some(c) = client {
            let payload = json!({
                "samples": samples.iter().take(6).map(|s| json!({
                    "ip": s.ip,
                    "rtt_ms": s.rtt_ms,
                })).collect::<Vec<_>>()
            });
            if let Ok(r) = c
                .post(&report_url)
                .bearer_auth(&hub.api_bearer_token)
                .json(&payload)
                .send()
                .await
            {
                if r.status().is_success() {
                    reported = true;
                    msg.push_str(" · 已同步至 Hub 遥测池");
                }
            }
        }
    }

    Ok(CfOptimizeResult {
        samples,
        best_ip: best.as_ref().map(|b| b.ip.clone()),
        best_rtt_ms: best.as_ref().map(|b| b.rtt_ms),
        reported_to_hub: reported,
        message: msg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hub_json_and_blocks_unsafe_urls() {
        let ok = parse_and_validate_hub_json(
            r#"{
              "brand_name": "Kuroshio Hub",
              "is_hub": true,
              "console_base_url": "https://hub.example.invalid/client",
              "web_console_url": "https://hub.example.invalid/",
              "sub_url_cf": "https://hub.example.invalid/sub/synthetic-tok/clash.yaml",
              "api_bearer_token": "synthetic-bearer",
              "cf_probe_seeds": ["172.64.229.50", "not-an-ip"]
            }"#,
        )
        .unwrap();
        assert!(ok.is_hub);
        assert_eq!(ok.cf_probe_seeds, vec!["172.64.229.50"]);

        assert!(parse_and_validate_hub_json(
            r#"{"console_base_url": "http://hub.example.invalid/client"}"#
        )
        .is_err());
        assert!(parse_and_validate_hub_json(
            r#"{"console_base_url": "https://user:pass@hub.example.invalid/client"}"#
        )
        .is_err());
        assert!(parse_and_validate_hub_json(
            r#"{"console_base_url": "https://127.0.0.1/client"}"#
        )
        .is_err());
    }

    #[test]
    fn sanitizes_vps_traffic_ledger_payload() {
        let nodes = sanitize_ledger_nodes(&json!({
            "nodes": [
                {
                    "id": "jp:hk1",
                    "label": "[JP] HK1 主力",
                    "cluster_id": "jp",
                    "cluster_label": "日本原生主力",
                    "mode": "monthly",
                    "quota_gb": 1.0,
                    "used_gb": 0.42,
                    "pct": 42.0
                },
                { "id": "" }
            ]
        }));
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].id, "jp:hk1");
        assert_eq!(nodes[0].cluster_label, "日本原生主力");
        assert_eq!(nodes[0].pct, 42.0);
    }
}
