use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, read_json_file};
use crate::time_util::now_unix;
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// Official Cloudflare IPv4 CIDR ranges (https://www.cloudflare.com/ips-v4)
const CF_IPV4_CIDRS: &[(&str, u32)] = &[
    ("173.245.48.0", 20),
    ("103.21.244.0", 22),
    ("103.22.200.0", 22),
    ("103.31.4.0", 22),
    ("141.101.64.0", 18),
    ("108.162.192.0", 18),
    ("190.93.240.0", 20),
    ("188.114.96.0", 20),
    ("197.234.240.0", 22),
    ("198.41.128.0", 17),
    ("162.158.0.0", 15),
    ("104.16.0.0", 13),
    ("104.24.0.0", 14),
    ("172.64.0.0", 13),
    ("131.0.72.0", 22),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfSample {
    pub ip: String,
    pub rtt_ms: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CfTelemetryReq {
    pub samples: Vec<CfSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspTelemetryBucket {
    pub updated_at: i64,
    pub samples: Vec<CfSample>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CfTelemetryStore {
    pub by_isp: BTreeMap<String, IspTelemetryBucket>,
}

pub fn is_cloudflare_ipv4(ip_str: &str) -> bool {
    let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let ip_u32 = u32::from(ip);
    for &(net_str, prefix) in CF_IPV4_CIDRS {
        if let Ok(net) = net_str.parse::<Ipv4Addr>() {
            let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
            if (ip_u32 & mask) == (u32::from(net) & mask) {
                return true;
            }
        }
    }
    false
}

pub fn ingest_telemetry(
    cfg: &ConsoleRuntimeConfig,
    headers: &HeaderMap,
    req: &CfTelemetryReq,
) -> Result<usize, String> {
    let isp = headers
        .get("x-kuroshio-isp")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| matches!(s.as_str(), "ct" | "cmcc" | "cu" | "default"))
        .unwrap_or_else(|| "default".to_string());

    let mut clean: Vec<CfSample> = req
        .samples
        .iter()
        .filter(|s| is_cloudflare_ipv4(&s.ip) && s.rtt_ms > 0.0 && s.rtt_ms < 5000.0)
        .take(12)
        .cloned()
        .collect();

    if clean.is_empty() {
        return Err("未包含合法的 Cloudflare IPv4 延迟样本".to_string());
    }
    clean.sort_by(|a, b| a.rtt_ms.partial_cmp(&b.rtt_ms).unwrap_or(std::cmp::Ordering::Equal));

    let path = cfg.state_path("cf-client-telemetry.json");
    let mut store: CfTelemetryStore = read_json_file(&path).unwrap_or_default();
    let count = clean.len();
    store.by_isp.insert(
        isp,
        IspTelemetryBucket {
            updated_at: now_unix(),
            samples: clean,
        },
    );
    atomic_write_json(&path, &store, 0o644).map_err(|e| e.to_string())?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cloudflare_cidrs() {
        assert!(is_cloudflare_ipv4("172.64.229.50"));
        assert!(is_cloudflare_ipv4("104.18.42.150"));
        assert!(!is_cloudflare_ipv4("8.8.8.8"));
        assert!(!is_cloudflare_ipv4("192.168.1.1"));
        assert!(!is_cloudflare_ipv4("not-an-ip"));
    }
}
