use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::atomic_write_json;
use crate::time_util::parse_ymdhms_cst;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Mutex;

const MAX_RAW_24H: usize = 720;   // 24h @ 2m
const MAX_ROLLUP_7D: usize = 336; // 7d @ 30m
const ROLLUP_BUCKET_SEC: i64 = 1800;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryPoint {
    pub ts: i64,
    #[serde(default)]
    pub landing_rx_mbps: f64,
    #[serde(default)]
    pub landing_tx_mbps: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_rx_max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_tx_max: Option<f64>,
    #[serde(default)]
    pub relays_bw: BTreeMap<String, f64>,
    #[serde(default)]
    pub relays_rtt: BTreeMap<String, f64>,
    #[serde(default)]
    pub isp_rtt: BTreeMap<String, f64>,
    #[serde(default)]
    pub isp_rtt_p95: BTreeMap<String, f64>,
    #[serde(default)]
    pub isp_loss: BTreeMap<String, f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_relay: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryFile {
    #[serde(default)]
    pub raw_24h: Vec<HistoryPoint>,
    #[serde(default)]
    pub rollup_7d: Vec<HistoryPoint>,
}

pub struct TelemetryHistory {
    file_path: String,
    inner: Mutex<HistoryFile>,
}

fn convert_legacy_point(v: &Value) -> Option<HistoryPoint> {
    let obj = v.as_object()?;
    let ts = obj.get("ts")?.as_i64()?;
    let mut pt = HistoryPoint {
        ts,
        landing_rx_mbps: obj.get("jp_rx").and_then(Value::as_f64).unwrap_or(0.0),
        landing_tx_mbps: obj.get("jp_tx").and_then(Value::as_f64).unwrap_or(0.0),
        landing_rx_max: obj.get("jp_rx_max").or_else(|| obj.get("jp_rx_p95")).and_then(Value::as_f64),
        landing_tx_max: obj.get("jp_tx_max").or_else(|| obj.get("jp_tx_p95")).and_then(Value::as_f64),
        active_relay: obj.get("hk_act").and_then(Value::as_str).unwrap_or("").to_string(),
        ..Default::default()
    };
    for (k, val) in obj {
        let Some(num) = val.as_f64() else {
            continue;
        };
        if let Some(rid) = k.strip_suffix("_bw") {
            if !rid.is_empty() && num >= 0.0 {
                pt.relays_bw.insert(rid.to_string(), num);
            }
        } else if let Some(rid) = k.strip_suffix("_rtt") {
            if !rid.is_empty() && rid != "hk_act" && rid != "hk" && num >= 0.0 {
                pt.relays_rtt.insert(rid.to_string(), num);
            }
        } else if let Some(isp) = k.strip_suffix("_ms") {
            if matches!(isp, "ct" | "cu" | "cm") && num > 0.0 {
                pt.isp_rtt.insert(isp.to_string(), num);
            }
        } else if let Some(isp) = k.strip_suffix("_p95") {
            if matches!(isp, "ct" | "cu" | "cm") && num > 0.0 {
                pt.isp_rtt_p95.insert(isp.to_string(), num);
            }
        } else if let Some(isp) = k.strip_suffix("_loss") {
            if matches!(isp, "ct" | "cu" | "cm") && num >= 0.0 {
                pt.isp_loss.insert(isp.to_string(), num);
            }
        }
    }
    if pt.relays_rtt.is_empty() && !pt.active_relay.is_empty() {
        if let Some(rtt) = obj.get("hk_act_rtt").or_else(|| obj.get("hk_rtt")).and_then(Value::as_f64) {
            if rtt >= 0.0 {
                pt.relays_rtt.insert(pt.active_relay.clone(), rtt);
            }
        }
    }
    Some(pt)
}

fn load_history_with_legacy(path: &str) -> HistoryFile {
    let Ok(raw_str) = fs::read_to_string(path) else {
        return HistoryFile::default();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw_str) else {
        return HistoryFile::default();
    };
    let mut store: HistoryFile = serde_json::from_value(val.clone()).unwrap_or_default();
    if store.raw_24h.is_empty() {
        if let Some(arr) = val.get("tier_2m").and_then(Value::as_array) {
            store.raw_24h = arr.iter().filter_map(convert_legacy_point).collect();
            store.raw_24h.sort_by_key(|p| p.ts);
            if store.raw_24h.len() > MAX_RAW_24H {
                store.raw_24h = store.raw_24h.split_off(store.raw_24h.len() - MAX_RAW_24H);
            }
        }
    }
    if store.rollup_7d.is_empty() {
        if let Some(arr) = val.get("tier_30m").and_then(Value::as_array) {
            store.rollup_7d = arr.iter().filter_map(convert_legacy_point).collect();
            store.rollup_7d.sort_by_key(|p| p.ts);
            if store.rollup_7d.len() > MAX_ROLLUP_7D {
                store.rollup_7d = store.rollup_7d.split_off(store.rollup_7d.len() - MAX_ROLLUP_7D);
            }
        }
    }
    store
}

pub fn parse_watchdog_line(line: &str) -> Option<HistoryPoint> {
    if line.len() < 20 {
        return None;
    }
    let ts = parse_ymdhms_cst(&line[..19])?;
    let rest = &line[19..];

    let mut pt = HistoryPoint {
        ts,
        ..Default::default()
    };

    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'(' {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'(' {
            let name = &rest[start..i];
            let inner_start = i + 1;
            let mut depth = 1usize;
            i += 1;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'(' {
                    depth += 1;
                } else if bytes[i] == b')' {
                    depth -= 1;
                }
                i += 1;
            }
            let inner = &rest[inner_start..i.saturating_sub(1)];
            if name.contains('=') || name.is_empty() {
                continue;
            }
            if name == "cn_isp" {
                for tok in inner.split_whitespace() {
                    if let Some((k, v)) = tok.split_once('=') {
                        if let Ok(ms) = v.parse::<f64>() {
                            if ms > 0.0 {
                                pt.isp_rtt.insert(k.to_string(), ms);
                            }
                        }
                    }
                }
            } else if inner.contains("ok=") {
                for tok in inner.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("bw=") {
                        if let Ok(bw) = v.parse::<f64>() {
                            pt.relays_bw.insert(name.to_string(), bw);
                        }
                    } else if let Some(v) = tok.strip_prefix("rtt=") {
                        if let Ok(rtt) = v.parse::<f64>() {
                            if rtt >= 0.0 {
                                pt.relays_rtt.insert(name.to_string(), rtt);
                            }
                        }
                    }
                }
            }
        } else {
            let tok = &rest[start..i];
            if let Some(act) = tok.strip_prefix("active=") {
                pt.active_relay = act.to_string();
            }
        }
    }

    if pt.relays_bw.is_empty() && pt.relays_rtt.is_empty() && pt.isp_rtt.is_empty() {
        return None;
    }
    Some(pt)
}

fn p95(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((s.len() as f64) * 0.95).ceil() as usize).saturating_sub(1).min(s.len() - 1);
    (s[idx] * 100.0).round() / 100.0
}

fn avg(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let sum: f64 = vals.iter().sum();
    ((sum / vals.len() as f64) * 100.0).round() / 100.0
}

pub fn aggregate_bucket(bucket_ts: i64, pts: &[HistoryPoint]) -> HistoryPoint {
    let mut rx_v = Vec::new();
    let mut tx_v = Vec::new();
    let mut r_bw: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut r_rtt: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut i_rtt: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut i_loss: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut active_relay = String::new();

    for p in pts {
        rx_v.push(p.landing_rx_mbps);
        tx_v.push(p.landing_tx_mbps);
        if !p.active_relay.is_empty() {
            active_relay = p.active_relay.clone();
        }
        for (k, &v) in &p.relays_bw {
            r_bw.entry(k.clone()).or_default().push(v);
        }
        for (k, &v) in &p.relays_rtt {
            r_rtt.entry(k.clone()).or_default().push(v);
        }
        for (k, &v) in &p.isp_rtt {
            i_rtt.entry(k.clone()).or_default().push(v);
        }
        for (k, &v) in &p.isp_loss {
            i_loss.entry(k.clone()).or_default().push(v);
        }
    }

    HistoryPoint {
        ts: bucket_ts,
        landing_rx_mbps: avg(&rx_v),
        landing_tx_mbps: avg(&tx_v),
        landing_rx_max: if rx_v.is_empty() { None } else { Some(p95(&rx_v)) },
        landing_tx_max: if tx_v.is_empty() { None } else { Some(p95(&tx_v)) },
        relays_bw: r_bw.into_iter().map(|(k, v)| (k, avg(&v))).collect(),
        relays_rtt: r_rtt.into_iter().map(|(k, v)| (k, p95(&v))).collect(),
        isp_rtt: i_rtt.iter().map(|(k, v)| (k.clone(), avg(v))).collect(),
        isp_rtt_p95: i_rtt.into_iter().map(|(k, v)| (k, p95(&v))).collect(),
        isp_loss: i_loss.into_iter().map(|(k, v)| (k, avg(&v))).collect(),
        active_relay,
    }
}

impl TelemetryHistory {
    pub fn new(cfg: &ConsoleRuntimeConfig) -> Self {
        let file_path = cfg.state_path("telemetry-history.json");
        let mut store = load_history_with_legacy(&file_path);
        if store.raw_24h.is_empty() && store.rollup_7d.is_empty() {
            Self::backfill_into(&cfg.watchdog_log_path, &mut store);
        }
        Self {
            file_path,
            inner: Mutex::new(store),
        }
    }

    fn backfill_into(log_path: &str, store: &mut HistoryFile) {
        let Ok(content) = fs::read_to_string(log_path) else {
            return;
        };
        let mut parsed: Vec<HistoryPoint> = content.lines().filter_map(parse_watchdog_line).collect();
        if parsed.is_empty() {
            return;
        }
        parsed.sort_by_key(|p| p.ts);

        let mut buckets: BTreeMap<i64, Vec<HistoryPoint>> = BTreeMap::new();
        for pt in &parsed {
            let b = (pt.ts / ROLLUP_BUCKET_SEC) * ROLLUP_BUCKET_SEC;
            buckets.entry(b).or_default().push(pt.clone());
        }
        let mut rollups: Vec<HistoryPoint> = buckets
            .into_iter()
            .map(|(b, pts)| aggregate_bucket(b, &pts))
            .collect();
        if rollups.len() > MAX_ROLLUP_7D {
            rollups = rollups.split_off(rollups.len() - MAX_ROLLUP_7D);
        }
        store.rollup_7d = rollups;

        let raw_start = parsed.len().saturating_sub(MAX_RAW_24H);
        store.raw_24h = parsed[raw_start..].to_vec();
    }

    pub fn push_point(&self, pt: HistoryPoint) {
        let mut store = self.inner.lock().unwrap();
        if let Some(last) = store.raw_24h.last() {
            if pt.ts <= last.ts {
                return;
            }
        }
        store.raw_24h.push(pt.clone());
        if store.raw_24h.len() > MAX_RAW_24H {
            let excess = store.raw_24h.len() - MAX_RAW_24H;
            store.raw_24h.drain(0..excess);
        }

        let bucket = (pt.ts / ROLLUP_BUCKET_SEC) * ROLLUP_BUCKET_SEC;
        let in_bucket: Vec<HistoryPoint> = store
            .raw_24h
            .iter()
            .filter(|p| (p.ts / ROLLUP_BUCKET_SEC) * ROLLUP_BUCKET_SEC == bucket)
            .cloned()
            .collect();
        let agg = aggregate_bucket(bucket, &in_bucket);
        if let Some(last) = store.rollup_7d.last_mut() {
            if last.ts == bucket {
                *last = agg;
            } else {
                store.rollup_7d.push(agg);
            }
        } else {
            store.rollup_7d.push(agg);
        }
        if store.rollup_7d.len() > MAX_ROLLUP_7D {
            let excess = store.rollup_7d.len() - MAX_ROLLUP_7D;
            store.rollup_7d.drain(0..excess);
        }
        let _ = atomic_write_json(&self.file_path, &*store, 0o644);
    }

    pub fn query(&self, range: &str) -> Vec<HistoryPoint> {
        let store = self.inner.lock().unwrap();
        if range == "7d" {
            store.rollup_7d.clone()
        } else {
            store.raw_24h.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_generic_relays_without_dns_collision() {
        let line = "2026-08-10 12:00:00 active=relay2 dns=synced->relay2(198.51.100.10) relay1(ok=1 bw=88.50 rtt=32.4 quic=1 thr=0) relay2(ok=1 bw=142.00 rtt=44.1 quic=1 thr=0) cn_isp(ct=36.0 cu=41.5 cm=48.2)";
        let pt = parse_watchdog_line(line).unwrap();
        assert_eq!(pt.active_relay, "relay2");
        assert_eq!(pt.relays_bw.get("relay1"), Some(&88.5));
        assert_eq!(pt.relays_bw.get("relay2"), Some(&142.0));
        assert_eq!(pt.relays_rtt.get("relay2"), Some(&44.1));
        assert_eq!(pt.isp_rtt.get("ct"), Some(&36.0));
        assert!(!pt.relays_bw.contains_key("dns"));
    }

    #[test]
    fn rollup_computes_p95_rtt_and_avg_bw() {
        let mut pts = Vec::new();
        for i in 1..=20 {
            let mut p = HistoryPoint {
                ts: 1800 + i * 60,
                ..Default::default()
            };
            p.relays_bw.insert("relay1".into(), 100.0);
            p.relays_rtt.insert("relay1".into(), (i as f64) * 10.0);
            pts.push(p);
        }
        let agg = aggregate_bucket(1800, &pts);
        assert_eq!(agg.relays_bw.get("relay1"), Some(&100.0));
        assert_eq!(agg.relays_rtt.get("relay1"), Some(&190.0));
    }

    #[test]
    fn parses_solo_watchdog_line_cn_isp() {
        let line = "2026-12-28 00:40:00 mode=solo cn_isp(ct=160.3 cu=172.5 cm=185.1)";
        let pt = parse_watchdog_line(line).unwrap();
        assert_eq!(pt.active_relay, "");
        assert!(pt.relays_bw.is_empty());
        assert_eq!(pt.isp_rtt.get("ct"), Some(&160.3));
        assert_eq!(pt.isp_rtt.get("cu"), Some(&172.5));
        assert_eq!(pt.isp_rtt.get("cm"), Some(&185.1));
    }

    #[test]
    fn converts_legacy_tier_format() {
        let v = serde_json::json!({"ts": 1700000000, "jp_rx": 12.5, "jp_tx": 8.2, "hk1_bw": 95.0, "ct_ms": 42.0, "hk_act": "hk1"});
        let pt = convert_legacy_point(&v).unwrap();
        assert_eq!(pt.landing_rx_mbps, 12.5);
        assert_eq!(pt.relays_bw.get("hk1"), Some(&95.0));
        assert_eq!(pt.isp_rtt.get("ct"), Some(&42.0));
        assert_eq!(pt.active_relay, "hk1");
    }
}
