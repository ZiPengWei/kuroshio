use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, read_json_file};
use crate::time_util::parse_ymdhms_cst;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::sync::Mutex;

const MAX_RAW_24H: usize = 720;     // 24h @ 2m
const MAX_ROLLUP_7D: usize = 336;   // 7d @ 30m
const ROLLUP_BUCKET_SEC: i64 = 1800;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryPoint {
    pub ts: i64,
    #[serde(default)]
    pub landing_rx_mbps: f64,
    #[serde(default)]
    pub landing_tx_mbps: f64,
    #[serde(default)]
    pub relays_bw: BTreeMap<String, f64>,
    #[serde(default)]
    pub relays_rtt: BTreeMap<String, f64>,
    #[serde(default)]
    pub isp_rtt: BTreeMap<String, f64>,
    #[serde(default)]
    pub isp_loss: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryFile {
    pub raw_24h: Vec<HistoryPoint>,
    pub rollup_7d: Vec<HistoryPoint>,
}

pub struct TelemetryHistory {
    file_path: String,
    inner: Mutex<HistoryFile>,
}

/// Generic structured watchdog log line parser.
/// Handles ANY dynamic relay ID cleanly without matching `dns=synced->relay(...)`.
/// Example line:
/// `2026-08-10 12:00:00 active=hk1 dns=synced->hk1(198.51.100.11) hk1(ok=1 bw=92.40 rtt=31.2 quic=1 thr=0) sg1(ok=1 bw=48.10 rtt=68.0 quic=1 thr=0) cn_isp(ct=34.5 cu=41.2 cm=49.0)`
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

    // Parse parenthesized segments safely: `<name>(<inner>)` preceded by whitespace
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
            // Skip `dns=...(...)` or `active=...`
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
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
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

    for p in pts {
        rx_v.push(p.landing_rx_mbps);
        tx_v.push(p.landing_tx_mbps);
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
        relays_bw: r_bw.into_iter().map(|(k, v)| (k, avg(&v))).collect(),
        relays_rtt: r_rtt.into_iter().map(|(k, v)| (k, p95(&v))).collect(),
        isp_rtt: i_rtt.into_iter().map(|(k, v)| (k, p95(&v))).collect(),
        isp_loss: i_loss.into_iter().map(|(k, v)| (k, avg(&v))).collect(),
    }
}

impl TelemetryHistory {
    pub fn new(cfg: &ConsoleRuntimeConfig) -> Self {
        let file_path = cfg.state_path("telemetry-history.json");
        let mut store: HistoryFile = read_json_file(&file_path).unwrap_or_default();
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
        let mut parsed: Vec<HistoryPoint> = content
            .lines()
            .filter_map(parse_watchdog_line)
            .collect();
        if parsed.is_empty() {
            return;
        }
        parsed.sort_by_key(|p| p.ts);

        // Build 30m rollup buckets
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

        // Update current 30m rollup bucket from recent raw points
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
}
