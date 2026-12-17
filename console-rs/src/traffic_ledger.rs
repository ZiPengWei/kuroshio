use crate::config::{ConsoleRuntimeConfig, LedgerNodeSeed};
use crate::fs_util::{atomic_write_json, read_json_file};
use crate::time_util::{now_unix, unix_to_ymdhms, CST_OFFSET_SEC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::sync::Mutex;

const BYTES_PER_GB: f64 = 1_073_741_824.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeLedgerRecord {
    pub id: String,
    pub label: String,
    pub mode: String,       // monthly | daily | unlimited
    pub quota_gb: f64,      // 0 = unlimited
    pub accounting: String, // both | tx_only | rx_only
    pub reset_day: u32,
    pub reset_hour_cst: u32,
    pub period_key: String,
    pub month_key: String,
    pub period_rx_bytes: u64,
    pub period_tx_bytes: u64,
    pub month_rx_bytes: u64,
    pub month_tx_bytes: u64,
    pub last_raw_rx: u64,
    pub last_raw_tx: u64,
    pub manual_offset_bytes: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LedgerFile {
    pub nodes: BTreeMap<String, NodeLedgerRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeLedgerView {
    pub id: String,
    pub label: String,
    pub mode: String,
    pub quota_gb: f64,
    pub accounting: String,
    pub reset_day: u32,
    pub reset_hour_cst: u32,
    pub period_key: String,
    pub used_gb: f64,
    pub month_used_gb: f64,
    pub rx_gb: f64,
    pub tx_gb: f64,
    pub pct: f64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LedgerConfigUpdateReq {
    pub node_id: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub quota_gb: Option<f64>,
    #[serde(default)]
    pub accounting: Option<String>,
    #[serde(default)]
    pub reset_day: Option<u32>,
    #[serde(default)]
    pub reset_hour_cst: Option<u32>,
    #[serde(default)]
    pub calibrate_used_gb: Option<f64>,
}

pub struct TrafficLedger {
    file_path: String,
    node_order: Vec<String>,
    landing_id: String,
    inner: Mutex<LedgerFile>,
}

pub fn compute_counter_delta(prev: u64, curr: u64) -> u64 {
    if prev == 0 || curr == 0 {
        return 0;
    }
    if curr >= prev {
        curr - prev
    } else {
        // NIC counter reset after reboot
        curr
    }
}

pub fn period_key_for(mode: &str, reset_day: u32, reset_hour_cst: u32, ts: i64) -> String {
    let shift = CST_OFFSET_SEC - (reset_hour_cst.min(23) as i64) * 3600;
    let (y, m, d, _, _, _) = unix_to_ymdhms(ts, shift);
    match mode {
        "daily" => format!("{:04}-{:02}-{:02}", y, m, d),
        "monthly" => {
            let rd = reset_day.clamp(1, 28);
            if d < rd {
                if m == 1 {
                    format!("{:04}-12", y - 1)
                } else {
                    format!("{:04}-{:02}", y, m - 1)
                }
            } else {
                format!("{:04}-{:02}", y, m)
            }
        }
        _ => format!("{:04}-{:02}", y, m),
    }
}

fn month_key_for(ts: i64) -> String {
    let (y, m, _, _, _, _) = unix_to_ymdhms(ts, CST_OFFSET_SEC);
    format!("{:04}-{:02}", y, m)
}

fn make_record(seed: &LedgerNodeSeed, ts: i64) -> NodeLedgerRecord {
    NodeLedgerRecord {
        id: seed.id.clone(),
        label: seed.label.clone(),
        mode: seed.mode.clone(),
        quota_gb: seed.quota_gb,
        accounting: seed.accounting.clone(),
        reset_day: seed.reset_day.clamp(1, 28),
        reset_hour_cst: seed.reset_hour_cst.min(23),
        period_key: period_key_for(&seed.mode, seed.reset_day, seed.reset_hour_cst, ts),
        month_key: month_key_for(ts),
        period_rx_bytes: 0,
        period_tx_bytes: 0,
        month_rx_bytes: 0,
        month_tx_bytes: 0,
        last_raw_rx: 0,
        last_raw_tx: 0,
        manual_offset_bytes: 0,
        updated_at: ts,
    }
}

fn accounted_bytes(rx: u64, tx: u64, accounting: &str) -> u64 {
    match accounting {
        "tx_only" => tx,
        "rx_only" => rx,
        _ => rx.saturating_add(tx),
    }
}

pub fn read_local_nic_bytes() -> (u64, u64) {
    let iface = detect_local_default_iface();
    let Ok(raw) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    for line in raw.lines().skip(2) {
        let Some((name_part, stats_part)) = line.split_once(':') else {
            continue;
        };
        let name = name_part.trim();
        if (!iface.is_empty() && name == iface)
            || (iface.is_empty()
                && name != "lo"
                && !name.starts_with("docker")
                && !name.starts_with("veth")
                && !name.starts_with("br-"))
        {
            let cols: Vec<&str> = stats_part.split_whitespace().collect();
            if cols.len() >= 9 {
                let rx = cols[0].parse::<u64>().unwrap_or(0);
                let tx = cols[8].parse::<u64>().unwrap_or(0);
                return (rx, tx);
            }
        }
    }
    (0, 0)
}

fn detect_local_default_iface() -> String {
    let Ok(raw) = fs::read_to_string("/proc/net/route") else {
        return String::new();
    };
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 && cols[1] == "00000000" {
            return cols[0].to_string();
        }
    }
    String::new()
}

impl TrafficLedger {
    pub fn new(cfg: &ConsoleRuntimeConfig) -> Self {
        let file_path = cfg.state_path("traffic-ledger.json");
        let now = now_unix();
        let mut store: LedgerFile = read_json_file(&file_path).unwrap_or_default();
        let mut order = Vec::new();
        for seed in &cfg.ledger_nodes {
            order.push(seed.id.clone());
            store
                .nodes
                .entry(seed.id.clone())
                .and_modify(|rec| {
                    rec.label = seed.label.clone();
                })
                .or_insert_with(|| make_record(seed, now));
        }
        let landing_id = cfg
            .ledger_nodes
            .first()
            .map(|n| n.id.clone())
            .unwrap_or_else(|| "landing".to_string());
        Self {
            file_path,
            node_order: order,
            landing_id,
            inner: Mutex::new(store),
        }
    }

    pub fn ingest_sample(&self, relay_counters: &BTreeMap<String, (u64, u64)>) {
        let (l_rx, l_tx) = read_local_nic_bytes();
        let mut all = relay_counters.clone();
        if l_rx > 0 || l_tx > 0 {
            all.insert(self.landing_id.clone(), (l_rx, l_tx));
        }
        self.ingest_raw_counters(&all, now_unix());
    }

    pub fn ingest_raw_counters(&self, counters: &BTreeMap<String, (u64, u64)>, ts: i64) {
        let mut store = self.inner.lock().unwrap();
        let mkey = month_key_for(ts);
        let mut changed = false;

        for (id, &(raw_rx, raw_tx)) in counters {
            if let Some(rec) = store.nodes.get_mut(id) {
                let pkey = period_key_for(&rec.mode, rec.reset_day, rec.reset_hour_cst, ts);
                if rec.period_key != pkey {
                    rec.period_key = pkey;
                    rec.period_rx_bytes = 0;
                    rec.period_tx_bytes = 0;
                    rec.manual_offset_bytes = 0;
                    changed = true;
                }
                if rec.month_key != mkey {
                    rec.month_key = mkey.clone();
                    rec.month_rx_bytes = 0;
                    rec.month_tx_bytes = 0;
                    changed = true;
                }

                let drx = compute_counter_delta(rec.last_raw_rx, raw_rx);
                let dtx = compute_counter_delta(rec.last_raw_tx, raw_tx);
                if raw_rx > 0 {
                    rec.last_raw_rx = raw_rx;
                }
                if raw_tx > 0 {
                    rec.last_raw_tx = raw_tx;
                }
                if drx > 0 || dtx > 0 {
                    rec.period_rx_bytes = rec.period_rx_bytes.saturating_add(drx);
                    rec.period_tx_bytes = rec.period_tx_bytes.saturating_add(dtx);
                    rec.month_rx_bytes = rec.month_rx_bytes.saturating_add(drx);
                    rec.month_tx_bytes = rec.month_tx_bytes.saturating_add(dtx);
                    rec.updated_at = ts;
                    changed = true;
                }
            }
        }

        if changed {
            let _ = atomic_write_json(&self.file_path, &*store, 0o644);
        }
    }

    pub fn update_node_config(&self, req: &LedgerConfigUpdateReq) -> Result<Vec<NodeLedgerView>, String> {
        let mut store = self.inner.lock().unwrap();
        let Some(rec) = store.nodes.get_mut(&req.node_id) else {
            return Err(format!("未找到节点账本: {}", req.node_id));
        };
        let ts = now_unix();
        if let Some(mode) = &req.mode {
            let m = mode.trim().to_lowercase();
            if !matches!(m.as_str(), "monthly" | "daily" | "unlimited") {
                return Err("无效计费模式".to_string());
            }
            rec.mode = m;
        }
        if let Some(q) = req.quota_gb {
            rec.quota_gb = q.clamp(0.0, 1_000_000.0);
        }
        if let Some(acc) = &req.accounting {
            let a = acc.trim().to_lowercase();
            if !matches!(a.as_str(), "both" | "tx_only" | "rx_only") {
                return Err("无效计量方向".to_string());
            }
            rec.accounting = a;
        }
        if let Some(rd) = req.reset_day {
            rec.reset_day = rd.clamp(1, 28);
        }
        if let Some(rh) = req.reset_hour_cst {
            rec.reset_hour_cst = rh.min(23);
        }
        rec.period_key = period_key_for(&rec.mode, rec.reset_day, rec.reset_hour_cst, ts);

        if let Some(target_gb) = req.calibrate_used_gb {
            let base = accounted_bytes(rec.period_rx_bytes, rec.period_tx_bytes, &rec.accounting) as i64;
            let desired = (target_gb.max(0.0) * BYTES_PER_GB) as i64;
            rec.manual_offset_bytes = desired - base;
        }
        rec.updated_at = ts;
        atomic_write_json(&self.file_path, &*store, 0o644).map_err(|e| e.to_string())?;
        Ok(self.render_views_locked(&store))
    }

    pub fn snapshot(&self) -> Vec<NodeLedgerView> {
        let store = self.inner.lock().unwrap();
        self.render_views_locked(&store)
    }

    fn render_views_locked(&self, store: &LedgerFile) -> Vec<NodeLedgerView> {
        let mut out = Vec::new();
        for id in &self.node_order {
            if let Some(r) = store.nodes.get(id) {
                let raw_used = accounted_bytes(r.period_rx_bytes, r.period_tx_bytes, &r.accounting) as i64;
                let adj = (raw_used + r.manual_offset_bytes).max(0) as f64;
                let used_gb = (adj / BYTES_PER_GB * 100.0).round() / 100.0;
                let month_used = accounted_bytes(r.month_rx_bytes, r.month_tx_bytes, &r.accounting) as f64;
                let month_used_gb = (month_used / BYTES_PER_GB * 100.0).round() / 100.0;
                let pct = if r.quota_gb > 0.0 && r.mode != "unlimited" {
                    ((used_gb / r.quota_gb) * 1000.0).round() / 10.0
                } else {
                    0.0
                };
                out.push(NodeLedgerView {
                    id: r.id.clone(),
                    label: r.label.clone(),
                    mode: r.mode.clone(),
                    quota_gb: r.quota_gb,
                    accounting: r.accounting.clone(),
                    reset_day: r.reset_day,
                    reset_hour_cst: r.reset_hour_cst,
                    period_key: r.period_key.clone(),
                    used_gb,
                    month_used_gb,
                    rx_gb: (r.period_rx_bytes as f64 / BYTES_PER_GB * 100.0).round() / 100.0,
                    tx_gb: (r.period_tx_bytes as f64 / BYTES_PER_GB * 100.0).round() / 100.0,
                    pct,
                    updated_at: r.updated_at,
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time_util::parse_ymdhms_cst;

    #[test]
    fn delta_handles_initial_normal_and_reboot() {
        assert_eq!(compute_counter_delta(0, 5000), 0);
        assert_eq!(compute_counter_delta(5000, 9000), 4000);
        assert_eq!(compute_counter_delta(9000, 1200), 1200);
    }

    #[test]
    fn dynamic_multi_node_ledger_tracks_and_calibrates() {
        let dir = format!("/tmp/kuroshio-ledger-test-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        cfg.ledger_nodes = vec![
            LedgerNodeSeed {
                id: "landing".into(),
                label: "Landing".into(),
                mode: "monthly".into(),
                quota_gb: 1000.0,
                accounting: "both".into(),
                reset_day: 1,
                reset_hour_cst: 0,
            },
            LedgerNodeSeed {
                id: "sg1".into(),
                label: "Singapore".into(),
                mode: "daily".into(),
                quota_gb: 20.0,
                accounting: "both".into(),
                reset_day: 1,
                reset_hour_cst: 4,
            },
        ];
        let ledger = TrafficLedger::new(&cfg);
        let ts = parse_ymdhms_cst("2026-08-10 12:00:00").unwrap();
        let mut c1 = BTreeMap::new();
        c1.insert("sg1".into(), (1_000_000_000, 1_000_000_000));
        ledger.ingest_raw_counters(&c1, ts);
        let mut c2 = BTreeMap::new();
        c2.insert("sg1".into(), (1_536_870_912, 1_536_870_912));
        ledger.ingest_raw_counters(&c2, ts + 120);

        let snap = ledger.snapshot();
        assert_eq!(snap.len(), 2);
        assert!((snap[1].used_gb - 1.0).abs() < 0.05);

        let updated = ledger
            .update_node_config(&LedgerConfigUpdateReq {
                node_id: "sg1".into(),
                mode: None,
                quota_gb: Some(50.0),
                accounting: None,
                reset_day: None,
                reset_hour_cst: None,
                calibrate_used_gb: Some(12.5),
            })
            .unwrap();
        assert!((updated[1].used_gb - 12.5).abs() < 0.05);
        assert_eq!(updated[1].quota_gb, 50.0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
