use crate::config::{ConsoleRuntimeConfig, LedgerNodeSeed};
use crate::fs_util::atomic_write_json;
use crate::time_util::{format_ts_cst_min, now_unix, unix_to_ymdhms, ymdhms_to_unix, CST_OFFSET_SEC};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
    pub accounting: String, // both | tx_only | rx_only | max_dir
    pub reset_day: u32,
    pub reset_hour_cst: u32,
    pub period_key: String,
    #[serde(default)]
    pub day_key: String,
    pub month_key: String,
    pub period_rx_bytes: u64,
    pub period_tx_bytes: u64,
    #[serde(default)]
    pub day_rx_bytes: u64,
    #[serde(default)]
    pub day_tx_bytes: u64,
    pub month_rx_bytes: u64,
    pub month_tx_bytes: u64,
    pub last_raw_rx: u64,
    pub last_raw_tx: u64,
    pub manual_offset_bytes: i64,
    #[serde(default)]
    pub calibrated_at: String,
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
    pub next_reset_cst: String,
    pub used_gb: f64,
    pub day_used_gb: f64,
    pub month_used_gb: f64,
    pub rx_gb: f64,
    pub tx_gb: f64,
    pub pct: f64,
    pub calibrated_at: String,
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
    #[serde(default)]
    pub reset_cycle: bool,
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

fn day_key_for(ts: i64) -> String {
    let (y, m, d, _, _, _) = unix_to_ymdhms(ts, CST_OFFSET_SEC);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

fn month_key_for(ts: i64) -> String {
    let (y, m, _, _, _, _) = unix_to_ymdhms(ts, CST_OFFSET_SEC);
    format!("{:04}-{:02}", y, m)
}

pub fn next_reset_cst_for(mode: &str, reset_day: u32, reset_hour_cst: u32, ts: i64) -> String {
    let rh = reset_hour_cst.min(23);
    let (y, m, d, hh, _, _) = unix_to_ymdhms(ts, CST_OFFSET_SEC);
    match mode {
        "daily" => {
            let base = ymdhms_to_unix(y, m, d, rh, 0, 0, CST_OFFSET_SEC);
            let next_ts = if hh < rh { base } else { base + 86_400 };
            format_ts_cst_min(next_ts)
        }
        "monthly" => {
            let rd = reset_day.clamp(1, 28);
            let (ny, nm) = if d < rd || (d == rd && hh < rh) {
                (y, m)
            } else if m == 12 {
                (y + 1, 1)
            } else {
                (y, m + 1)
            };
            format!("{:04}-{:02}-{:02} {:02}:00", ny, nm, rd, rh)
        }
        _ => "-".to_string(),
    }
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
        day_key: day_key_for(ts),
        month_key: month_key_for(ts),
        period_rx_bytes: 0,
        period_tx_bytes: 0,
        day_rx_bytes: 0,
        day_tx_bytes: 0,
        month_rx_bytes: 0,
        month_tx_bytes: 0,
        last_raw_rx: 0,
        last_raw_tx: 0,
        manual_offset_bytes: 0,
        calibrated_at: String::new(),
        updated_at: ts,
    }
}

fn accounted_bytes(rx: u64, tx: u64, accounting: &str) -> u64 {
    match accounting {
        "tx_only" => tx,
        "rx_only" => rx,
        "max_dir" => rx.max(tx),
        _ => rx.saturating_add(tx),
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn load_ledger_with_legacy(path: &str, now: i64) -> LedgerFile {
    let Ok(raw_str) = fs::read_to_string(path) else {
        return LedgerFile::default();
    };
    let Ok(raw_val) = serde_json::from_str::<Value>(&raw_str) else {
        return LedgerFile::default();
    };
    let mut store = LedgerFile::default();
    let Some(nodes_obj) = raw_val.get("nodes").and_then(Value::as_object) else {
        return store;
    };
    for (id, item) in nodes_obj {
        if let Ok(mut rec) = serde_json::from_value::<NodeLedgerRecord>(item.clone()) {
            if rec.day_key.is_empty() {
                rec.day_key = day_key_for(now);
            }
            store.nodes.insert(id.clone(), rec);
            continue;
        }
        // Legacy NodeLedgerEntry fallback (acc_rx, acc_tx, offset_bytes, day_rx, day_tx, month_rx, month_tx, raw_last_rx, raw_last_tx)
        let mode = item.get("mode").and_then(Value::as_str).unwrap_or("monthly").to_string();
        let reset_day = item.get("reset_day").and_then(Value::as_u64).unwrap_or(1).clamp(1, 28) as u32;
        let reset_hour_cst = item.get("reset_hour_cst").and_then(Value::as_u64).unwrap_or(0).min(23) as u32;
        let rec = NodeLedgerRecord {
            id: item.get("id").and_then(Value::as_str).unwrap_or(id).to_string(),
            label: item.get("label").and_then(Value::as_str).unwrap_or(id).to_string(),
            mode: mode.clone(),
            quota_gb: item.get("quota_gb").and_then(Value::as_f64).unwrap_or(0.0),
            accounting: item.get("accounting").and_then(Value::as_str).unwrap_or("both").to_string(),
            reset_day,
            reset_hour_cst,
            period_key: item
                .get("period_key")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| period_key_for(&mode, reset_day, reset_hour_cst, now)),
            day_key: day_key_for(now),
            month_key: month_key_for(now),
            period_rx_bytes: item.get("period_rx_bytes").or_else(|| item.get("acc_rx")).and_then(Value::as_u64).unwrap_or(0),
            period_tx_bytes: item.get("period_tx_bytes").or_else(|| item.get("acc_tx")).and_then(Value::as_u64).unwrap_or(0),
            day_rx_bytes: item.get("day_rx_bytes").or_else(|| item.get("day_rx")).and_then(Value::as_u64).unwrap_or(0),
            day_tx_bytes: item.get("day_tx_bytes").or_else(|| item.get("day_tx")).and_then(Value::as_u64).unwrap_or(0),
            month_rx_bytes: item.get("month_rx_bytes").or_else(|| item.get("month_rx")).and_then(Value::as_u64).unwrap_or(0),
            month_tx_bytes: item.get("month_tx_bytes").or_else(|| item.get("month_tx")).and_then(Value::as_u64).unwrap_or(0),
            last_raw_rx: item.get("last_raw_rx").or_else(|| item.get("raw_last_rx")).and_then(Value::as_u64).unwrap_or(0),
            last_raw_tx: item.get("last_raw_tx").or_else(|| item.get("raw_last_tx")).and_then(Value::as_u64).unwrap_or(0),
            manual_offset_bytes: item.get("manual_offset_bytes").or_else(|| item.get("offset_bytes")).and_then(Value::as_i64).unwrap_or(0),
            calibrated_at: item.get("calibrated_at").and_then(Value::as_str).unwrap_or("").to_string(),
            updated_at: item.get("updated_at").and_then(Value::as_i64).unwrap_or(now),
        };
        store.nodes.insert(id.clone(), rec);
    }
    store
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
        let mut store = load_ledger_with_legacy(&file_path, now);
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
        let dkey = day_key_for(ts);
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
                if rec.day_key != dkey {
                    rec.day_key = dkey.clone();
                    rec.day_rx_bytes = 0;
                    rec.day_tx_bytes = 0;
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
                    rec.day_rx_bytes = rec.day_rx_bytes.saturating_add(drx);
                    rec.day_tx_bytes = rec.day_tx_bytes.saturating_add(dtx);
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
            if !matches!(a.as_str(), "both" | "tx_only" | "rx_only" | "max_dir") {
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

        if req.reset_cycle {
            rec.period_rx_bytes = 0;
            rec.period_tx_bytes = 0;
            rec.manual_offset_bytes = 0;
            rec.calibrated_at = format_ts_cst_min(ts);
        }
        if let Some(target_gb) = req.calibrate_used_gb {
            let base = accounted_bytes(rec.period_rx_bytes, rec.period_tx_bytes, &rec.accounting) as i64;
            let desired = (target_gb.max(0.0) * BYTES_PER_GB) as i64;
            rec.manual_offset_bytes = desired - base;
            rec.calibrated_at = format_ts_cst_min(ts);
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
        let now = now_unix();
        let mut out = Vec::new();
        for id in &self.node_order {
            if let Some(r) = store.nodes.get(id) {
                let raw_used = accounted_bytes(r.period_rx_bytes, r.period_tx_bytes, &r.accounting) as i64;
                let adj = (raw_used + r.manual_offset_bytes).max(0) as f64;
                let used_gb = round2(adj / BYTES_PER_GB);
                let day_used = accounted_bytes(r.day_rx_bytes, r.day_tx_bytes, &r.accounting) as f64;
                let month_used = accounted_bytes(r.month_rx_bytes, r.month_tx_bytes, &r.accounting) as f64;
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
                    next_reset_cst: next_reset_cst_for(&r.mode, r.reset_day, r.reset_hour_cst, now),
                    used_gb,
                    day_used_gb: round2(day_used / BYTES_PER_GB),
                    month_used_gb: round2(month_used / BYTES_PER_GB),
                    rx_gb: round2(r.period_rx_bytes as f64 / BYTES_PER_GB),
                    tx_gb: round2(r.period_tx_bytes as f64 / BYTES_PER_GB),
                    pct,
                    calibrated_at: r.calibrated_at.clone(),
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
                accounting: "max_dir".into(),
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
        c2.insert("sg1".into(), (2_073_741_824, 1_200_000_000));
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
                reset_cycle: false,
            })
            .unwrap();
        assert!((updated[1].used_gb - 12.5).abs() < 0.05);
        assert_eq!(updated[1].quota_gb, 50.0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_legacy_ledger_fields() {
        let dir = format!("/tmp/kuroshio-ledger-leg-{}", std::process::id());
        let _ = std::fs::create_dir_all(&dir);
        let p = format!("{}/traffic-ledger.json", dir);
        let leg = serde_json::json!({
            "version": 1,
            "nodes": {
                "landing": {
                    "id": "landing", "label": "Landing", "mode": "monthly", "quota_gb": 4096.0,
                    "accounting": "both", "reset_day": 1, "reset_hour_cst": 0,
                    "acc_rx": 10737418240u64, "acc_tx": 5368709120u64, "offset_bytes": 1073741824i64,
                    "day_rx": 1073741824u64, "day_tx": 1073741824u64,
                    "month_rx": 10737418240u64, "month_tx": 5368709120u64,
                    "raw_last_rx": 999u64, "raw_last_tx": 888u64, "calibrated_at": "2026-12-01 00:00"
                }
            }
        });
        fs::write(&p, leg.to_string()).unwrap();
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        let ledger = TrafficLedger::new(&cfg);
        let snap = ledger.snapshot();
        assert!((snap[0].used_gb - 16.0).abs() < 0.05);
        assert!((snap[0].day_used_gb - 2.0).abs() < 0.05);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
