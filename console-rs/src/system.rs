use crate::ai_routes::load_learned_ai;
use crate::cf_telemetry::get_telemetry_summary;
use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::read_json_file;
use crate::notify::get_notify_view;
use crate::telemetry_history::{HistoryPoint, TelemetryHistory};
use crate::time_util::{format_ts_cst, format_ts_cst_min, now_unix, parse_openssl_not_after};
use crate::traffic_ledger::{read_local_nic_bytes, TrafficLedger};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use qrcode::render::svg;
use qrcode::QrCode;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::CString;
use std::fs;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

const SPARK_LEN: usize = 60;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

#[derive(Debug, Clone, Default)]
pub struct SamplerSnapshot {
    pub cpu_percent: f64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub net_rx_total_gb: f64,
    pub net_tx_total_gb: f64,
    pub sparkline: Vec<(u64, u64)>,
}

struct SamplerPrev {
    idle: u64,
    total: u64,
    rx: u64,
    tx: u64,
    at: Instant,
    ring: VecDeque<(u64, u64)>,
    win_rx_sum: f64,
    win_tx_sum: f64,
    win_rx_max: f64,
    win_tx_max: f64,
    win_count: u32,
}

pub struct LiveSampler {
    snap: RwLock<SamplerSnapshot>,
    prev: Mutex<SamplerPrev>,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn read_proc_cpu() -> (u64, u64) {
    let Ok(content) = fs::read_to_string("/proc/stat") else {
        return (0, 0);
    };
    let Some(first) = content.lines().next() else {
        return (0, 0);
    };
    let parts: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|x| x.parse::<u64>().ok())
        .collect();
    if parts.len() < 4 {
        return (0, 0);
    }
    let idle = parts[3] + parts.get(4).copied().unwrap_or(0);
    let total: u64 = parts.iter().sum();
    (idle, total)
}

impl LiveSampler {
    pub fn new() -> Self {
        let (idle, total) = read_proc_cpu();
        let (rx, tx) = read_local_nic_bytes();
        let mut ring = VecDeque::with_capacity(SPARK_LEN);
        ring.push_back((0, 0));
        Self {
            snap: RwLock::new(SamplerSnapshot {
                cpu_percent: 0.0,
                net_rx_bps: 0,
                net_tx_bps: 0,
                net_rx_total_gb: round2(rx as f64 / GIB),
                net_tx_total_gb: round2(tx as f64 / GIB),
                sparkline: vec![(0, 0)],
            }),
            prev: Mutex::new(SamplerPrev {
                idle,
                total,
                rx,
                tx,
                at: Instant::now(),
                ring,
                win_rx_sum: 0.0,
                win_tx_sum: 0.0,
                win_rx_max: 0.0,
                win_tx_max: 0.0,
                win_count: 0,
            }),
        }
    }

    pub fn sample_2s(&self) {
        let (idle, total) = read_proc_cpu();
        let (rx, tx) = read_local_nic_bytes();
        let now_t = Instant::now();
        let mut p = self.prev.lock().unwrap();
        let dt = now_t.duration_since(p.at).as_secs_f64().max(0.5);

        let d_total = total.saturating_sub(p.total);
        let d_idle = idle.saturating_sub(p.idle);
        let cpu_pct = if d_total > 0 {
            ((1.0 - (d_idle as f64 / d_total as f64)) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        let rx_bps = if rx >= p.rx { ((rx - p.rx) as f64 / dt) as u64 } else { 0 };
        let tx_bps = if tx >= p.tx { ((tx - p.tx) as f64 / dt) as u64 } else { 0 };

        if p.ring.len() >= SPARK_LEN {
            p.ring.pop_front();
        }
        p.ring.push_back((rx_bps, tx_bps));

        let rx_mbps = (rx_bps as f64 * 8.0) / 1_000_000.0;
        let tx_mbps = (tx_bps as f64 * 8.0) / 1_000_000.0;
        p.win_rx_sum += rx_mbps;
        p.win_tx_sum += tx_mbps;
        if rx_mbps > p.win_rx_max {
            p.win_rx_max = rx_mbps;
        }
        if tx_mbps > p.win_tx_max {
            p.win_tx_max = tx_mbps;
        }
        p.win_count = p.win_count.saturating_add(1);

        let spark: Vec<(u64, u64)> = p.ring.iter().copied().collect();
        p.idle = idle;
        p.total = total;
        p.rx = rx;
        p.tx = tx;
        p.at = now_t;
        drop(p);

        if let Ok(mut w) = self.snap.write() {
            w.cpu_percent = round1(cpu_pct);
            w.net_rx_bps = rx_bps;
            w.net_tx_bps = tx_bps;
            w.net_rx_total_gb = round2(rx as f64 / GIB);
            w.net_tx_total_gb = round2(tx as f64 / GIB);
            w.sparkline = spark;
        }
    }

    pub fn take_window_mbps(&self) -> (f64, f64, Option<f64>, Option<f64>) {
        let mut p = self.prev.lock().unwrap();
        if p.win_count == 0 {
            return (0.0, 0.0, None, None);
        }
        let n = p.win_count as f64;
        let out = (
            round2(p.win_rx_sum / n),
            round2(p.win_tx_sum / n),
            Some(round2(p.win_rx_max)),
            Some(round2(p.win_tx_max)),
        );
        p.win_rx_sum = 0.0;
        p.win_tx_sum = 0.0;
        p.win_rx_max = 0.0;
        p.win_tx_max = 0.0;
        p.win_count = 0;
        out
    }

    pub fn snapshot(&self) -> SamplerSnapshot {
        self.snap.read().map(|r| r.clone()).unwrap_or_default()
    }
}

#[derive(Default)]
pub struct MetricsCaches {
    cert: Mutex<Option<(Instant, Value)>>,
    fail2ban: Mutex<Option<(Instant, (usize, Vec<String>))>>,
    timesync: Mutex<Option<(Instant, Option<f64>)>>,
    services: Mutex<Option<(Instant, (Vec<Value>, Value))>>,
    ports: Mutex<Option<(Instant, Vec<Value>)>>,
}

impl MetricsCaches {
    pub fn new() -> Self {
        Self::default()
    }
}

pub fn resolve_region_badge_with_override(
    raw_override: &str,
    anti_cn: &Option<Value>,
    cf_state: &Option<Value>,
) -> String {
    let raw = raw_override.trim();
    if !raw.is_empty() && !raw.eq_ignore_ascii_case("AUTO") {
        return raw.to_string();
    }
    if let Some(badge) = anti_cn
        .as_ref()
        .and_then(|v| v.get("detected_badge"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return badge.to_string();
    }
    if let Some(colo) = cf_state
        .as_ref()
        .and_then(|v| v.get("target_colo"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("AUTO") && *s != "-")
    {
        return colo.to_string();
    }
    "GLOBAL · AUTO".to_string()
}

pub fn build_public_meta(
    cfg: &ConsoleRuntimeConfig,
    anti_cn: &Option<Value>,
    cf_state: &Option<Value>,
) -> Value {
    let (settings, _) = crate::settings::load_effective_settings(cfg);
    json!({
        "console_version": env!("CARGO_PKG_VERSION"),
        "brand_name": settings.project.brand_name,
        "brand_emblem": settings.project.brand_emblem,
        "region_badge": resolve_region_badge_with_override(&settings.project.region_badge, anti_cn, cf_state),
    })
}

pub fn build_meta(
    cfg: &ConsoleRuntimeConfig,
    anti_cn: &Option<Value>,
    cf_state: &Option<Value>,
) -> Value {
    let (settings, _) = crate::settings::load_effective_settings(cfg);
    let sub_cf = format!("https://{}/sub/{}/clash.yaml", cfg.edge_host, cfg.sub_token);
    let sub_direct = format!("https://{}/sub/{}/clash.yaml", cfg.landing_host, cfg.sub_token);
    let nodes_cf = format!("https://{}/sub/{}/nodes.txt", cfg.edge_host, cfg.sub_token);
    let nodes_direct = format!("https://{}/sub/{}/nodes.txt", cfg.landing_host, cfg.sub_token);
    json!({
        "console_version": env!("CARGO_PKG_VERSION"),
        "update_repo": settings.project.update_repo,
        "brand_name": settings.project.brand_name,
        "brand_emblem": settings.project.brand_emblem,
        "sub_profile_name": settings.project.sub_profile_name,
        "region_badge": resolve_region_badge_with_override(&settings.project.region_badge, anti_cn, cf_state),
        "base_domain": cfg.base_domain,
        "landing_host": cfg.landing_host,
        "edge_host": cfg.edge_host,
        "ipv6_host": cfg.ipv6_host,
        "relay_floating_host": cfg.relay_floating_host,
        "relays_configured": cfg.relays_configured,
        "landing_has_ipv6": cfg.landing_has_ipv6,
        "hy2_port_hop_range": cfg.hy2_port_hop_range,
        "hy2_up_mbps": cfg.hy2_up_mbps,
        "hy2_down_mbps": cfg.hy2_down_mbps,
        "solo_ai_primary": settings.routing.solo_ai_primary,
        "unbound_enabled": cfg.monitored_services.iter().any(|s| s == "unbound"),
        "sub_url_cf": sub_cf,
        "sub_url_direct": sub_direct,
        "nodes_url_cf": nodes_cf,
        "nodes_url_direct": nodes_direct,
    })
}

pub fn format_uptime(sec: u64) -> String {
    let days = sec / 86_400;
    let rem = sec % 86_400;
    let hours = rem / 3600;
    let mins = (rem % 3600) / 60;
    let mut parts = Vec::with_capacity(3);
    if days > 0 {
        parts.push(format!("{days}天"));
    }
    if hours > 0 || days > 0 {
        parts.push(format!("{hours}小时"));
    }
    parts.push(format!("{mins}分"));
    parts.join(" ")
}

fn read_disk_usage_root() -> (f64, f64, f64) {
    let Ok(cpath) = CString::new("/") else {
        return (0.0, 0.0, 0.0);
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return (0.0, 0.0, 0.0);
    }
    let frsize = if st.f_frsize > 0 { st.f_frsize as u128 } else { st.f_bsize as u128 };
    let total = (st.f_blocks as u128) * frsize;
    let used = (st.f_blocks.saturating_sub(st.f_bfree) as u128) * frsize;
    let total_gb = round2(total as f64 / GIB);
    let used_gb = round2(used as f64 / GIB);
    let pct = if total > 0 { round1((used as f64 / total as f64) * 100.0) } else { 0.0 };
    (total_gb, used_gb, pct)
}

fn read_host_metrics(sampler: &LiveSampler) -> Value {
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| fs::read_to_string("/etc/hostname"))
        .unwrap_or_else(|_| "kuroshio-node".to_string())
        .trim()
        .to_string();
    let uptime_sec = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .unwrap_or(0.0) as u64;

    let (load_1m, load_5m, load_15m) = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| {
            let p: Vec<&str> = s.split_whitespace().collect();
            (
                p.first().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                p.get(1).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                p.get(2).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
            )
        })
        .unwrap_or((0.0, 0.0, 0.0));

    let mut mem_total_kb = 0u64;
    let mut mem_avail_kb = 0u64;
    if let Ok(raw) = fs::read_to_string("/proc/meminfo") {
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                mem_total_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                mem_avail_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
            }
        }
    }
    let mem_used_kb = mem_total_kb.saturating_sub(mem_avail_kb);
    let mem_used_mb = round1(mem_used_kb as f64 / 1024.0);
    let mem_total_mb = round1(mem_total_kb as f64 / 1024.0);
    let mem_percent = if mem_total_kb > 0 {
        round1((mem_used_kb as f64 / mem_total_kb as f64) * 100.0)
    } else {
        0.0
    };
    let zswap_enabled = fs::read_to_string("/sys/module/zswap/parameters/enabled")
        .map(|s| matches!(s.trim().to_ascii_uppercase().as_str(), "Y" | "1"))
        .unwrap_or(false);
    let (disk_total_gb, disk_used_gb, disk_percent) = read_disk_usage_root();
    let conntrack_count: u64 = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let conntrack_max: u64 = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_max")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .or_else(|| {
            Command::new("uname")
                .arg("-r")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .unwrap_or_else(|| "-".to_string());
    let tcp_cc = fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_string());
    let qdisc = fs::read_to_string("/proc/sys/net/core/default_qdisc")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_string());

    let snap = sampler.snapshot();
    let rx_mbps = round2((snap.net_rx_bps as f64 * 8.0) / 1_000_000.0);
    let tx_mbps = round2((snap.net_tx_bps as f64 * 8.0) / 1_000_000.0);

    json!({
        "hostname": hostname,
        "kernel": kernel,
        "tcp_cc": tcp_cc,
        "qdisc": qdisc,
        "uptime_sec": uptime_sec,
        "uptime_human": format_uptime(uptime_sec),
        "cpu_percent": snap.cpu_percent,
        "load_1m": round2(load_1m),
        "load_5m": round2(load_5m),
        "load_15m": round2(load_15m),
        "mem_used_mb": mem_used_mb,
        "mem_total_mb": mem_total_mb,
        "mem_percent": mem_percent,
        "zswap_enabled": zswap_enabled,
        "disk_used_gb": disk_used_gb,
        "disk_total_gb": disk_total_gb,
        "disk_percent": disk_percent,
        "conntrack_count": conntrack_count,
        "conntrack_max": conntrack_max,
        "net_rx_bps": snap.net_rx_bps,
        "net_tx_bps": snap.net_tx_bps,
        "net_rx_total_gb": snap.net_rx_total_gb,
        "net_tx_total_gb": snap.net_tx_total_gb,
        "landing_rx_mbps": rx_mbps,
        "landing_tx_mbps": tx_mbps,
        "sparkline": snap.sparkline,
        "server_time_cst": format_ts_cst(now_unix()),
    })
}

fn probe_cert_cached(cert_path: &str, caches: &MetricsCaches) -> Value {
    if let Ok(g) = caches.cert.lock() {
        if let Some((ts, ref v)) = *g {
            if ts.elapsed() < Duration::from_secs(600) {
                return v.clone();
            }
        }
    }
    let out = Command::new("openssl")
        .args(["x509", "-in", cert_path, "-noout", "-enddate"])
        .output();
    let val = match out {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout);
            let mut not_after = "-".to_string();
            for line in txt.lines() {
                if let Some(v) = line.strip_prefix("notAfter=") {
                    not_after = v.trim().to_string();
                }
            }
            let (days_left, expires_at) = if let Some(exp_ts) = parse_openssl_not_after(&not_after) {
                let d = (exp_ts - now_unix()).div_euclid(86_400);
                (d, format_ts_cst_min(exp_ts))
            } else {
                (-1, not_after.clone())
            };
            json!({
                "ok": true,
                "days_left": days_left,
                "expires_at": expires_at,
                "not_after": not_after,
                "healthy": days_left >= 15,
                "healthy_30d": days_left >= 30,
            })
        }
        _ => json!({"ok": false, "days_left": -1, "expires_at": "未知", "not_after": "-", "healthy": false, "healthy_30d": false}),
    };
    if let Ok(mut g) = caches.cert.lock() {
        *g = Some((Instant::now(), val.clone()));
    }
    val
}

fn find_child_pids(parent_pid: u64) -> Vec<u64> {
    let mut children = Vec::new();
    let task_dir = format!("/proc/{parent_pid}/task");
    if let Ok(entries) = fs::read_dir(&task_dir) {
        for entry in entries.flatten() {
            if let Ok(txt) = fs::read_to_string(entry.path().join("children")) {
                for tok in txt.split_whitespace() {
                    if let Ok(cpid) = tok.parse::<u64>() {
                        if !children.contains(&cpid) {
                            children.push(cpid);
                        }
                    }
                }
            }
        }
    }
    children
}

fn proc_rss_and_oom(pid: u64, include_children: bool) -> (f64, i32) {
    if pid == 0 {
        return (0.0, 0);
    }
    let mut pids = vec![pid];
    if include_children {
        pids.extend(find_child_pids(pid));
    }
    let mut total_kb = 0u64;
    let mut oom = 0i32;
    for (idx, p) in pids.into_iter().enumerate() {
        if let Ok(status) = fs::read_to_string(format!("/proc/{p}/status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        total_kb += tok.parse::<u64>().unwrap_or(0);
                    }
                    break;
                }
            }
        }
        if idx == 0 {
            if let Ok(raw) = fs::read_to_string(format!("/proc/{p}/oom_score_adj")) {
                oom = raw.trim().parse::<i32>().unwrap_or(0);
            }
        }
    }
    (round1(total_kb as f64 / 1024.0), oom)
}

fn fail2ban_cached(caches: &MetricsCaches) -> (usize, Vec<String>) {
    if let Ok(g) = caches.fail2ban.lock() {
        if let Some((ts, ref v)) = *g {
            if ts.elapsed() < Duration::from_secs(10) {
                return v.clone();
            }
        }
    }
    let mut count = 0usize;
    let mut ips = Vec::new();
    if let Ok(o) = Command::new("fail2ban-client").args(["status", "sshd"]).output() {
        if o.status.success() {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                if let Some((_, rest)) = line.split_once("Currently banned:") {
                    count = rest.split_whitespace().next().and_then(|t| t.parse().ok()).unwrap_or(0);
                } else if let Some((_, list)) = line.split_once("Banned IP list:") {
                    ips = list.split_whitespace().map(str::to_string).collect();
                }
            }
        }
    }
    let res = (count.max(ips.len()), ips);
    if let Ok(mut g) = caches.fail2ban.lock() {
        *g = Some((Instant::now(), res.clone()));
    }
    res
}

fn parse_timesync_offset_us(out: &str) -> Option<f64> {
    for line in out.lines() {
        let Some((_, rest)) = line.split_once("Offset:") else {
            continue;
        };
        let mut tokens = rest.trim().split_whitespace();
        let first = tokens.next()?;
        let (num_str, unit) = if let Some(n) = first.strip_suffix("us") {
            (n, "us")
        } else if let Some(n) = first.strip_suffix("ms") {
            (n, "ms")
        } else if let Some(n) = first.strip_suffix('s') {
            (n, "s")
        } else {
            (first, tokens.next()?)
        };
        let val: f64 = num_str.parse().ok()?;
        let us = match unit {
            "us" => val,
            "ms" => val * 1000.0,
            "s" => val * 1_000_000.0,
            _ => return None,
        };
        return Some(round1(us));
    }
    None
}

fn timesync_cached(caches: &MetricsCaches) -> Option<f64> {
    if let Ok(g) = caches.timesync.lock() {
        if let Some((ts, v)) = *g {
            if ts.elapsed() < Duration::from_secs(10) {
                return v;
            }
        }
    }
    let val = Command::new("timedatectl")
        .arg("timesync-status")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_timesync_offset_us(&String::from_utf8_lossy(&o.stdout)));
    if let Ok(mut g) = caches.timesync.lock() {
        *g = Some((Instant::now(), val));
    }
    val
}

fn inspect_services_cached(cfg: &ConsoleRuntimeConfig, caches: &MetricsCaches) -> (Vec<Value>, Value) {
    if let Ok(g) = caches.services.lock() {
        if let Some((ts, ref v)) = *g {
            if ts.elapsed() < Duration::from_secs(4) {
                return v.clone();
            }
        }
    }
    let mut unit_args: Vec<String> = vec![
        "show".to_string(),
        "--property=Id,ActiveState,MainPID,OOMScoreAdjust,MemoryCurrent".to_string(),
    ];
    for s in &cfg.monitored_services {
        unit_args.push(if s.ends_with(".service") { s.clone() } else { format!("{s}.service") });
    }
    for act in ["anti-cn-guard.service", "update-cf-sub.service", "relay-watchdog.service"] {
        unit_args.push(act.to_string());
    }
    let mut map: HashMap<String, (String, u64, i32, f64)> = HashMap::new();
    if let Ok(o) = Command::new("systemctl").args(&unit_args).output() {
        if o.status.success() {
            let txt = String::from_utf8_lossy(&o.stdout);
            let mut cur_id = None;
            let mut cur_st = "unknown".to_string();
            let mut cur_pid = 0u64;
            let mut cur_oom = 0i32;
            let mut cur_mem_mb = 0.0f64;
            for line in txt.lines().chain(std::iter::once("")) {
                let t = line.trim();
                if t.is_empty() {
                    if let Some(id) = cur_id.take() {
                        map.insert(id, (cur_st, cur_pid, cur_oom, cur_mem_mb));
                    }
                    cur_st = "unknown".to_string();
                    cur_pid = 0;
                    cur_oom = 0;
                    cur_mem_mb = 0.0;
                    continue;
                }
                if let Some((k, v)) = t.split_once('=') {
                    match k {
                        "Id" => cur_id = Some(v.to_string()),
                        "ActiveState" => cur_st = v.to_string(),
                        "MainPID" => cur_pid = v.parse().unwrap_or(0),
                        "OOMScoreAdjust" => cur_oom = v.parse().unwrap_or(0),
                        "MemoryCurrent" => {
                            if let Ok(b) = v.parse::<u64>() {
                                if b < (1u64 << 50) {
                                    cur_mem_mb = round1(b as f64 / 1_048_576.0);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let (b_cnt, b_ips) = fail2ban_cached(caches);
    let offset_us = timesync_cached(caches);
    let mut services = Vec::with_capacity(cfg.monitored_services.len());
    for name in &cfg.monitored_services {
        let key = if name.ends_with(".service") { name.clone() } else { format!("{name}.service") };
        let (state, pid, sys_oom, sys_mem) = map
            .get(&key)
            .cloned()
            .unwrap_or_else(|| ("unknown".to_string(), 0, 0, 0.0));
        let active = state == "active";
        let (proc_rss, proc_oom) = proc_rss_and_oom(pid, name == "nginx");
        let rss_mb = if proc_rss > 0.0 { proc_rss } else { sys_mem };
        let oom_score = if pid > 0 { proc_oom } else { sys_oom };
        let oneshot = active && pid == 0;
        let mut entry = json!({
            "name": name,
            "active": active,
            "state": state,
            "pid": pid,
            "oneshot": oneshot,
            "rss_mb": rss_mb,
            "oom_score": oom_score,
            "banned_ips": if name == "fail2ban" { json!(b_ips) } else { json!([]) },
            "banned_count": if name == "fail2ban" { json!(b_cnt) } else { json!(0) },
        });
        if name == "systemd-timesyncd" {
            if let Some(obj) = entry.as_object_mut() {
                obj.insert("offset_us".to_string(), json!(offset_us));
            }
        }
        services.push(entry);
    }

    let is_running = |unit: &str| {
        map.get(unit)
            .map(|(st, _, _, _)| st == "activating" || st == "active")
            .unwrap_or(false)
    };
    let running_actions = json!({
        "anti_cn": is_running("anti-cn-guard.service"),
        "update_cf": is_running("update-cf-sub.service"),
        "watchdog": is_running("relay-watchdog.service"),
    });

    let res = (services, running_actions);
    if let Ok(mut g) = caches.services.lock() {
        *g = Some((Instant::now(), res.clone()));
    }
    res
}

fn tcp_probe_ms(host: &str, port: u16) -> (bool, f64) {
    let addr_str = format!("{}:{}", host, port);
    let Ok(mut addrs) = addr_str.to_socket_addrs() else {
        return (false, -1.0);
    };
    let Some(sa): Option<SocketAddr> = addrs.next() else {
        return (false, -1.0);
    };
    let t0 = Instant::now();
    match TcpStream::connect_timeout(&sa, Duration::from_millis(1200)) {
        Ok(_) => (true, (t0.elapsed().as_secs_f64() * 10_000.0).round() / 10.0),
        Err(_) => (false, -1.0),
    }
}

fn parse_proc_net_listening_port(content: &str, target_port: u16) -> bool {
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(_sl) = cols.next() else {
            continue;
        };
        let Some(local_addr) = cols.next() else {
            continue;
        };
        let Some(_rem_addr) = cols.next() else {
            continue;
        };
        let Some(state) = cols.next() else {
            continue;
        };
        if state != "07" {
            continue;
        }
        if let Some((_, port_hex)) = local_addr.rsplit_once(':') {
            if u16::from_str_radix(port_hex, 16).ok() == Some(target_port) {
                return true;
            }
        }
    }
    false
}

fn udp_port_listening(port: u16) -> bool {
    ["/proc/net/udp", "/proc/net/udp6"].iter().any(|p| {
        fs::read_to_string(p)
            .map(|txt| parse_proc_net_listening_port(&txt, port))
            .unwrap_or(false)
    })
}

fn parse_listen_port(listen_addr: &str) -> u16 {
    listen_addr
        .trim()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(19443)
}

fn probe_ports_cached(cfg: &ConsoleRuntimeConfig, relay_state: &Option<Value>, caches: &MetricsCaches) -> Vec<Value> {
    if let Ok(g) = caches.ports.lock() {
        if let Some((ts, ref v)) = *g {
            if ts.elapsed() < Duration::from_secs(5) {
                return v.clone();
            }
        }
    }
    let mut out = Vec::new();
    if cfg.relays_configured > 0 && !cfg.relay_floating_host.is_empty() {
        for (proto, host, port, label) in [
            ("TCP", "127.0.0.1", 443u16, "落地主控入口 · Reality"),
            ("TCP", "127.0.0.1", 10086u16, "落地 WS 引擎 · sing-box"),
        ] {
            let (ok, rtt_ms) = tcp_probe_ms(host, port);
            out.push(json!({"proto": proto, "port": port, "label": label, "ok": ok, "rtt_ms": rtt_ms}));
        }
        let active_relay = relay_state
            .as_ref()
            .and_then(|st| {
                let aid = st.get("active_relay")?.as_str()?;
                st.get("relays")?.get(aid)
            });
        let (t443_ok, t443_ms) = tcp_probe_ms(&cfg.relay_floating_host, 443);
        let (tdir_ok, tdir_ms) = tcp_probe_ms(&cfg.relay_floating_host, 10443);
        let quic_ok = active_relay.and_then(|r| r.get("quic_ok")).and_then(Value::as_bool).unwrap_or(false);
        let throttled = active_relay.and_then(|r| r.get("throttled")).and_then(Value::as_bool).unwrap_or(false);
        let quic_ms = active_relay
            .and_then(|r| r.get("quic_rtt_ms").or_else(|| r.get("rtt_ms")))
            .and_then(Value::as_f64)
            .unwrap_or(tdir_ms);
        out.push(json!({"proto": "TCP", "port": 443, "label": "专线主力中转 · TCP", "ok": t443_ok, "rtt_ms": t443_ms}));
        out.push(json!({"proto": "UDP", "port": 443, "label": "高速 QUIC 中转 · UDP", "ok": quic_ok && !throttled, "rtt_ms": if quic_ok && !throttled { quic_ms } else { -1.0 }, "note": if throttled { "限速熔断" } else { "" }}));
        out.push(json!({"proto": "TCP", "port": 10443, "label": "中转精品直出 · Reality", "ok": tdir_ok, "rtt_ms": tdir_ms}));
        out.push(json!({"proto": "UDP", "port": 10443, "label": "中转极速直出 · Hysteria2", "ok": quic_ok, "rtt_ms": if quic_ok { quic_ms } else { -1.0 }}));
    } else {
        // Solo mode: 2x3 local core protocol & engine matrix
        let (t443_ok, t443_ms) = tcp_probe_ms("127.0.0.1", 443);
        out.push(json!({"proto": "TCP", "port": 443, "label": "落地主控入口 · Reality", "ok": t443_ok, "rtt_ms": t443_ms}));

        let hy2_ok = udp_port_listening(443);
        out.push(json!({
            "proto": "UDP",
            "port": 443,
            "label": "落地极速直连 · Hysteria2",
            "ok": hy2_ok,
            "rtt_ms": -1.0,
            "badge": if hy2_ok { "监听中" } else { "" },
            "note": if hy2_ok { "" } else { "未监听" },
        }));

        let (ws_ok, ws_ms) = tcp_probe_ms("127.0.0.1", 10086);
        out.push(json!({"proto": "TCP", "port": 10086, "label": "落地 WS 引擎 · sing-box", "ok": ws_ok, "rtt_ms": ws_ms}));

        let https_port = if cfg.https_port == 0 { 9443 } else { cfg.https_port };
        let (ngx_ok, ngx_ms) = tcp_probe_ms("127.0.0.1", https_port);
        out.push(json!({"proto": "TCP", "port": https_port, "label": "回环 HTTPS · Nginx", "ok": ngx_ok, "rtt_ms": ngx_ms}));

        if cfg.monitored_services.iter().any(|s| s == "unbound") {
            let (dns_ok, dns_ms) = tcp_probe_ms("127.0.0.1", 5353);
            if dns_ok {
                out.push(json!({"proto": "TCP", "port": 5353, "label": "加密 DNS · Unbound DoT", "ok": true, "rtt_ms": dns_ms}));
            } else {
                let udp_ok = udp_port_listening(5353);
                out.push(json!({
                    "proto": "UDP",
                    "port": 5353,
                    "label": "加密 DNS · Unbound DoT",
                    "ok": udp_ok,
                    "rtt_ms": -1.0,
                    "badge": if udp_ok { "UDP 监听" } else { "" },
                    "note": if udp_ok { "" } else { "未监听" },
                }));
            }
            let (site_ok, site_ms) = tcp_probe_ms("127.0.0.1", 9080);
            out.push(json!({"proto": "TCP", "port": 9080, "label": "伪装与订阅源 · Nginx", "ok": site_ok, "rtt_ms": site_ms}));
        } else {
            let (site_ok, site_ms) = tcp_probe_ms("127.0.0.1", 9080);
            out.push(json!({"proto": "TCP", "port": 9080, "label": "伪装与订阅源 · Nginx", "ok": site_ok, "rtt_ms": site_ms}));
            let con_port = parse_listen_port(&cfg.listen_addr);
            let (con_ok, con_ms) = tcp_probe_ms("127.0.0.1", con_port);
            out.push(json!({"proto": "TCP", "port": con_port, "label": "本地管制台 · Console", "ok": con_ok, "rtt_ms": con_ms}));
        }
    }
    if let Ok(mut g) = caches.ports.lock() {
        *g = Some((Instant::now(), out.clone()));
    }
    out
}

pub fn parse_live_nodes(cfg: &ConsoleRuntimeConfig) -> Vec<Value> {
    let base = cfg.sub_dir.trim_end_matches('/');
    if base.is_empty() {
        return Vec::new();
    }
    let direct_path = format!("{base}/nodes.txt");
    let raw_b64 = match fs::read_to_string(&direct_path) {
        Ok(s) => s,
        Err(_) if !cfg.sub_token.is_empty() && !base.ends_with(&format!("/{}", cfg.sub_token)) => {
            let fallback = format!("{base}/{}/nodes.txt", cfg.sub_token);
            match fs::read_to_string(&fallback) {
                Ok(s) => s,
                Err(_) => return Vec::new(),
            }
        }
        Err(_) => return Vec::new(),
    };
    let trimmed = raw_b64.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let decoded = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        let cleaned: String = trimmed.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let Ok(bytes) = STANDARD
            .decode(cleaned.as_bytes())
            .or_else(|_| STANDARD_NO_PAD.decode(cleaned.as_bytes()))
        else {
            return Vec::new();
        };
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let mut nodes = Vec::new();
    for (idx_z, line) in decoded.lines().map(str::trim).filter(|l| !l.is_empty()).enumerate() {
        let name = match line.split_once('#') {
            Some((_, frag)) if !frag.is_empty() => urlencoding::decode(frag).map(|c| c.into_owned()).unwrap_or_else(|_| frag.to_string()),
            _ => format!("节点 {}", idx_z + 1),
        };
        let low = line.to_ascii_lowercase();
        let proto = if low.starts_with("hysteria2://") {
            "Hysteria2"
        } else if low.contains("security=reality") {
            "VLESS-Reality"
        } else if low.contains("type=ws") {
            "VLESS-WS"
        } else if let Some((scheme, _)) = line.split_once("://") {
            match scheme {
                "vless" => "VLESS",
                "vmess" => "VMess",
                "trojan" => "Trojan",
                "ss" => "Shadowsocks",
                _ => "OTHER",
            }
        } else {
            "OTHER"
        };
        let host = line
            .split_once('@')
            .map(|(_, r)| r)
            .unwrap_or("")
            .split(&[':', '?', '/'][..])
            .next()
            .unwrap_or("");
        let category = if (!cfg.relay_floating_host.is_empty() && host == cfg.relay_floating_host) || name.contains("中转") {
            let relay_sni = !cfg.relay_floating_host.is_empty()
                && low.contains(&format!("sni={}", cfg.relay_floating_host.to_ascii_lowercase()));
            if name.contains("直出") || relay_sni { "relay_direct" } else { "relay" }
        } else if name.contains("直出") {
            "relay_direct"
        } else if proto == "VLESS-WS" || name.contains("CF") || name.contains("优选") {
            "cf"
        } else {
            "landing_direct"
        };
        nodes.push(json!({
            "index": idx_z + 1,
            "name": name,
            "proto": proto,
            "category": category,
            "uri": line,
        }));
    }
    nodes
}

pub fn extract_relay_counters_from_state(relay_state: &Option<Value>) -> BTreeMap<String, (u64, u64)> {
    let mut map = BTreeMap::new();
    let Some(st) = relay_state else {
        return map;
    };
    if let Some(relays) = st.get("relays").and_then(|v| v.as_object()) {
        for (id, info) in relays {
            let rx = info.get("rx_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            let tx = info.get("tx_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            if rx > 0 || tx > 0 {
                map.insert(id.clone(), (rx, tx));
            }
        }
    }
    map
}

pub fn persist_tick(
    cfg: &ConsoleRuntimeConfig,
    ledger: &TrafficLedger,
    history: &TelemetryHistory,
    sampler: &LiveSampler,
) {
    let relay_state: Option<Value> = read_json_file(&cfg.state_path("relay-state.json"));
    let counters = extract_relay_counters_from_state(&relay_state);
    ledger.ingest_sample(&counters);

    let (rx_mbps, tx_mbps, rx_max, tx_max) = sampler.take_window_mbps();
    let mut pt = HistoryPoint {
        ts: now_unix(),
        landing_rx_mbps: rx_mbps,
        landing_tx_mbps: tx_mbps,
        landing_rx_max: rx_max,
        landing_tx_max: tx_max,
        ..Default::default()
    };

    if let Some(st) = &relay_state {
        if let Some(act) = st.get("active_relay").and_then(Value::as_str) {
            pt.active_relay = act.to_string();
        }
        if let Some(relays) = st.get("relays").and_then(|v| v.as_object()) {
            for (id, info) in relays {
                if let Some(bw) = info.get("bw_mbps").and_then(|v| v.as_f64()) {
                    pt.relays_bw.insert(id.clone(), bw);
                }
                if let Some(rtt) = info.get("rtt_ms").and_then(|v| v.as_f64()) {
                    if rtt >= 0.0 {
                        pt.relays_rtt.insert(id.clone(), rtt);
                    }
                }
            }
        }
        if let Some(isps) = st.get("cn_isp_rtt").and_then(|v| v.as_object()) {
            for (k, info) in isps {
                if let Some(rtt) = info.get("rtt_ms").or_else(|| info.get("ms")).and_then(|v| v.as_f64()) {
                    if rtt >= 0.0 {
                        pt.isp_rtt.insert(k.clone(), rtt);
                    }
                }
                if let Some(loss) = info.get("loss_pct").and_then(|v| v.as_f64()) {
                    pt.isp_loss.insert(k.clone(), loss);
                }
            }
        }
    }
    history.push_point(pt);
}

pub fn collect_overview(
    cfg: &ConsoleRuntimeConfig,
    ledger: &TrafficLedger,
    sampler: &LiveSampler,
    caches: &MetricsCaches,
    include_nodes: bool,
) -> Value {
    let relay_state: Option<Value> = read_json_file(&cfg.state_path("relay-state.json"));
    let cf_state: Option<Value> = read_json_file(&cfg.state_path("cf-preferred-state.json"));
    let anti_cn: Option<Value> = read_json_file(&cfg.state_path("anti-cn-state.json"));
    let ai_routes = load_learned_ai(cfg);
    let meta = build_meta(cfg, &anti_cn, &cf_state);
    let (services, running_actions) = inspect_services_cached(cfg, caches);
    let ports = probe_ports_cached(cfg, &relay_state, caches);
    let cert = probe_cert_cached(&cfg.cert_path, caches);
    let cf_telemetry = get_telemetry_summary(cfg);

    let mut payload = json!({
        "meta": meta,
        "host": read_host_metrics(sampler),
        "cert": cert,
        "services": services,
        "running_actions": running_actions,
        "ports": ports,
        "relay_state": relay_state,
        "cf_state": cf_state,
        "cf_telemetry": cf_telemetry,
        "anti_cn": anti_cn,
        "ai_routes": ai_routes,
        "traffic_ledger": ledger.snapshot(),
        "notify": get_notify_view(cfg),
    });

    if include_nodes {
        let updated_at = cf_state
            .as_ref()
            .and_then(|v| v.get("updated_at"))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string();
        let primary = json!([
            {
                "id": "cf",
                "title": "Clash / Mihomo 订阅（CF 加速防封）",
                "badge": "推荐",
                "url": payload["meta"]["sub_url_cf"],
                "clients": "Clash Verge Rev / Clash Party (Mihomo Party) / FlClash / Stash / OpenClash / CMFA",
            },
            {
                "id": "nodes_cf",
                "title": "通用 Base64 节点订阅（CF 加速）",
                "badge": "小火箭 / v2rayNG",
                "url": payload["meta"]["nodes_url_cf"],
                "clients": "Shadowrocket / v2rayNG / NekoBox / V2RayN",
            },
            {
                "id": "direct",
                "title": "Clash / Mihomo 订阅（落地源站直连）",
                "badge": "直连备用",
                "url": payload["meta"]["sub_url_direct"],
                "clients": "Clash Verge Rev / Clash Party (Mihomo Party) / Stash / OpenClash",
            },
            {
                "id": "nodes_direct",
                "title": "通用 Base64 节点订阅（落地源站直连）",
                "badge": "直连备用",
                "url": payload["meta"]["nodes_url_direct"],
                "clients": "Shadowrocket / v2rayNG / NekoBox / V2RayN",
            },
        ]);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "subscriptions".to_string(),
                json!({
                    "updated_at": updated_at,
                    "primary": primary,
                    "nodes": parse_live_nodes(cfg),
                }),
            );
        }
    }
    payload
}

pub fn generate_qr_svg(content: &str) -> Result<String, String> {
    let code = QrCode::new(content.as_bytes()).map_err(|e| e.to_string())?;
    let image = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#121821"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_timesync_offset_variants() {
        assert_eq!(parse_timesync_offset_us("       Offset: -1.256ms\n"), Some(-1256.0));
        assert_eq!(parse_timesync_offset_us("Offset: +42.5us"), Some(42.5));
        assert_eq!(parse_timesync_offset_us("Offset: 0.002 s"), Some(2000.0));
    }

    #[test]
    fn parses_proc_net_udp_listening_ports_v4_and_v6() {
        let udp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 232: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   988        0 1527805 2 ffff89f583d70fc0 0
 233: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 01 00000000:00000000 00:00000000 00000000   988        0 1527806 2 ffff89f583d70fc1 0
";
        assert!(parse_proc_net_listening_port(udp6, 443));
        assert!(!parse_proc_net_listening_port(udp6, 5353)); // state 01 != 07
        assert!(!parse_proc_net_listening_port(udp6, 8443));

        let udp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  12: 0100007F:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 12345 2 0 0
";
        assert!(parse_proc_net_listening_port(udp4, 5353));
        assert!(!parse_proc_net_listening_port(udp4, 443));
    }

    #[test]
    fn probe_ports_solo_returns_six_slots_with_or_without_unbound() {
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.relays_configured = 0;
        let caches = MetricsCaches::new();
        let ports_with_unbound = probe_ports_cached(&cfg, &None, &caches);
        assert_eq!(ports_with_unbound.len(), 6);
        assert_eq!(ports_with_unbound[0]["port"], 443);
        assert_eq!(ports_with_unbound[0]["proto"], "TCP");
        assert_eq!(ports_with_unbound[1]["port"], 443);
        assert_eq!(ports_with_unbound[1]["proto"], "UDP");
        assert_eq!(ports_with_unbound[4]["port"], 5353);
        assert_eq!(ports_with_unbound[5]["port"], 9080);

        cfg.monitored_services.retain(|s| s != "unbound");
        cfg.listen_addr = "127.0.0.1:19444".to_string();
        let caches2 = MetricsCaches::new();
        let ports_no_unbound = probe_ports_cached(&cfg, &None, &caches2);
        assert_eq!(ports_no_unbound.len(), 6);
        assert_eq!(ports_no_unbound[4]["port"], 9080);
        assert_eq!(ports_no_unbound[5]["port"], 19444);
        assert_eq!(parse_listen_port("127.0.0.1:19444"), 19444);
        assert_eq!(parse_listen_port("invalid"), 19443);
    }

    #[test]
    fn formats_uptime_human() {
        assert_eq!(format_uptime(300), "5分");
        assert_eq!(format_uptime(90060), "1天 1小时 1分");
    }

    #[test]
    fn parses_live_nodes_with_direct_and_parent_sub_dir() {
        let root = std::env::temp_dir().join(format!("kuroshio-nodes-test-{}", std::process::id()));
        let parent_dir = root.join("sub");
        let tok_dir = parent_dir.join("tok123");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&tok_dir).unwrap();

        let lines = [
            format!(
                "vless://sample-id@relay.example.com:443?security=reality&sni=node.example.com&type=tcp#{}",
                urlencoding::encode("落地·中转GIA主力")
            ),
            "hysteria2://sample-auth@relay.example.com:10443?sni=relay.example.com&alpn=h3#Relay-Exit".to_string(),
            format!(
                "vless://sample-id@edge.example.com:443?security=tls&type=ws&sni=edge.example.com#{}",
                urlencoding::encode("落地·CF优选1")
            ),
            format!(
                "vless://sample-id@node.example.com:443?security=reality&sni=node.example.com&type=tcp#{}",
                urlencoding::encode("落地·Reality直连")
            ),
        ];
        let payload = STANDARD.encode(format!("{}\n", lines.join("\n")).as_bytes());
        fs::write(tok_dir.join("nodes.txt"), payload).unwrap();

        let assert_nodes = |nodes: Vec<Value>| {
            assert_eq!(nodes.len(), 4);
            assert_eq!(nodes[0]["name"], "落地·中转GIA主力");
            assert_eq!(nodes[0]["proto"], "VLESS-Reality");
            assert_eq!(nodes[0]["category"], "relay");
            assert_eq!(nodes[1]["name"], "Relay-Exit");
            assert_eq!(nodes[1]["proto"], "Hysteria2");
            assert_eq!(nodes[1]["category"], "relay_direct");
            assert_eq!(nodes[2]["name"], "落地·CF优选1");
            assert_eq!(nodes[2]["proto"], "VLESS-WS");
            assert_eq!(nodes[2]["category"], "cf");
            assert_eq!(nodes[3]["name"], "落地·Reality直连");
            assert_eq!(nodes[3]["proto"], "VLESS-Reality");
            assert_eq!(nodes[3]["category"], "landing_direct");
        };

        // Case 1: rendered runtime config where sub_dir already includes /<sub_token>
        let mut cfg_direct = ConsoleRuntimeConfig::default();
        cfg_direct.relay_floating_host = "relay.example.com".to_string();
        cfg_direct.sub_token = "tok123".to_string();
        cfg_direct.sub_dir = tok_dir.to_string_lossy().into_owned();
        assert_nodes(parse_live_nodes(&cfg_direct));

        // Case 2: parent sub_dir where /<sub_token> must be appended as fallback
        let mut cfg_parent = cfg_direct.clone();
        cfg_parent.sub_dir = parent_dir.to_string_lossy().into_owned();
        assert_nodes(parse_live_nodes(&cfg_parent));

        let _ = fs::remove_dir_all(&root);
    }
}
