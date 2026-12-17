use crate::ai_routes::load_learned_ai;
use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::read_json_file;
use crate::notify::get_notify_view;
use crate::telemetry_history::{HistoryPoint, TelemetryHistory};
use crate::time_util::{format_ts_cst, now_unix};
use crate::traffic_ledger::{read_local_nic_bytes, TrafficLedger};
use qrcode::render::svg;
use qrcode::QrCode;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct HostRateTracker {
    last: Mutex<(u64, u64, Instant)>,
}

impl HostRateTracker {
    pub fn new() -> Self {
        let (rx, tx) = read_local_nic_bytes();
        Self {
            last: Mutex::new((rx, tx, Instant::now())),
        }
    }

    pub fn sample_mbps(&self) -> (f64, f64) {
        let (rx, tx) = read_local_nic_bytes();
        let mut g = self.last.lock().unwrap();
        let dt = g.2.elapsed().as_secs_f64();
        if dt < 0.5 || (g.0 == 0 && g.1 == 0) {
            *g = (rx, tx, Instant::now());
            return (0.0, 0.0);
        }
        let rx_mbps = if rx >= g.0 {
            ((rx - g.0) as f64 * 8.0) / (dt * 1_000_000.0)
        } else {
            0.0
        };
        let tx_mbps = if tx >= g.1 {
            ((tx - g.1) as f64 * 8.0) / (dt * 1_000_000.0)
        } else {
            0.0
        };
        *g = (rx, tx, Instant::now());
        (
            (rx_mbps * 100.0).round() / 100.0,
            (tx_mbps * 100.0).round() / 100.0,
        )
    }
}

pub fn resolve_region_badge(
    cfg: &ConsoleRuntimeConfig,
    anti_cn: &Option<Value>,
    cf_state: &Option<Value>,
) -> String {
    let raw = cfg.region_badge.trim();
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

pub fn build_meta(
    cfg: &ConsoleRuntimeConfig,
    anti_cn: &Option<Value>,
    cf_state: &Option<Value>,
) -> Value {
    let sub_cf = format!("https://{}/sub/{}/clash.yaml", cfg.edge_host, cfg.sub_token);
    let sub_direct = format!("https://{}/sub/{}/clash.yaml", cfg.landing_host, cfg.sub_token);
    let nodes_cf = format!("https://{}/sub/{}/nodes.txt", cfg.edge_host, cfg.sub_token);
    let nodes_direct = format!("https://{}/sub/{}/nodes.txt", cfg.landing_host, cfg.sub_token);
    json!({
        "brand_name": cfg.brand_name,
        "brand_emblem": cfg.brand_emblem,
        "sub_profile_name": cfg.sub_profile_name,
        "region_badge": resolve_region_badge(cfg, anti_cn, cf_state),
        "base_domain": cfg.base_domain,
        "landing_host": cfg.landing_host,
        "edge_host": cfg.edge_host,
        "ipv6_host": cfg.ipv6_host,
        "relay_floating_host": cfg.relay_floating_host,
        "relays_configured": cfg.relays_configured,
        "sub_url_cf": sub_cf,
        "sub_url_direct": sub_direct,
        "nodes_url_cf": nodes_cf,
        "nodes_url_direct": nodes_direct,
    })
}

fn read_host_metrics(rx_mbps: f64, tx_mbps: f64) -> Value {
    let hostname = fs::read_to_string("/etc/hostname")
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
    let mem_used_mb = mem_total_kb.saturating_sub(mem_avail_kb) / 1024;
    let mem_total_mb = mem_total_kb / 1024;

    let kernel = Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "-".to_string());

    json!({
        "hostname": hostname,
        "kernel": kernel,
        "uptime_sec": uptime_sec,
        "load_1m": load_1m,
        "load_5m": load_5m,
        "load_15m": load_15m,
        "mem_used_mb": mem_used_mb,
        "mem_total_mb": mem_total_mb,
        "landing_rx_mbps": rx_mbps,
        "landing_tx_mbps": tx_mbps,
        "server_time_cst": format_ts_cst(now_unix()),
    })
}

fn probe_cert(cert_path: &str) -> Value {
    let out = Command::new("openssl")
        .args(["x509", "-in", cert_path, "-noout", "-enddate", "-subject"])
        .output();
    let Ok(out) = out else {
        return json!({"ok": false, "days_left": -1, "not_after": "-"});
    };
    if !out.status.success() {
        return json!({"ok": false, "days_left": -1, "not_after": "-"});
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    let mut not_after = "-".to_string();
    for line in txt.lines() {
        if let Some(v) = line.strip_prefix("notAfter=") {
            not_after = v.trim().to_string();
        }
    }
    // Check 30-day window via openssl -checkend
    let ok_30d = Command::new("openssl")
        .args(["x509", "-in", cert_path, "-noout", "-checkend", "2592000"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    json!({
        "ok": true,
        "healthy_30d": ok_30d,
        "not_after": not_after,
    })
}

fn inspect_service(name: &str) -> Value {
    let out = Command::new("systemctl")
        .args([
            "show",
            name,
            "-p",
            "ActiveState",
            "-p",
            "MainPID",
            "-p",
            "MemoryCurrent",
            "-p",
            "OOMScoreAdjust",
        ])
        .output();
    let mut active = false;
    let mut state = "unknown".to_string();
    let mut pid = 0u64;
    let mut rss_mb = 0.0f64;
    let mut oom = 0i32;

    if let Ok(o) = out {
        if o.status.success() {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                if let Some(v) = line.strip_prefix("ActiveState=") {
                    state = v.trim().to_string();
                    active = state == "active";
                } else if let Some(v) = line.strip_prefix("MainPID=") {
                    pid = v.trim().parse().unwrap_or(0);
                } else if let Some(v) = line.strip_prefix("MemoryCurrent=") {
                    if let Ok(bytes) = v.trim().parse::<u64>() {
                        if bytes < (1u64 << 50) {
                            rss_mb = ((bytes as f64 / 1_048_576.0) * 10.0).round() / 10.0;
                        }
                    }
                } else if let Some(v) = line.strip_prefix("OOMScoreAdjust=") {
                    oom = v.trim().parse().unwrap_or(0);
                }
            }
        }
    }

    let mut banned_ips: Vec<String> = Vec::new();
    if name == "fail2ban" && active {
        if let Ok(o) = Command::new("fail2ban-client").args(["status", "sshd"]).output() {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                if let Some((_, list)) = line.split_once("Banned IP list:") {
                    banned_ips = list.split_whitespace().map(|s| s.to_string()).collect();
                }
            }
        }
    }

    json!({
        "name": name,
        "active": active,
        "state": state,
        "pid": pid,
        "rss_mb": rss_mb,
        "oom_score": oom,
        "banned_ips": banned_ips,
    })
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
        Ok(_) => (true, (t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0),
        Err(_) => (false, -1.0),
    }
}

fn probe_ports(cfg: &ConsoleRuntimeConfig) -> Vec<Value> {
    let mut specs: Vec<(&str, &str, u16, &str)> = vec![
        ("TCP", "127.0.0.1", 443, "落地主控入口 (Reality)"),
        ("TCP", "127.0.0.1", 10086, "落地 WS 引擎 (sing-box)"),
    ];
    if cfg.relays_configured > 0 && !cfg.relay_floating_host.is_empty() {
        specs.push(("TCP", &cfg.relay_floating_host, 443, "浮动中转主力 (TCP->落地)"));
        specs.push(("TCP", &cfg.relay_floating_host, 10443, "中转精品直出 (Reality)"));
    }
    specs
        .into_iter()
        .map(|(proto, host, port, label)| {
            let (ok, rtt_ms) = tcp_probe_ms(host, port);
            json!({
                "proto": proto,
                "port": port,
                "label": label,
                "ok": ok,
                "rtt_ms": rtt_ms,
            })
        })
        .collect()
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

pub fn sample_tick(
    cfg: &ConsoleRuntimeConfig,
    ledger: &TrafficLedger,
    history: &TelemetryHistory,
    rates: &HostRateTracker,
) {
    let relay_state: Option<Value> = read_json_file(&cfg.state_path("relay-state.json"));
    let counters = extract_relay_counters_from_state(&relay_state);
    ledger.ingest_sample(&counters);

    let (rx_mbps, tx_mbps) = rates.sample_mbps();
    let mut pt = HistoryPoint {
        ts: now_unix(),
        landing_rx_mbps: rx_mbps,
        landing_tx_mbps: tx_mbps,
        ..Default::default()
    };

    if let Some(st) = &relay_state {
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
                if let Some(rtt) = info.get("rtt_ms").and_then(|v| v.as_f64()) {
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
    rates: &HostRateTracker,
) -> Value {
    let relay_state: Option<Value> = read_json_file(&cfg.state_path("relay-state.json"));
    let cf_state: Option<Value> = read_json_file(&cfg.state_path("cf-preferred-state.json"));
    let anti_cn: Option<Value> = read_json_file(&cfg.state_path("anti-cn-state.json"));
    let ai_routes = load_learned_ai(cfg);
    let (rx_mbps, tx_mbps) = rates.sample_mbps();
    let services: Vec<Value> = cfg
        .monitored_services
        .iter()
        .map(|s| inspect_service(s))
        .collect();

    json!({
        "meta": build_meta(cfg, &anti_cn, &cf_state),
        "host": read_host_metrics(rx_mbps, tx_mbps),
        "cert": probe_cert(&cfg.cert_path),
        "services": services,
        "ports": probe_ports(cfg),
        "relay_state": relay_state,
        "cf_state": cf_state,
        "anti_cn": anti_cn,
        "ai_routes": ai_routes,
        "traffic_ledger": ledger.snapshot(),
        "notify": get_notify_view(cfg),
    })
}

pub fn generate_qr_svg(content: &str) -> Result<String, String> {
    let code = QrCode::new(content.as_bytes()).map_err(|e| e.to_string())?;
    let image = code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#18181b"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}
