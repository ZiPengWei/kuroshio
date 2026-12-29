use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::{decode_chunked_body, expand_home, find_header_end};

const MIN_RATE_SAMPLE_SECS: f64 = 0.25;
const MAX_RATE_SAMPLE_SECS: f64 = 15.0;

#[derive(Clone, Debug, PartialEq, Eq)]
struct TrafficRateSampler {
    last_at: Instant,
    last_up: u64,
    last_down: u64,
    last_up_rate: u64,
    last_down_rate: u64,
}

static TRAFFIC_SAMPLER: OnceLock<Mutex<Option<TrafficRateSampler>>> = OnceLock::new();

fn sampler_cell() -> &'static Mutex<Option<TrafficRateSampler>> {
    TRAFFIC_SAMPLER.get_or_init(|| Mutex::new(None))
}

fn compute_traffic_rates(
    prev: Option<&TrafficRateSampler>,
    now: Instant,
    upload_total: u64,
    download_total: u64,
) -> (TrafficRateSampler, u64, u64) {
    let Some(p) = prev else {
        let base = TrafficRateSampler {
            last_at: now,
            last_up: upload_total,
            last_down: download_total,
            last_up_rate: 0,
            last_down_rate: 0,
        };
        return (base, 0, 0);
    };

    if now < p.last_at {
        return (p.clone(), p.last_up_rate, p.last_down_rate);
    }

    let dt = now.duration_since(p.last_at).as_secs_f64();
    if dt < MIN_RATE_SAMPLE_SECS {
        return (p.clone(), p.last_up_rate, p.last_down_rate);
    }
    if dt > MAX_RATE_SAMPLE_SECS {
        let reset = TrafficRateSampler {
            last_at: now,
            last_up: upload_total,
            last_down: download_total,
            last_up_rate: 0,
            last_down_rate: 0,
        };
        return (reset, 0, 0);
    }

    let up_rate = if upload_total >= p.last_up {
        ((upload_total - p.last_up) as f64 / dt).round() as u64
    } else {
        0
    };
    let down_rate = if download_total >= p.last_down {
        ((download_total - p.last_down) as f64 / dt).round() as u64
    } else {
        0
    };

    let next = TrafficRateSampler {
        last_at: now,
        last_up: upload_total,
        last_down: download_total,
        last_up_rate: up_rate,
        last_down_rate: down_rate,
    };
    (next, up_rate, down_rate)
}

fn update_global_traffic_rates(upload_total: u64, download_total: u64) -> (u64, u64) {
    let mut guard = sampler_cell().lock();
    let (next, up_rate, down_rate) =
        compute_traffic_rates(guard.as_ref(), Instant::now(), upload_total, download_total);
    *guard = Some(next);
    (up_rate, down_rate)
}

fn reset_global_traffic_sampler() {
    *sampler_cell().lock() = None;
}

pub fn find_mihomo_socket() -> Option<PathBuf> {
    let uid = unsafe { libc::getuid() };
    let primary = PathBuf::from(format!(
        "/var/run/clash-verge-service/users/{}/verge-mihomo.sock",
        uid
    ));
    if primary.exists() {
        return Some(primary);
    }
    let tmp_sock = std::env::temp_dir().join("verge-mihomo.sock");
    if tmp_sock.exists() {
        return Some(tmp_sock);
    }
    let users_dir = Path::new("/var/run/clash-verge-service/users");
    if let Ok(rd) = fs::read_dir(users_dir) {
        let mut entries: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path().join("verge-mihomo.sock"))
            .filter(|p| p.exists())
            .collect();
        entries.sort();
        if let Some(first) = entries.into_iter().next() {
            return Some(first);
        }
    }
    let vf = Path::new("/var/folders");
    if let Ok(rd1) = fs::read_dir(vf) {
        for e1 in rd1.flatten() {
            if let Ok(rd2) = fs::read_dir(e1.path()) {
                for e2 in rd2.flatten() {
                    let cand = e2.path().join("T").join("verge-mihomo.sock");
                    if cand.exists() {
                        return Some(cand);
                    }
                }
            }
        }
    }
    None
}

pub async fn mihomo_request(
    method: &str,
    path: &str,
    payload: Option<&Value>,
    timeout_sec: f64,
) -> (u16, String) {
    let Some(sock_path) = find_mihomo_socket() else {
        return (0, String::new());
    };
    let dur = Duration::from_secs_f64(timeout_sec.max(0.5));
    match tokio::time::timeout(dur, mihomo_request_inner(&sock_path, method, path, payload)).await {
        Ok(Ok(res)) => res,
        _ => (0, String::new()),
    }
}

async fn mihomo_request_inner(
    sock_path: &Path,
    method: &str,
    path: &str,
    payload: Option<&Value>,
) -> std::io::Result<(u16, String)> {
    let mut stream = UnixStream::connect(sock_path).await?;
    let body_bytes = payload.map(|v| serde_json::to_vec(v).unwrap_or_default());

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n",
        method, path
    );
    if let Some(ref b) = body_bytes {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    if let Some(ref b) = body_bytes {
        stream.write_all(b).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    stream.read_to_end(&mut raw).await?;
    if raw.is_empty() {
        return Ok((0, String::new()));
    }

    let Some(sep) = find_header_end(&raw) else {
        return Ok((0, String::new()));
    };
    let head_slice = &raw[..sep + 4];
    let body_slice = &raw[sep + 4..];

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let _ = resp.parse(head_slice);
    let status = resp.code.unwrap_or(0);

    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            let v = std::str::from_utf8(h.value).unwrap_or("").to_ascii_lowercase();
            if v.contains("chunked") {
                is_chunked = true;
            }
        } else if h.name.eq_ignore_ascii_case("content-length") {
            if let Ok(n) = std::str::from_utf8(h.value).unwrap_or("").trim().parse::<usize>() {
                content_len = Some(n);
            }
        }
    }

    let decoded = if is_chunked {
        decode_chunked_body(body_slice)
    } else if let Some(n) = content_len {
        body_slice[..n.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };

    Ok((status, String::from_utf8_lossy(&decoded).into_owned()))
}

fn resolve_leaf_and_delay(
    proxies: &serde_json::Map<String, Value>,
    start: &str,
) -> (String, String, Option<i64>) {
    let mut cur = start.to_string();
    let first_now = proxies
        .get(start)
        .and_then(|v| v.get("now"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    for _ in 0..8 {
        let Some(node) = proxies.get(&cur) else {
            break;
        };
        if let Some(next) = node.get("now").and_then(|v| v.as_str()) {
            if !next.is_empty() && next != cur {
                cur = next.to_string();
                continue;
            }
        }
        break;
    }

    let delay_ms = proxies
        .get(&cur)
        .and_then(|v| v.get("history"))
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.last())
        .and_then(|h| h.get("delay"))
        .and_then(|d| d.as_i64())
        .filter(|&d| d > 0);

    (first_now, cur, delay_ms)
}

fn parse_valid_port_value(v: &Value) -> Option<u16> {
    v.as_u64()
        .filter(|&p| (1..=65535).contains(&p))
        .map(|p| p as u16)
}

/// 从 Mihomo `GET /configs` JSON 提取支持 HTTP CONNECT 的代理端口（优先 `mixed-port`，回退 `port`，严禁使用 `socks-port`）。
pub fn parse_mihomo_proxy_port_from_configs_json(body: &str) -> Option<u16> {
    let val: Value = serde_json::from_str(body).ok()?;
    val.get("mixed-port")
        .and_then(parse_valid_port_value)
        .or_else(|| val.get("port").and_then(parse_valid_port_value))
}

pub async fn query_live_proxy_port() -> Option<u16> {
    let (status, body) = mihomo_request("GET", "/configs", None, 0.8).await;
    if status != 200 {
        return None;
    }
    parse_mihomo_proxy_port_from_configs_json(&body)
}

/// 解析 Clash/Mihomo/Verge 配置文件中的顶层代理端口（忽略缩进字段、注释与 `socks-port`）。
pub fn parse_yaml_proxy_ports(text: &str) -> Vec<u16> {
    let mut mixed_port: Option<u16> = None;
    let mut verge_mixed_port: Option<u16> = None;
    let mut http_port: Option<u16> = None;

    for raw_line in text.lines() {
        // 仅接受列首顶层键，避免误采缩进在 proxies/listeners 下的 `port: 443`
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            continue;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = raw_line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        if !matches!(k, "mixed-port" | "verge_mixed_port" | "port") {
            continue;
        }
        let val_raw = rest.split('#').next().unwrap_or("").trim();
        let val_clean = val_raw.trim_matches(|c| c == '"' || c == '\'').trim();
        let Ok(p) = val_clean.parse::<u16>() else {
            continue;
        };
        if p == 0 {
            continue;
        }
        match k {
            "mixed-port" if mixed_port.is_none() => mixed_port = Some(p),
            "verge_mixed_port" if verge_mixed_port.is_none() => verge_mixed_port = Some(p),
            "port" if http_port.is_none() => http_port = Some(p),
            _ => {}
        }
    }

    let mut out = Vec::new();
    for cand in [mixed_port, verge_mixed_port, http_port].into_iter().flatten() {
        if !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

pub fn read_clash_configured_ports() -> Vec<u16> {
    let candidates = [
        "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
        "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/verge.yaml",
        "~/.config/mihomo/config.yaml",
    ];
    let mut ports = Vec::new();
    for raw in candidates {
        let path = expand_home(raw);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for p in parse_yaml_proxy_ports(&text) {
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    ports
}

pub async fn query_overview() -> Value {
    let (cfg_res, proxy_res, conn_res) = tokio::join!(
        mihomo_request("GET", "/configs", None, 1.5),
        mihomo_request("GET", "/proxies", None, 1.5),
        mihomo_request("GET", "/connections", None, 1.5),
    );

    if cfg_res.0 != 200 {
        reset_global_traffic_sampler();
        return json!({
            "online": false,
            "tun_enable": false,
            "mixed_port": 0,
            "active_connections": 0,
            "ai_active_connections": 0,
            "tun_active_connections": 0,
            "upload_total": 0u64,
            "download_total": 0u64,
            "upload_rate_bps": 0u64,
            "download_rate_bps": 0u64,
            "groups": []
        });
    }

    let cfg_val: Value = serde_json::from_str(&cfg_res.1).unwrap_or(Value::Null);
    let mode = cfg_val
        .get("mode")
        .and_then(|m| m.as_str())
        .unwrap_or("rule")
        .to_ascii_lowercase();
    let tun_enable = cfg_val
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let mixed_port = cfg_val
        .get("mixed-port")
        .and_then(parse_valid_port_value)
        .or_else(|| cfg_val.get("port").and_then(parse_valid_port_value))
        .unwrap_or(0) as u64;

    let (
        active_connections,
        ai_active_connections,
        tun_active_connections,
        upload_total,
        download_total,
        upload_rate_bps,
        download_rate_bps,
    ) = if conn_res.0 == 200 {
        serde_json::from_str::<Value>(&conn_res.1)
            .ok()
            .map(|v| {
                let up_total = v.get("uploadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
                let down_total = v.get("downloadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
                let (up_rate, down_rate) = update_global_traffic_rates(up_total, down_total);
                let (total_cnt, ai_cnt, tun_cnt) = v
                    .get("connections")
                    .and_then(|c| c.as_array())
                    .map(|arr| {
                        let ai_cnt = arr
                            .iter()
                            .filter(|item| {
                                item.get("chains")
                                    .and_then(|ch| ch.as_array())
                                    .map(|chains| {
                                        chains.iter().filter_map(|s| s.as_str()).any(|s| {
                                            let low = s.to_ascii_lowercase();
                                            s.contains("AI 服务")
                                                || s.contains("AI 零丢包")
                                                || s.starts_with("🤖 AI")
                                                || s.starts_with("🛡️ AI")
                                                || low.contains("openai")
                                                || low.contains("claude")
                                                || low.contains("gemini")
                                        })
                                    })
                                    .unwrap_or(false)
                            })
                            .count();
                        let tun_cnt = arr
                            .iter()
                            .filter(|item| {
                                item.get("metadata")
                                    .and_then(|m| m.get("type"))
                                    .and_then(|t| t.as_str())
                                    == Some("Tun")
                            })
                            .count();
                        (arr.len(), ai_cnt, tun_cnt)
                    })
                    .unwrap_or((0, 0, 0));
                (
                    total_cnt,
                    ai_cnt,
                    tun_cnt,
                    up_total,
                    down_total,
                    up_rate,
                    down_rate,
                )
            })
            .unwrap_or((0, 0, 0, 0, 0, 0, 0))
    } else {
        (0, 0, 0, 0, 0, 0, 0)
    };

    let groups_out = if proxy_res.0 == 200 {
        serde_json::from_str::<Value>(&proxy_res.1)
            .ok()
            .and_then(|pv| {
                pv.get("proxies")
                    .and_then(|p| p.as_object())
                    .map(select_overview_groups)
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    json!({
        "online": true,
        "mode": mode,
        "tun_enable": tun_enable,
        "mixed_port": mixed_port,
        "active_connections": active_connections,
        "ai_active_connections": ai_active_connections,
        "tun_active_connections": tun_active_connections,
        "upload_total": upload_total,
        "download_total": download_total,
        "upload_rate_bps": upload_rate_bps,
        "download_rate_bps": download_rate_bps,
        "groups": groups_out,
    })
}

pub fn select_overview_groups(pmap: &serde_json::Map<String, Value>) -> Vec<Value> {
    let preferred = [
        "🤖 AI 服务",
        "⚡ 自动最优",
        "⚡ 实时远程直出",
        "📺 视频与大流量分流",
        "📈 量化行情高速容灾",
    ];
    let mut out = Vec::new();
    for g in preferred {
        if pmap.contains_key(g) {
            let (now, leaf, delay_ms) = resolve_leaf_and_delay(pmap, g);
            out.push(json!({
                "name": g,
                "now": now,
                "leaf": leaf,
                "delay_ms": delay_ms,
            }));
        }
    }
    if !out.is_empty() {
        return out;
    }
    // 外部第三方订阅：自动按类型选取最多 4 个顶层非隐藏 Selector / URLTest / Fallback 策略组
    for (name, info) in pmap {
        if matches!(
            name.as_str(),
            "GLOBAL" | "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS"
        ) {
            continue;
        }
        if info.get("hidden").and_then(|b| b.as_bool()) == Some(true) {
            continue;
        }
        let ty = info.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if matches!(ty, "Selector" | "URLTest" | "Fallback") {
            let (now, leaf, delay_ms) = resolve_leaf_and_delay(pmap, name);
            out.push(json!({
                "name": name,
                "now": now,
                "leaf": leaf,
                "delay_ms": delay_ms,
            }));
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_overview_groups_supports_kuroshio_and_external_profiles() {
        let mut kuroshio = serde_json::Map::new();
        kuroshio.insert(
            "🤖 AI 服务".to_string(),
            json!({"type": "Selector", "now": "NodeJP"}),
        );
        kuroshio.insert(
            "⚡ 实时远程直出".to_string(),
            json!({"type": "Fallback", "hidden": true, "now": "NodeHK"}),
        );
        kuroshio.insert(
            "NodeJP".to_string(),
            json!({"type": "Vless", "history": [{"delay": 75}]}),
        );
        kuroshio.insert(
            "NodeHK".to_string(),
            json!({"type": "Vless", "history": [{"delay": 25}]}),
        );
        let res = select_overview_groups(&kuroshio);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0]["name"], "🤖 AI 服务");
        assert_eq!(res[0]["delay_ms"], 75);
        assert_eq!(res[1]["name"], "⚡ 实时远程直出");
        assert_eq!(res[1]["delay_ms"], 25);

        let mut external = serde_json::Map::new();
        external.insert("GLOBAL".to_string(), json!({"type": "Selector", "now": "Proxy"}));
        external.insert(
            "HiddenGrp".to_string(),
            json!({"type": "URLTest", "hidden": true, "now": "Leaf1"}),
        );
        external.insert(
            "MainProxy".to_string(),
            json!({"type": "Selector", "now": "Leaf1"}),
        );
        external.insert(
            "OpenAI".to_string(),
            json!({"type": "Selector", "now": "Leaf1"}),
        );
        external.insert(
            "Leaf1".to_string(),
            json!({"type": "Shadowsocks", "history": [{"delay": 60}]}),
        );
        let ext_res = select_overview_groups(&external);
        let names: Vec<&str> = ext_res
            .iter()
            .filter_map(|v| v.get("name").and_then(|s| s.as_str()))
            .collect();
        assert_eq!(names, vec!["MainProxy", "OpenAI"]);
    }

    #[test]
    fn compute_traffic_rates_covers_initial_normal_burst_stale_and_rollback() {
        let t0 = Instant::now();

        // 首次采样：返回 (0, 0) 并建立基线
        let (s1, up1, down1) = compute_traffic_rates(None, t0, 1_000, 2_000);
        assert_eq!((up1, down1), (0, 0));
        assert_eq!(s1.last_up, 1_000);
        assert_eq!(s1.last_down, 2_000);
        assert_eq!(s1.last_up_rate, 0);
        assert_eq!(s1.last_down_rate, 0);

        // 正常增量（间隔 2.0s）：按差值除以 dt 计算
        let t1 = t0 + Duration::from_secs(2);
        let (s2, up2, down2) = compute_traffic_rates(Some(&s1), t1, 5_000, 12_000);
        assert_eq!((up2, down2), (2_000, 5_000));
        assert_eq!(s2.last_at, t1);
        assert_eq!(s2.last_up, 5_000);
        assert_eq!(s2.last_down, 12_000);

        // 短突发（间隔 0.1s < 0.25s）：复用上次速率且不覆盖基线
        let t_burst = t1 + Duration::from_millis(100);
        let (s_burst, up_b, down_b) = compute_traffic_rates(Some(&s2), t_burst, 9_000, 30_000);
        assert_eq!((up_b, down_b), (2_000, 5_000));
        assert_eq!(s_burst, s2);

        // 陈旧窗口（间隔 20.0s > 15.0s）：重置基线并返回 (0, 0)
        let t_stale = t1 + Duration::from_secs(20);
        let (s_stale, up_s, down_s) = compute_traffic_rates(Some(&s2), t_stale, 25_000, 52_000);
        assert_eq!((up_s, down_s), (0, 0));
        assert_eq!(s_stale.last_at, t_stale);
        assert_eq!(s_stale.last_up, 25_000);
        assert_eq!(s_stale.last_down, 52_000);

        // 计数器回退清零（Mihomo 重启）：安全归 0 不下溢并更新基线
        let t_rb = t_stale + Duration::from_secs(2);
        let (s_rb, up_rb, down_rb) = compute_traffic_rates(Some(&s_stale), t_rb, 400, 800);
        assert_eq!((up_rb, down_rb), (0, 0));
        assert_eq!(s_rb.last_at, t_rb);
        assert_eq!(s_rb.last_up, 400);
        assert_eq!(s_rb.last_down, 800);
    }

    #[test]
    fn parse_mihomo_configs_and_yaml_proxy_ports() {
        assert_eq!(
            parse_mihomo_proxy_port_from_configs_json(
                r#"{"mixed-port": 17897, "port": 17899, "socks-port": 17891}"#
            ),
            Some(17897)
        );
        assert_eq!(
            parse_mihomo_proxy_port_from_configs_json(
                r#"{"mixed-port": 0, "port": 17890, "socks-port": 17891}"#
            ),
            Some(17890)
        );
        assert_eq!(
            parse_mihomo_proxy_port_from_configs_json(r#"{"mixed-port": 0, "socks-port": 10808}"#),
            None
        );
        assert_eq!(
            parse_mihomo_proxy_port_from_configs_json(r#"{"mixed-port": 70000}"#),
            None
        );
        assert_eq!(parse_mihomo_proxy_port_from_configs_json("not-json"), None);

        let yaml = r#"
# mixed-port: 9999
mixed-port: '17897' # custom mixed port
socks-port: 17891
proxies:
  - name: node1
    port: 443
verge_mixed_port: 17898
port: 17899
"#;
        assert_eq!(parse_yaml_proxy_ports(yaml), vec![17897, 17898, 17899]);
        let only_socks = "socks-port: 10808\n  port: 443\n";
        assert!(parse_yaml_proxy_ports(only_socks).is_empty());
    }
}
