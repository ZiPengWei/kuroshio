use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::{decode_chunked_body, find_header_end};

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

pub async fn query_overview() -> Value {
    let (cfg_res, proxy_res, conn_res) = tokio::join!(
        mihomo_request("GET", "/configs", None, 1.5),
        mihomo_request("GET", "/proxies", None, 1.5),
        mihomo_request("GET", "/connections", None, 1.5),
    );

    if cfg_res.0 != 200 {
        return json!({
            "online": false,
            "tun_enable": false,
            "mixed_port": 0,
            "active_connections": 0,
            "ai_active_connections": 0,
            "tun_active_connections": 0,
            "groups": []
        });
    }

    let cfg_val: Value = serde_json::from_str(&cfg_res.1).unwrap_or(Value::Null);
    let tun_enable = cfg_val
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let mixed_port = cfg_val
        .get("mixed-port")
        .and_then(|p| p.as_u64())
        .unwrap_or(0);

    let (active_connections, ai_active_connections, tun_active_connections) = if conn_res.0 == 200 {
        serde_json::from_str::<Value>(&conn_res.1)
            .ok()
            .and_then(|v| {
                v.get("connections").and_then(|c| c.as_array()).map(|arr| {
                    let ai_cnt = arr
                        .iter()
                        .filter(|item| {
                            item.get("chains")
                                .and_then(|ch| ch.as_array())
                                .map(|chains| {
                                    chains.iter().filter_map(|s| s.as_str()).any(|s| {
                                        s.contains("AI 服务")
                                            || s.contains("AI 零丢包")
                                            || s.starts_with("🤖 AI")
                                            || s.starts_with("🛡️ AI")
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
            })
            .unwrap_or((0, 0, 0))
    } else {
        (0, 0, 0)
    };

    let target_groups = [
        "🤖 AI 服务",
        "⚡ 自动最优",
        "📺 视频与大流量分流",
        "📈 量化行情高速容灾",
    ];
    let mut groups_out = Vec::new();
    if proxy_res.0 == 200 {
        if let Ok(pv) = serde_json::from_str::<Value>(&proxy_res.1) {
            if let Some(pmap) = pv.get("proxies").and_then(|p| p.as_object()) {
                for g in target_groups {
                    if pmap.contains_key(g) {
                        let (now, leaf, delay_ms) = resolve_leaf_and_delay(pmap, g);
                        groups_out.push(json!({
                            "name": g,
                            "now": now,
                            "leaf": leaf,
                            "delay_ms": delay_ms,
                        }));
                    }
                }
            }
        }
    }

    json!({
        "online": true,
        "tun_enable": tun_enable,
        "mixed_port": mixed_port,
        "active_connections": active_connections,
        "ai_active_connections": ai_active_connections,
        "tun_active_connections": tun_active_connections,
        "groups": groups_out,
    })
}
