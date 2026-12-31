//! Kuroshio 本地守护进程（供 Electron 主进程通过回环 HTTP + 随机 Bearer Token 安全调用）。
//!
//! 启动契约：
//! - 必须通过环境变量 `KUROSHIO_DAEMON_TOKEN` 传入随机密钥；
//! - 绑定 `127.0.0.1:0` 后立即向 stdout 打印单行 JSON：`{"ready":true,"port":<port>,"pid":<pid>}`；
//! - 监听 stdin EOF（除非 `KUROSHIO_DAEMON_WATCH_STDIN=0`）、`SIGTERM`、`SIGINT` 优雅退出并回收 `mihomo`。

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use kuroshio_core::config::{DnsOverrideConfig, SnifferOverrideConfig};
use kuroshio_core::DesktopEngine;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct RpcRequest {
    cmd: String,
    #[serde(default)]
    args: Value,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn arg_str(args: &Value, keys: &[&str]) -> Result<String, String> {
    for k in keys {
        if let Some(v) = args.get(*k).and_then(|x| x.as_str()) {
            return Ok(v.to_string());
        }
    }
    Err(format!("缺少必要字符串参数: {}", keys[0]))
}

fn arg_str_opt(args: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(v) = args.get(*k).and_then(|x| x.as_str()) {
            return v.to_string();
        }
    }
    String::new()
}

fn arg_bool(args: &Value, keys: &[&str]) -> Result<bool, String> {
    for k in keys {
        if let Some(v) = args.get(*k).and_then(|x| x.as_bool()) {
            return Ok(v);
        }
    }
    Err(format!("缺少必要布尔参数: {}", keys[0]))
}

fn arg_typed<T: for<'de> Deserialize<'de>>(args: &Value, keys: &[&str]) -> Result<T, String> {
    for k in keys {
        if let Some(v) = args.get(*k) {
            return serde_json::from_value(v.clone())
                .map_err(|e| format!("参数 {} 解析失败: {}", k, e));
        }
    }
    Err(format!("缺少必要参数: {}", keys[0]))
}

fn ok_val<T: serde::Serialize>(data: T) -> Value {
    match serde_json::to_value(data) {
        Ok(v) => json!({ "ok": true, "data": v }),
        Err(e) => json!({ "ok": false, "error": e.to_string() }),
    }
}

fn res_val<T: serde::Serialize>(r: Result<T, String>) -> Value {
    match r {
        Ok(v) => ok_val(v),
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

async fn dispatch_rpc(engine: &Arc<DesktopEngine>, cmd: &str, args: &Value) -> Value {
    match cmd {
        "get_bootstrap_state" => ok_val(engine.bootstrap_state()),
        "get_dashboard_snapshot" => ok_val(engine.dashboard_snapshot()),
        "get_mihomo_status" => ok_val(engine.mihomo.status()),
        "restart_mihomo" => res_val(engine.start_or_restart_mihomo().await),
        "get_proxies" => res_val(engine.get_proxies().await),
        "select_proxy" => {
            let group = match arg_str(args, &["group"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let target = match arg_str(args, &["target"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.select_proxy(&group, &target).await)
        }
        "switch_hub_zone" => {
            let zone = match arg_str(args, &["zoneGroup", "zone_group"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            match engine.switch_hub_zone(&zone).await {
                Ok(res) => {
                    let eng = Arc::clone(engine);
                    tokio::spawn(async move {
                        eng.refresh_vps_ledger_if_configured().await;
                    });
                    ok_val(res)
                }
                Err(e) => json!({ "ok": false, "error": e }),
            }
        }
        "test_group_delay" => {
            let group = match arg_str(args, &["group"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.test_group_delay(&group).await)
        }
        "test_single_proxy_delay" => {
            let name = match arg_str(args, &["proxyName", "proxy_name"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.test_single_proxy_delay(&name).await)
        }
        "set_proxy_mode" => {
            let mode = match arg_str(args, &["mode"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.set_proxy_mode(&mode).await)
        }
        "list_profiles" => ok_val(engine.cfg.read().profiles.clone()),
        "import_profile_url" => {
            let name = arg_str_opt(args, &["name"]);
            let url = match arg_str(args, &["url"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.import_profile_url(&name, &url).await)
        }
        "refresh_profile" => {
            let id = match arg_str(args, &["id"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.refresh_profile(&id).await)
        }
        "import_hub_config_json" => {
            let raw = match arg_str(args, &["rawJson", "raw_json"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.import_hub_config_json(&raw).await)
        }
        "activate_profile" => {
            let id = match arg_str(args, &["id"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.activate_profile(&id).await)
        }
        "delete_profile" => {
            let id = match arg_str(args, &["id"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let prev_active = engine.cfg.read().active_profile_id.clone();
            match engine.delete_profile(&id) {
                Ok(sub) => {
                    if prev_active.as_deref() == Some(id.as_str())
                        && prev_active != sub.profile_id
                        && engine.mihomo.credentials().0 > 0
                    {
                        let _ = engine.reload_active_profile().await;
                    }
                    ok_val(sub)
                }
                Err(e) => json!({ "ok": false, "error": e }),
            }
        }
        "fetch_vps_ledger" => res_val(engine.fetch_vps_ledger().await),
        "run_cf_optimize" => res_val(engine.run_cf_optimize().await),
        "detect_migrations" => ok_val(kuroshio_core::migration::detect_local_migrations()),
        "run_migration" => match engine.run_migration() {
            Ok(cnt) => {
                let has_hub = !engine.cfg.read().hub.console_base_url.is_empty();
                if cnt > 0 || has_hub {
                    let _ = engine.reload_active_profile().await;
                    if has_hub {
                        let _ = engine.fetch_vps_ledger().await;
                    }
                }
                ok_val(cnt)
            }
            Err(e) => json!({ "ok": false, "error": e }),
        },
        "dismiss_migration" => res_val(engine.dismiss_migration()),
        "set_system_proxy" => {
            let enable = match arg_bool(args, &["enable"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.set_system_proxy(enable).await)
        }
        "update_appearance" => {
            let theme = match arg_str(args, &["theme"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let accent = match arg_str(args, &["accent"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.update_appearance(&theme, &accent))
        }
        "update_delay_test_url" => {
            let url = match arg_str(args, &["url", "delayTestUrl", "delay_test_url"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.update_delay_test_url(&url))
        }
        "get_recent_logs" => ok_val(engine.recent_logs()),
        "clear_logs" => {
            engine.clear_logs();
            ok_val(Value::Null)
        }
        "get_connections" => res_val(engine.get_connections().await),
        "close_connection" => {
            let id = match arg_str(args, &["id"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.close_connection(&id).await)
        }
        "close_all_connections" => res_val(engine.close_all_connections().await),
        "get_rules" => res_val(engine.get_rules().await),
        "test_rule_match" => {
            let domain = match arg_str(args, &["domain"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.test_rule_match(&domain).await)
        }
        "get_overrides" => ok_val(engine.get_overrides()),
        "save_overrides" => {
            let gm = arg_str_opt(args, &["globalMergeYaml", "global_merge_yaml"]);
            let gj = arg_str_opt(args, &["globalScriptJs", "global_script_js"]);
            let pm = arg_str_opt(args, &["profileMergeYaml", "profile_merge_yaml"]);
            let pj = arg_str_opt(args, &["profileScriptJs", "profile_script_js"]);
            res_val(engine.save_overrides(gm, gj, pm, pj).await)
        }
        "save_advanced_settings" => {
            let dns: DnsOverrideConfig =
                match arg_typed(args, &["dnsOverride", "dns_override"]) {
                    Ok(v) => v,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
            let sniffer: SnifferOverrideConfig =
                match arg_typed(args, &["snifferOverride", "sniffer_override"]) {
                    Ok(v) => v,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
            let allow_lan = match arg_bool(args, &["allowLan", "allow_lan"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let ipv6 = match arg_bool(args, &["ipv6"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(
                engine
                    .save_advanced_settings(dns, sniffer, allow_lan, ipv6)
                    .await,
            )
        }
        "get_service_status" => ok_val(engine.get_service_status().await),
        "install_privileged_service" => res_val(engine.install_privileged_service().await),
        "uninstall_privileged_service" => res_val(engine.uninstall_privileged_service().await),
        "set_takeover_mode" => {
            let mode = match arg_str(args, &["mode"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.set_takeover_mode(&mode).await)
        }
        "set_tun_enabled" => {
            let enable = match arg_bool(args, &["enable"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.set_tun_enabled(enable).await)
        }
        "get_kernel_geo_status" => ok_val(engine.get_kernel_geo_status()),
        "set_mihomo_channel" => {
            let ch = match arg_str(args, &["channel"]) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            res_val(engine.set_mihomo_channel(&ch).await)
        }
        "update_mihomo_kernel" => res_val(engine.update_mihomo_kernel().await),
        "rollback_mihomo_kernel" => res_val(engine.rollback_mihomo_kernel().await),
        "update_geo_databases" => res_val(engine.update_geo_databases().await),
        other => json!({ "ok": false, "error": format!("未知 RPC 命令: {}", other) }),
    }
}

async fn write_http_json(stream: &mut TcpStream, status: &str, payload: &Value) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.flush().await;
}

async fn handle_http_conn(
    stream: TcpStream,
    engine: Arc<DesktopEngine>,
    expected_token: Arc<String>,
) {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1];

    let mut content_len: usize = 0;
    let mut auth_header = String::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    if kl == "content-length" {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if kl == "authorization" {
                        auth_header = v.trim().to_string();
                    }
                }
            }
        }
    }

    let expected_bearer = format!("Bearer {}", expected_token.as_str());
    let authorized = constant_time_eq(auth_header.as_bytes(), expected_bearer.as_bytes());
    if !authorized {
        let mut s = reader.into_inner();
        write_http_json(&mut s, "401 Unauthorized", &json!({ "ok": false, "error": "unauthorized" })).await;
        return;
    }

    if method != "POST" || path != "/rpc" {
        let mut s = reader.into_inner();
        write_http_json(&mut s, "404 Not Found", &json!({ "ok": false, "error": "not found" })).await;
        return;
    }

    if content_len > MAX_BODY_BYTES {
        let mut s = reader.into_inner();
        write_http_json(&mut s, "413 Payload Too Large", &json!({ "ok": false, "error": "请求体超过 16 MiB 上限" })).await;
        return;
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
        let mut s = reader.into_inner();
        write_http_json(&mut s, "400 Bad Request", &json!({ "ok": false, "error": "读取请求体失败" })).await;
        return;
    }

    let req: RpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            let mut s = reader.into_inner();
            write_http_json(&mut s, "400 Bad Request", &json!({ "ok": false, "error": format!("JSON 无效: {}", e) })).await;
            return;
        }
    };

    let resp = dispatch_rpc(&engine, &req.cmd, &req.args).await;
    let mut s = reader.into_inner();
    write_http_json(&mut s, "200 OK", &resp).await;
}

#[tokio::main]
async fn main() {
    let token = match std::env::var("KUROSHIO_DAEMON_TOKEN") {
        Ok(t) if t.trim().len() >= 16 => t.trim().to_string(),
        _ => {
            eprintln!("[kuroshio-daemon] 缺少有效 KUROSHIO_DAEMON_TOKEN 环境变量");
            std::process::exit(1);
        }
    };

    let listener = match TcpListener::bind(("127.0.0.1", 0)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[kuroshio-daemon] 绑定回环 RPC 端口失败: {}", e);
            std::process::exit(1);
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let engine = Arc::new(DesktopEngine::new());
    let expected_token = Arc::new(token);

    // 立即向 Electron 主进程报告就绪端口
    let ready_line = json!({
        "ready": true,
        "port": port,
        "pid": std::process::id(),
    });
    println!("{}", ready_line);
    let _ = std::io::stdout().flush();

    // 后台启动内置 Mihomo、本地网关、系统代理同步与 1s 流量采样
    let boot_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        let _ = boot_engine.start_or_restart_mihomo().await;
        let _ = boot_engine.start_gateway_services().await;
        let want_sys_proxy = boot_engine.cfg.read().system_proxy;
        if want_sys_proxy {
            let _ = boot_engine.set_system_proxy(true).await;
        }
        let _ = boot_engine.fetch_vps_ledger().await;
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            boot_engine.sample_connections_once().await;
        }
    });

    // 退出通道（SIGTERM / SIGINT / stdin EOF）
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = sig_tx.send(true);
    });

    let watch_stdin = std::env::var("KUROSHIO_DAEMON_WATCH_STDIN")
        .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    if watch_stdin {
        let stdin_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            let mut stdin = tokio::io::stdin();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = stdin_tx.send(true);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
    }

    let mut refresh_rx = shutdown_rx.clone();
    let refresh_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        // 首次延迟 2 分钟，之后每 10 分钟检查一次激活订阅是否到期自动刷新
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(120)) => {}
            _ = refresh_rx.changed() => {
                if *refresh_rx.borrow() {
                    return;
                }
            }
        }
        loop {
            if let Some(Err(e)) = refresh_engine.refresh_active_profile_if_due().await {
                eprintln!("[kuroshio-daemon] 自动刷新订阅失败: {}", e);
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(600)) => {}
                _ = refresh_rx.changed() => {
                    if *refresh_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let mut ledger_rx = shutdown_rx.clone();
    let ledger_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        // 每 5 分钟后台刷新一次 VPS 流量账本（仅在黑潮订阅且已配置凭据时发起请求）
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(300)) => {}
                _ = ledger_rx.changed() => {
                    if *ledger_rx.borrow() {
                        break;
                    }
                }
            }
            ledger_engine.refresh_vps_ledger_if_configured().await;
        }
    });

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let eng = Arc::clone(&engine);
                        let tok = Arc::clone(&expected_token);
                        tokio::spawn(async move {
                            handle_http_conn(stream, eng, tok).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("[kuroshio-daemon] accept 错误: {}", e);
                    }
                }
            }
        }
    }

    engine.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send_raw_rpc(port: u16, token: Option<&str>, body: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let auth = token
            .map(|t| format!("Authorization: Bearer {}\r\n", t))
            .unwrap_or_default();
        let req = format!(
            "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            auth,
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn daemon_rpc_enforces_bearer_and_dispatches_commands() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let engine = Arc::new(DesktopEngine::new());
        let token = Arc::new("synthetic-daemon-token-1234567890".to_string());

        let eng_srv = Arc::clone(&engine);
        let tok_srv = Arc::clone(&token);
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                handle_http_conn(stream, Arc::clone(&eng_srv), Arc::clone(&tok_srv)).await;
            }
        });

        let r1 = send_raw_rpc(port, None, r#"{"cmd":"get_recent_logs"}"#).await;
        assert!(r1.starts_with("HTTP/1.1 401 Unauthorized"));

        let r2 = send_raw_rpc(port, Some(token.as_str()), r#"{"cmd":"get_recent_logs"}"#).await;
        assert!(r2.starts_with("HTTP/1.1 200 OK"));
        assert!(r2.contains("\"ok\":true"));

        let r3 = send_raw_rpc(port, Some(token.as_str()), r#"{"cmd":"nonexistent_cmd"}"#).await;
        assert!(r3.starts_with("HTTP/1.1 200 OK"));
        assert!(r3.contains("\"ok\":false"));

        srv.await.unwrap();
    }
}
