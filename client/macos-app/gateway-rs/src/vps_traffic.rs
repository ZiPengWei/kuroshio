use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Local;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use url::Url;

use crate::net_guard::ActiveClusterResolution;
use crate::{sanitize_log_text, LogHub};

const FRESH_TTL: Duration = Duration::from_secs(30);
const ERROR_BACKOFF: Duration = Duration::from_secs(45);
const UNSUPPORTED_BACKOFF: Duration = Duration::from_secs(600);
const STALE_RETAIN_WINDOW: Duration = Duration::from_secs(600);
const MAX_RESPONSE_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, Default)]
struct VpsTrafficCache {
    cluster_id: String,
    cluster_label: String,
    available: bool,
    loading: bool,
    reason: String,
    fetched_at: String,
    nodes: Vec<Value>,
    last_attempt_at: Option<Instant>,
    last_ok_at: Option<Instant>,
    unsupported_until: Option<Instant>,
    retry_after: Option<Instant>,
    in_flight: bool,
    fetch_gen: u64,
}

impl VpsTrafficCache {
    fn clear_for_cluster(&mut self, cluster_id: &str, cluster_label: &str, reason: &str) {
        self.cluster_id = cluster_id.to_string();
        self.cluster_label = cluster_label.to_string();
        self.available = false;
        self.loading = false;
        self.reason = reason.to_string();
        self.fetched_at.clear();
        self.nodes.clear();
        self.last_attempt_at = None;
        self.last_ok_at = None;
        self.unsupported_until = None;
        self.retry_after = None;
        self.in_flight = false;
        self.fetch_gen = self.fetch_gen.wrapping_add(1);
    }

    fn to_json(&self) -> Value {
        json!({
            "cluster_id": self.cluster_id,
            "cluster_label": self.cluster_label,
            "available": self.available,
            "loading": self.loading,
            "reason": self.reason,
            "fetched_at": self.fetched_at,
            "nodes": self.nodes,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
enum FetchOutcome {
    Ok(Vec<Value>),
    Unsupported,
    Error(String),
}

pub struct VpsTrafficState {
    cache: Mutex<VpsTrafficCache>,
    log: Arc<LogHub>,
}

impl VpsTrafficState {
    pub fn new(log: Arc<LogHub>) -> Self {
        Self {
            cache: Mutex::new(VpsTrafficCache::default()),
            log,
        }
    }

    /// 绝对非阻塞：返回当前集群流量账本缓存快照，并在满足刷新条件时后台异步拉取。
    pub fn snapshot_and_trigger(
        self: &Arc<Self>,
        active_res: &ActiveClusterResolution,
    ) -> Value {
        let cluster = match active_res {
            ActiveClusterResolution::ExternalProfile { .. } => {
                let mut cache = self.cache.lock();
                if !cache.cluster_id.is_empty()
                    || !cache.nodes.is_empty()
                    || cache.reason != "external"
                    || cache.in_flight
                {
                    cache.clear_for_cluster("", "", "external");
                }
                return cache.to_json();
            }
            ActiveClusterResolution::UnavailableFallback(None) => {
                let mut cache = self.cache.lock();
                if !cache.cluster_id.is_empty()
                    || !cache.nodes.is_empty()
                    || cache.reason != "unconfigured"
                    || cache.in_flight
                {
                    cache.clear_for_cluster("", "", "unconfigured");
                }
                return cache.to_json();
            }
            ActiveClusterResolution::Matched { cluster, .. } => cluster,
            ActiveClusterResolution::UnavailableFallback(Some(cluster)) => cluster,
        };

        let console_urls = cluster.effective_console_urls();
        let bearer_token = cluster.api_bearer_token.trim().to_string();
        if console_urls.is_empty() || bearer_token.is_empty() {
            let mut cache = self.cache.lock();
            if cache.cluster_id != cluster.id
                || !cache.nodes.is_empty()
                || cache.reason != "unconfigured"
                || cache.in_flight
            {
                cache.clear_for_cluster(&cluster.id, &cluster.label, "unconfigured");
            }
            return cache.to_json();
        }

        let now = Instant::now();
        let spawn_args = {
            let mut cache = self.cache.lock();
            if cache.cluster_id != cluster.id {
                cache.clear_for_cluster(&cluster.id, &cluster.label, "");
            } else {
                cache.cluster_label = cluster.label.clone();
            }

            // 超过 10 分钟未成功刷新时清理过旧缓存节点
            if !cache.nodes.is_empty()
                && cache
                    .last_ok_at
                    .map(|t| now.duration_since(t) > STALE_RETAIN_WINDOW)
                    .unwrap_or(true)
            {
                cache.nodes.clear();
                cache.available = false;
                if cache.reason != "unsupported" {
                    cache.reason = "error".to_string();
                }
            }

            let in_unsupported_backoff = cache
                .unsupported_until
                .map(|until| now < until)
                .unwrap_or(false);
            let in_retry_backoff = cache.retry_after.map(|until| now < until).unwrap_or(false);
            let needs_refresh = cache
                .last_ok_at
                .map(|t| now.duration_since(t) >= FRESH_TTL)
                .unwrap_or(true);

            let should_fetch =
                needs_refresh && !cache.in_flight && !in_unsupported_backoff && !in_retry_backoff;

            let args = if should_fetch {
                cache.in_flight = true;
                cache.loading = cache.nodes.is_empty();
                cache.last_attempt_at = Some(now);
                if cache.nodes.is_empty() {
                    cache.reason = "loading".to_string();
                }
                Some((
                    cache.fetch_gen,
                    cluster.id.clone(),
                    console_urls,
                    bearer_token,
                ))
            } else {
                None
            };

            (args, cache.to_json())
        };

        if let Some((fetch_gen, target_cluster_id, urls, token)) = spawn_args.0 {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let me = Arc::clone(self);
                handle.spawn(async move {
                    let outcome = fetch_summary_from_urls(&urls, &token).await;
                    me.apply_fetch_outcome(&target_cluster_id, fetch_gen, Instant::now(), outcome);
                });
            } else {
                let mut cache = self.cache.lock();
                if cache.cluster_id == target_cluster_id && cache.fetch_gen == fetch_gen {
                    cache.in_flight = false;
                    cache.loading = false;
                }
            }
        }

        spawn_args.1
    }

    fn apply_fetch_outcome(
        &self,
        target_cluster_id: &str,
        expected_gen: u64,
        now: Instant,
        outcome: FetchOutcome,
    ) -> bool {
        let mut log_msg: Option<(&'static str, String)> = None;
        let applied = {
            let mut cache = self.cache.lock();
            if cache.cluster_id != target_cluster_id || cache.fetch_gen != expected_gen {
                return false;
            }
            cache.in_flight = false;
            cache.loading = false;

            match outcome {
                FetchOutcome::Ok(nodes) => {
                    cache.available = true;
                    cache.reason = "ok".to_string();
                    cache.fetched_at = Local::now().format("%H:%M:%S").to_string();
                    cache.nodes = nodes;
                    cache.last_ok_at = Some(now);
                    cache.unsupported_until = None;
                    cache.retry_after = None;
                }
                FetchOutcome::Unsupported => {
                    cache.available = false;
                    cache.reason = "unsupported".to_string();
                    cache.nodes.clear();
                    cache.unsupported_until = Some(now + UNSUPPORTED_BACKOFF);
                    cache.retry_after = None;
                    log_msg = Some((
                        "info",
                        format!(
                            "cluster {} does not expose /api/traffic-ledger/summary (404); backing off 600s",
                            sanitize_log_text(target_cluster_id)
                        ),
                    ));
                }
                FetchOutcome::Error(err) => {
                    cache.retry_after = Some(now + ERROR_BACKOFF);
                    let retain_stale = !cache.nodes.is_empty()
                        && cache
                            .last_ok_at
                            .map(|t| now.duration_since(t) <= STALE_RETAIN_WINDOW)
                            .unwrap_or(false);
                    if retain_stale {
                        cache.available = true;
                        cache.reason = "stale".to_string();
                    } else {
                        cache.available = false;
                        cache.nodes.clear();
                        cache.reason = "error".to_string();
                    }
                    log_msg = Some((
                        "warn",
                        format!(
                            "fetch traffic ledger failed for {}: {}",
                            sanitize_log_text(target_cluster_id),
                            sanitize_log_text(&err)
                        ),
                    ));
                }
            }
            true
        };

        if let Some((level, msg)) = log_msg {
            if level == "warn" {
                self.log.warn("vps_traffic", msg);
            } else {
                self.log.info("vps_traffic", msg);
            }
        }
        applied
    }
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn escape_curl_cfg(s: &str) -> Result<String, String> {
    if has_control_chars(s) {
        return Err("请求参数含非法控制字符".to_string());
    }
    Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn is_loopback_http_url(raw: &str, parsed: &Url) -> bool {
    if parsed.scheme() != "http" {
        return false;
    }
    if !(raw.starts_with("http://127.0.0.1:") || raw.starts_with("http://localhost:")) {
        return false;
    }
    matches!(parsed.host_str(), Some("127.0.0.1") | Some("localhost"))
        && parsed.port().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

fn is_allowed_console_url_inner(raw: &str, allow_loopback: bool) -> bool {
    if raw.is_empty() || has_control_chars(raw) || raw.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if parsed.scheme() == "https" {
        return parsed.host_str().map(|h| !h.is_empty()).unwrap_or(false);
    }
    allow_loopback && is_loopback_http_url(raw, &parsed)
}

pub fn is_allowed_console_url(raw: &str) -> bool {
    is_allowed_console_url_inner(raw, cfg!(test))
}

fn parse_summary_nodes(body: &str) -> Option<Vec<Value>> {
    let data: Value = serde_json::from_str(body).ok()?;
    if data.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let arr = data.get("nodes").and_then(Value::as_array)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if id.is_empty() {
            continue;
        }
        let label = obj
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(id);
        let mode = obj
            .get("mode")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("unlimited");
        let accounting = obj
            .get("accounting")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("both");
        let quota_gb = obj.get("quota_gb").and_then(Value::as_f64).unwrap_or(0.0);
        let used_gb = obj.get("used_gb").and_then(Value::as_f64).unwrap_or(0.0);
        let day_used_gb = obj.get("day_used_gb").and_then(Value::as_f64).unwrap_or(0.0);
        let month_used_gb = obj
            .get("month_used_gb")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let rx_gb = obj.get("rx_gb").and_then(Value::as_f64).unwrap_or(0.0);
        let tx_gb = obj.get("tx_gb").and_then(Value::as_f64).unwrap_or(0.0);
        let pct = obj.get("pct").and_then(Value::as_f64).unwrap_or(0.0);
        let next_reset_cst = obj
            .get("next_reset_cst")
            .and_then(Value::as_str)
            .unwrap_or("");
        let cluster_id = obj
            .get("cluster_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let cluster_label = obj
            .get("cluster_label")
            .and_then(Value::as_str)
            .unwrap_or("");

        out.push(json!({
            "id": id,
            "label": label,
            "cluster_id": cluster_id,
            "cluster_label": cluster_label,
            "mode": mode,
            "quota_gb": quota_gb,
            "accounting": accounting,
            "used_gb": used_gb,
            "day_used_gb": day_used_gb,
            "month_used_gb": month_used_gb,
            "rx_gb": rx_gb,
            "tx_gb": tx_gb,
            "pct": pct,
            "next_reset_cst": next_reset_cst,
        }));
    }
    Some(out)
}

fn split_body_and_status(stdout: &[u8]) -> Option<(&str, u16)> {
    let text = std::str::from_utf8(stdout).ok()?;
    let (body, code_str) = text.rsplit_once('\n')?;
    let code = code_str.trim().parse::<u16>().ok()?;
    Some((body, code))
}

async fn curl_get_summary(url: &str, bearer_token: &str) -> Result<(u16, String), String> {
    if !is_allowed_console_url(url) {
        return Err("控制台 URL 未通过安全校验".to_string());
    }
    let proto = if url.starts_with("https://") {
        "=https"
    } else if cfg!(test) && (url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:")) {
        "=http"
    } else {
        return Err("拒绝非 HTTPS 请求".to_string());
    };
    let escaped_url = escape_curl_cfg(url)?;
    let escaped_token = escape_curl_cfg(bearer_token.trim())?;
    let cfg = format!(
        "url = \"{}\"\nrequest = \"GET\"\nconnect-timeout = 4\nmax-time = 6\nmax-filesize = {}\nsilent\nshow-error\nheader = \"Authorization: Bearer {}\"\nheader = \"Accept: application/json\"\n",
        escaped_url,
        MAX_RESPONSE_BYTES,
        escaped_token,
    );

    let mut child = Command::new("/usr/bin/curl")
        .args(["--proto", proto, "-w", "\n%{http_code}", "-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("启动 curl 失败: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }

    let output = tokio::time::timeout(Duration::from_secs(8), child.wait_with_output())
        .await
        .map_err(|_| "请求超时".to_string())?
        .map_err(|e| format!("执行 curl 失败: {}", e))?;

    if !output.status.success() {
        let err_txt = sanitize_log_text(&String::from_utf8_lossy(&output.stderr));
        return Err(if err_txt.trim().is_empty() {
            format!("curl 退出码 {}", output.status.code().unwrap_or(-1))
        } else {
            err_txt.trim().to_string()
        });
    }

    let Some((body, code)) = split_body_and_status(&output.stdout) else {
        return Err("无法解析 HTTP 状态码".to_string());
    };
    Ok((code, body.to_string()))
}

async fn fetch_summary_from_urls(console_urls: &[String], bearer_token: &str) -> FetchOutcome {
    if has_control_chars(bearer_token) || bearer_token.trim().is_empty() {
        return FetchOutcome::Error("Bearer Token 无效".to_string());
    }

    let mut attempted = 0usize;
    let mut count_404 = 0usize;
    let mut last_err = String::from("无有效控制台地址");

    for base in console_urls {
        let url = format!("{}/api/traffic-ledger/summary", base.trim_end_matches('/'));
        if !is_allowed_console_url(&url) {
            last_err = "控制台 URL 未通过安全校验".to_string();
            continue;
        }
        attempted += 1;
        match curl_get_summary(&url, bearer_token).await {
            Ok((200, body)) => {
                if let Some(nodes) = parse_summary_nodes(&body) {
                    return FetchOutcome::Ok(nodes);
                }
                last_err = "流量账本响应格式异常".to_string();
            }
            Ok((404, _)) => {
                count_404 += 1;
                last_err = "HTTP 404".to_string();
            }
            Ok((code, _)) => {
                last_err = format!("HTTP {}", code);
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    if attempted > 0 && count_404 == attempted {
        FetchOutcome::Unsupported
    } else {
        FetchOutcome::Error(last_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClusterProfile;

    fn test_state() -> Arc<VpsTrafficState> {
        Arc::new(VpsTrafficState::new(Arc::new(LogHub::new(None))))
    }

    #[test]
    fn parse_summary_nodes_whitelists_finite_and_unlimited_nodes() {
        let raw = json!({
            "ok": true,
            "nodes": [
                {
                    "id": "landing",
                    "label": "LAX 落地",
                    "mode": "monthly",
                    "quota_gb": 1000.0,
                    "accounting": "both",
                    "used_gb": 123.45,
                    "day_used_gb": 2.5,
                    "month_used_gb": 123.45,
                    "rx_gb": 60.0,
                    "tx_gb": 63.45,
                    "pct": 12.3,
                    "next_reset_cst": "2027-01-01 00:00",
                    "secret_token": "should-be-dropped",
                    "internal_ip": "192.0.2.99"
                },
                {
                    "id": "relay-1",
                    "label": "HK 中转",
                    "mode": "unlimited",
                    "quota_gb": 0.0,
                    "accounting": "tx_only",
                    "used_gb": 88.8,
                    "day_used_gb": 4.2,
                    "month_used_gb": 88.8,
                    "rx_gb": 20.0,
                    "tx_gb": 88.8,
                    "pct": 0.0,
                    "next_reset_cst": ""
                },
                {
                    "id": "   ",
                    "label": "忽略空ID"
                }
            ]
        })
        .to_string();

        let nodes = parse_summary_nodes(&raw).expect("should parse valid payload");
        assert_eq!(nodes.len(), 2);

        let n0 = nodes[0].as_object().expect("node 0 object");
        assert_eq!(n0.len(), 14);
        assert_eq!(n0["id"], "landing");
        assert_eq!(n0["cluster_id"], "");
        assert_eq!(n0["mode"], "monthly");
        assert_eq!(n0["quota_gb"], 1000.0);
        assert_eq!(n0["pct"], 12.3);
        assert_eq!(n0["next_reset_cst"], "2027-01-01 00:00");
        assert!(!n0.contains_key("secret_token"));
        assert!(!n0.contains_key("internal_ip"));

        let n1 = nodes[1].as_object().expect("node 1 object");
        assert_eq!(n1["id"], "relay-1");
        assert_eq!(n1["mode"], "unlimited");
        assert_eq!(n1["quota_gb"], 0.0);
        assert_eq!(n1["day_used_gb"], 4.2);
        assert_eq!(n1["month_used_gb"], 88.8);

        assert!(parse_summary_nodes(r#"{"ok":false,"nodes":[]}"#).is_none());
        assert!(parse_summary_nodes("not json").is_none());
    }

    #[test]
    fn url_validation_and_curl_escape_enforce_security() {
        // 生产逻辑（allow_loopback = false）严格只接受 https 且无 userinfo / 控制字符
        assert!(is_allowed_console_url_inner(
            "https://console.example.invalid/console/api/traffic-ledger/summary",
            false
        ));
        assert!(!is_allowed_console_url_inner(
            "http://console.example.invalid/console/api/traffic-ledger/summary",
            false
        ));
        assert!(!is_allowed_console_url_inner(
            "http://127.0.0.1:8080/console/api/traffic-ledger/summary",
            false
        ));
        assert!(!is_allowed_console_url_inner(
            "https://user:pass@console.example.invalid/console/api/traffic-ledger/summary",
            false
        ));
        assert!(!is_allowed_console_url_inner(
            "https://console.example.invalid/console\n/evil",
            false
        ));
        assert!(!is_allowed_console_url_inner(
            "https://console.example.invalid/console with space",
            false
        ));
        assert!(is_allowed_console_url_inner(
            "http://127.0.0.1:18080/console/api/traffic-ledger/summary",
            true
        ));
        assert!(!is_allowed_console_url_inner(
            "http://127.0.0.1:80@evil.invalid/api/traffic-ledger/summary",
            true
        ));

        // curl 配置转义
        assert_eq!(
            escape_curl_cfg(r#"a"b\c"#).expect("valid escape"),
            r#"a\"b\\c"#
        );
        assert!(escape_curl_cfg("tok\ninjected").is_err());
        assert!(escape_curl_cfg("tok\rinjected").is_err());
        assert!(escape_curl_cfg("tok\0injected").is_err());
    }

    #[test]
    fn apply_fetch_outcome_handles_404_downgrade_and_cluster_race_discard() {
        let st = test_state();
        let t0 = Instant::now();

        let cluster_a = ClusterProfile {
            id: "cluster-a.invalid".to_string(),
            label: "Cluster A".to_string(),
            console_base_url: "https://a.example.invalid/console".to_string(),
            api_bearer_token: "synthetic-tok-a".to_string(),
            ..Default::default()
        };
        let cluster_b = ClusterProfile {
            id: "cluster-b.invalid".to_string(),
            label: "Cluster B".to_string(),
            console_base_url: "https://b.example.invalid/console".to_string(),
            api_bearer_token: "synthetic-tok-b".to_string(),
            ..Default::default()
        };

        // 模拟集群 A 发起拉取并成功写入
        let gen_a = {
            let mut c = st.cache.lock();
            c.clear_for_cluster(&cluster_a.id, &cluster_a.label, "loading");
            c.in_flight = true;
            c.loading = true;
            c.fetch_gen
        };
        let sample_nodes = vec![json!({
            "id": "node-a",
            "label": "Node A",
            "mode": "monthly",
            "quota_gb": 500.0,
            "accounting": "both",
            "used_gb": 10.0,
            "day_used_gb": 1.0,
            "month_used_gb": 10.0,
            "rx_gb": 5.0,
            "tx_gb": 5.0,
            "pct": 2.0,
            "next_reset_cst": ""
        })];
        assert!(st.apply_fetch_outcome(
            &cluster_a.id,
            gen_a,
            t0,
            FetchOutcome::Ok(sample_nodes.clone())
        ));
        {
            let c = st.cache.lock();
            assert!(c.available);
            assert_eq!(c.nodes.len(), 1);
            assert_eq!(c.reason, "ok");
        }

        // 瞬时错误：10 分钟内保留旧数据展示并退避 45s
        assert!(st.apply_fetch_outcome(
            &cluster_a.id,
            gen_a,
            t0 + Duration::from_secs(35),
            FetchOutcome::Error("timeout".to_string())
        ));
        {
            let c = st.cache.lock();
            assert!(c.available);
            assert_eq!(c.nodes.len(), 1);
            assert_eq!(c.reason, "stale");
            assert!(c.retry_after.is_some());
        }

        // 切换到集群 B：旧集群 A 延迟返回必须被丢弃，不污染 B
        let snap_b = st.snapshot_and_trigger(&ActiveClusterResolution::Matched {
            cluster: cluster_b.clone(),
            profile_uid: "uid-b".to_string(),
            profile_name: "B".to_string(),
            profile_url: String::new(),
            profile_path: None,
        });
        assert_eq!(snap_b["cluster_id"], "cluster-b.invalid");
        assert_eq!(snap_b["nodes"].as_array().map(|a| a.len()), Some(0));
        assert_eq!(snap_b["available"], false);

        assert!(!st.apply_fetch_outcome(
            &cluster_a.id,
            gen_a,
            t0 + Duration::from_secs(40),
            FetchOutcome::Ok(sample_nodes)
        ));
        let gen_b = {
            let c = st.cache.lock();
            assert_eq!(c.cluster_id, "cluster-b.invalid");
            assert_eq!(c.nodes.len(), 0);
            c.fetch_gen
        };

        // 集群 B 返回 404：标记 unsupported 并退避 600s
        assert!(st.apply_fetch_outcome(
            &cluster_b.id,
            gen_b,
            t0 + Duration::from_secs(41),
            FetchOutcome::Unsupported
        ));
        {
            let c = st.cache.lock();
            assert!(!c.available);
            assert_eq!(c.reason, "unsupported");
            assert!(c.nodes.is_empty());
            assert_eq!(
                c.unsupported_until,
                Some(t0 + Duration::from_secs(41) + UNSUPPORTED_BACKOFF)
            );
        }

        // 外部订阅：立即返回 external 且清空节点
        let snap_ext = st.snapshot_and_trigger(&ActiveClusterResolution::ExternalProfile {
            profile_uid: "ext".to_string(),
            profile_name: "Ext".to_string(),
            profile_url: String::new(),
        });
        assert_eq!(snap_ext["reason"], "external");
        assert_eq!(snap_ext["available"], false);
        assert_eq!(snap_ext["nodes"].as_array().map(|a| a.len()), Some(0));
    }
}
