use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_mode, ensure_parent};
use crate::redact::redact_line;
use crate::time_util::{format_ts_cst, now_unix};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::process::Command;

const NOTIFY_LOG_PATH: &str = "/var/log/kuroshio-notify.log";

#[derive(Debug, Clone, Serialize)]
pub struct NotifyPublicView {
    pub provider: String,
    pub configured: bool,
    pub masked_target: String,
    pub telegram_chat_id: String,
    pub has_secret: bool,
    pub recent_logs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NotifyUpdateReq {
    pub provider: String,
    #[serde(default)]
    pub wecom_webhook: String,
    #[serde(default)]
    pub telegram_bot_token: String,
    #[serde(default)]
    pub telegram_chat_id: String,
    #[serde(default)]
    pub bark_url: String,
    #[serde(default)]
    pub dingtalk_webhook: String,
    #[serde(default)]
    pub dingtalk_secret: String,
    #[serde(default)]
    pub feishu_webhook: String,
    #[serde(default)]
    pub feishu_secret: String,
    #[serde(default)]
    pub webhook_url: String,
}

pub fn load_notify_env(path: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return map;
    };
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            map.insert(k.trim().to_string(), val);
        }
    }
    map
}

fn mask_secret(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() {
        return String::new();
    }
    if t.len() <= 16 {
        return "********".to_string();
    }
    if let Some(idx) = t.find("key=") {
        let prefix = &t[..idx + 4];
        let val = &t[idx + 4..];
        if val.len() > 8 {
            return format!("{}{}***{}", prefix, &val[..4], &val[val.len() - 4..]);
        }
    }
    format!("{}***{}", &t[..12], &t[t.len() - 4..])
}

fn read_recent_notify_logs(limit: usize) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(NOTIFY_LOG_PATH) else {
        return Vec::new();
    };
    let lines: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(redact_line)
        .collect();
    let start = lines.len().saturating_sub(limit);
    lines[start..].to_vec()
}

fn append_notify_log(line: &str) {
    if ensure_parent(NOTIFY_LOG_PATH).is_err() {
        return;
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(NOTIFY_LOG_PATH) {
        let _ = writeln!(f, "[{}] {}", format_ts_cst(now_unix()), redact_line(line));
    }
}

pub fn normalize_wecom_input(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    if !t.starts_with("http")
        && (32..=40).contains(&t.len())
        && t.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return format!("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={}", t);
    }
    t.to_string()
}

pub fn is_safe_https_url(url: &str, allowed_hosts: &[&str]) -> bool {
    let t = url.trim();
    let Some(rest) = t.strip_prefix("https://") else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("").to_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("169.254.")
        || host.starts_with("192.168.")
        || host.starts_with("[::1]")
        || host == "::1"
    {
        return false;
    }
    if host.starts_with("172.") {
        if let Some(oct2) = host.split('.').nth(1).and_then(|x| x.parse::<u8>().ok()) {
            if (16..=31).contains(&oct2) {
                return false;
            }
        }
    }
    if !allowed_hosts.is_empty() && !allowed_hosts.iter().any(|h| *h == host) {
        return false;
    }
    true
}

pub fn get_notify_view(cfg: &ConsoleRuntimeConfig) -> NotifyPublicView {
    let env = load_notify_env(&cfg.notify_env_path);
    let mut provider = env
        .get("NOTIFY_PROVIDER")
        .cloned()
        .unwrap_or_else(|| "none".to_string())
        .to_lowercase();
    if provider == "none" && !env.get("WECOM_WEBHOOK").map(|s| s.is_empty()).unwrap_or(true) {
        provider = "wecom".to_string();
    }

    let (configured, masked_target, has_secret) = match provider.as_str() {
        "wecom" => {
            let v = env.get("WECOM_WEBHOOK").map(String::as_str).unwrap_or("");
            (!v.is_empty(), mask_secret(v), false)
        }
        "telegram" => {
            let tok = env.get("TG_BOT_TOKEN").map(String::as_str).unwrap_or("");
            let cid = env.get("TG_CHAT_ID").map(String::as_str).unwrap_or("");
            (!tok.is_empty() && !cid.is_empty(), mask_secret(tok), !tok.is_empty())
        }
        "bark" => {
            let v = env.get("BARK_URL").map(String::as_str).unwrap_or("");
            (!v.is_empty(), mask_secret(v), false)
        }
        "dingtalk" => {
            let v = env.get("DINGTALK_WEBHOOK").map(String::as_str).unwrap_or("");
            let s = env.get("DINGTALK_SECRET").map(String::as_str).unwrap_or("");
            (!v.is_empty(), mask_secret(v), !s.is_empty())
        }
        "feishu" => {
            let v = env.get("FEISHU_WEBHOOK").map(String::as_str).unwrap_or("");
            let s = env.get("FEISHU_SECRET").map(String::as_str).unwrap_or("");
            (!v.is_empty(), mask_secret(v), !s.is_empty())
        }
        "webhook" => {
            let v = env.get("WEBHOOK_URL").map(String::as_str).unwrap_or("");
            (!v.is_empty(), mask_secret(v), false)
        }
        _ => (false, String::new(), false),
    };

    NotifyPublicView {
        provider,
        configured,
        masked_target,
        telegram_chat_id: env.get("TG_CHAT_ID").cloned().unwrap_or_default(),
        has_secret,
        recent_logs: read_recent_notify_logs(12),
    }
}

fn keep_or_replace(existing: &HashMap<String, String>, key: &str, incoming: &str) -> String {
    let t = incoming.trim();
    if t.is_empty() {
        existing.get(key).cloned().unwrap_or_default()
    } else {
        t.to_string()
    }
}

pub fn save_notify_config(cfg: &ConsoleRuntimeConfig, req: &NotifyUpdateReq) -> Result<NotifyPublicView, String> {
    let provider = req.provider.trim().to_lowercase();
    if !matches!(
        provider.as_str(),
        "none" | "wecom" | "telegram" | "bark" | "dingtalk" | "feishu" | "webhook"
    ) {
        return Err("不支持的通知渠道类型".to_string());
    }

    let old = load_notify_env(&cfg.notify_env_path);
    let wecom_in = normalize_wecom_input(&req.wecom_webhook);
    let wecom = keep_or_replace(&old, "WECOM_WEBHOOK", &wecom_in);
    let tg_tok = keep_or_replace(&old, "TG_BOT_TOKEN", &req.telegram_bot_token);
    let tg_cid = keep_or_replace(&old, "TG_CHAT_ID", &req.telegram_chat_id);
    let bark = keep_or_replace(&old, "BARK_URL", &req.bark_url);
    let dt_url = keep_or_replace(&old, "DINGTALK_WEBHOOK", &req.dingtalk_webhook);
    let dt_sec = keep_or_replace(&old, "DINGTALK_SECRET", &req.dingtalk_secret);
    let fs_url = keep_or_replace(&old, "FEISHU_WEBHOOK", &req.feishu_webhook);
    let fs_sec = keep_or_replace(&old, "FEISHU_SECRET", &req.feishu_secret);
    let wh_url = keep_or_replace(&old, "WEBHOOK_URL", &req.webhook_url);

    match provider.as_str() {
        "wecom" => {
            if !is_safe_https_url(&wecom, &["qyapi.weixin.qq.com"]) {
                return Err("企业微信 Webhook 必须为 https://qyapi.weixin.qq.com/... 或 36 位裸 key".to_string());
            }
        }
        "telegram" => {
            if tg_tok.len() < 16 || tg_cid.is_empty() {
                return Err("Telegram 需要有效的 Bot Token 与 Chat ID".to_string());
            }
        }
        "bark" => {
            if !is_safe_https_url(&bark, &[]) {
                return Err("Bark 推送地址必须为公网 HTTPS URL".to_string());
            }
        }
        "dingtalk" => {
            if !is_safe_https_url(&dt_url, &["oapi.dingtalk.com"]) {
                return Err("钉钉 Webhook 必须为 https://oapi.dingtalk.com/...".to_string());
            }
        }
        "feishu" => {
            if !is_safe_https_url(&fs_url, &["open.feishu.cn", "open.larksuite.com"]) {
                return Err("飞书 Webhook 必须为 https://open.feishu.cn/... 或 open.larksuite.com/...".to_string());
            }
        }
        "webhook" => {
            if !is_safe_https_url(&wh_url, &[]) {
                return Err("自定义 Webhook 必须为公网 HTTPS URL（禁止私网/回环地址）".to_string());
            }
        }
        _ => {}
    }

    let body = format!(
        "NOTIFY_PROVIDER={}\nWECOM_WEBHOOK={}\nTG_BOT_TOKEN={}\nTG_CHAT_ID={}\nBARK_URL={}\nDINGTALK_WEBHOOK={}\nDINGTALK_SECRET={}\nFEISHU_WEBHOOK={}\nFEISHU_SECRET={}\nWEBHOOK_URL={}\n",
        provider, wecom, tg_tok, tg_cid, bark, dt_url, dt_sec, fs_url, fs_sec, wh_url
    );
    atomic_write_mode(&cfg.notify_env_path, body.as_bytes(), 0o600).map_err(|e| e.to_string())?;
    append_notify_log(&format!("CONFIG updated provider={}", provider));
    Ok(get_notify_view(cfg))
}

pub fn trigger_test_notify(cfg: &ConsoleRuntimeConfig) -> Result<String, String> {
    let (settings, _) = crate::settings::load_effective_settings(cfg);
    let brand = settings.project.brand_name;
    let out = Command::new("python3")
        .args([
            &cfg.notify_script,
            "--force-test",
            "--level",
            "info",
            &format!("{} 通知链路测试", brand),
            &format!("测试成功！来自 {} 管制台 ({})", brand, cfg.landing_host),
        ])
        .output()
        .map_err(|e| format!("无法调用通知脚本: {}", e))?;

    if out.status.success() {
        append_notify_log("TEST OK");
        Ok("测试推送已发送成功".to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if err.is_empty() {
            "推送失败，请检查渠道配置".to_string()
        } else {
            err
        };
        append_notify_log(&format!("TEST FAIL {}", msg));
        Err(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ssrf_private_hosts() {
        assert!(!is_safe_https_url("https://127.0.0.1/hook", &[]));
        assert!(!is_safe_https_url("https://169.254.169.254/latest", &[]));
        assert!(!is_safe_https_url("http://qyapi.weixin.qq.com/x", &["qyapi.weixin.qq.com"]));
        assert!(is_safe_https_url("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc", &["qyapi.weixin.qq.com"]));
        assert!(is_safe_https_url("https://api.day.app/mykey", &[]));
    }

    #[test]
    fn expands_bare_wecom_key() {
        let key = "11111111-2222-3333-4444-555555555555";
        let full = normalize_wecom_input(key);
        assert!(full.starts_with("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key="));
    }
}
