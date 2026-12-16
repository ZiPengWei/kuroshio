use crate::config::ConsoleRuntimeConfig;
use std::fs;
use std::process::Command;

pub fn redact_line(line: &str) -> String {
    let mut out = line.to_string();
    // Redact common secret query params or bearer tokens
    for key in ["key=", "token=", "access_token=", "sign=", "password=", "Authorization: Bearer "] {
        if let Some(idx) = out.find(key) {
            let start = idx + key.len();
            let rest = &out[start..];
            let end_rel = rest
                .find(|c: char| c.is_whitespace() || c == '&' || c == '"' || c == '\'' || c == ')')
                .unwrap_or(rest.len());
            if end_rel > 4 {
                let mut rebuilt = String::with_capacity(out.len());
                rebuilt.push_str(&out[..start]);
                rebuilt.push_str(&rest[..2]);
                rebuilt.push_str("***");
                rebuilt.push_str(&rest[end_rel..]);
                out = rebuilt;
            }
        }
    }
    out
}

pub fn read_log_tail(cfg: &ConsoleRuntimeConfig, source: &str, lines: usize) -> Vec<String> {
    let limit = lines.clamp(10, 200);
    let raw: Vec<String> = match source {
        "watchdog" => read_file_tail(&cfg.watchdog_log_path, limit),
        "notify" => read_file_tail("/var/log/kuroshio-notify.log", limit),
        "sing-box" | "nginx" | "unbound" | "fail2ban" | "kuroshio-console" => {
            read_journal_tail(source, limit)
        }
        _ => Vec::new(),
    };
    raw.into_iter().map(|l| redact_line(&l)).collect()
}

fn read_file_tail(path: &str, limit: usize) -> Vec<String> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(limit);
    all[start..].iter().map(|s| s.to_string()).collect()
}

fn read_journal_tail(unit: &str, limit: usize) -> Vec<String> {
    let Ok(out) = Command::new("journalctl")
        .args(["-u", unit, "-n", &limit.to_string(), "--no-pager", "-o", "short-iso"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|s| s.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_webhook_key_and_bearer() {
        let s = redact_line("POST https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abcdef1234567890 ok");
        assert!(s.contains("key=ab*** ok"));
        assert!(!s.contains("1234567890"));
    }
}
