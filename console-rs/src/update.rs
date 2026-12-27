use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, read_json_file};
use crate::time_util::now_unix;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::time::SystemTime;

const TRIGGER_FILE: &str = "update-trigger.json";
const STATUS_FILE: &str = "update-status.json";
const ACTIVE_TTL_SEC: i64 = 360;
const QUEUED_TTL_SEC: i64 = 60;

/// 严格校验 Release 版本 tag：`^v\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?$`
pub fn is_valid_version_tag(tag: &str) -> bool {
    let s = tag.trim();
    let Some(rest) = s.strip_prefix('v') else {
        return false;
    };
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    let mut parts = core.split('.');
    for _ in 0..3 {
        let Some(seg) = parts.next() else {
            return false;
        };
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    if parts.next().is_some() {
        return false;
    }
    if let Some(p) = pre {
        if p.is_empty()
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.')
        {
            return false;
        }
    }
    true
}

fn trigger_recently_exists(path: &str) -> bool {
    let p = Path::new(path);
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    let Ok(mtime) = meta.modified() else {
        return true;
    };
    match SystemTime::now().duration_since(mtime) {
        Ok(age) => age.as_secs() < QUEUED_TTL_SEC as u64,
        Err(_) => true,
    }
}

pub fn is_update_in_progress(status: &Option<Value>, trigger_path: &str) -> bool {
    if trigger_recently_exists(trigger_path) {
        return true;
    }
    let Some(st) = status else {
        return false;
    };
    let state = st.get("state").and_then(Value::as_str).unwrap_or("");
    let updated_at = st.get("updated_at").and_then(Value::as_i64).unwrap_or(0);
    let age = now_unix().saturating_sub(updated_at);
    match state {
        "downloading" | "verifying" | "installing" | "restarting" => age < ACTIVE_TTL_SEC,
        "queued" => age < QUEUED_TTL_SEC,
        _ => false,
    }
}

pub fn read_update_status(cfg: &ConsoleRuntimeConfig) -> Value {
    let status_path = cfg.state_path(STATUS_FILE);
    let trigger_path = cfg.state_path(TRIGGER_FILE);
    let loaded: Option<Value> = read_json_file(&status_path);
    let in_progress = is_update_in_progress(&loaded, &trigger_path);
    let console_ver = env!("CARGO_PKG_VERSION");

    let mut obj = match loaded {
        Some(Value::Object(map)) => map,
        _ => {
            let mut map = serde_json::Map::new();
            map.insert("state".to_string(), json!("idle"));
            map.insert("current_version".to_string(), json!(format!("v{console_ver}")));
            map.insert("latest_version".to_string(), json!(""));
            map.insert("has_update".to_string(), json!(false));
            map.insert("message".to_string(), json!("尚未执行版本检查"));
            map.insert("error".to_string(), json!(""));
            map.insert("progress".to_string(), json!(0));
            map
        }
    };

    let (settings, _) = crate::settings::load_effective_settings(cfg);
    obj.entry("current_version".to_string())
        .or_insert_with(|| json!(format!("v{console_ver}")));
    obj.insert("console_version".to_string(), json!(console_ver));
    obj.insert("update_repo".to_string(), json!(settings.project.update_repo));
    obj.insert("in_progress".to_string(), json!(in_progress));
    Value::Object(obj)
}

pub fn write_update_trigger(
    cfg: &ConsoleRuntimeConfig,
    target_version: Option<&str>,
    force: bool,
    requested_by: &str,
) -> Result<Value, (StatusCode, String)> {
    let clean_target = target_version
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(tag) = clean_target {
        if !is_valid_version_tag(tag) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("目标版本号格式非法: {tag}（须符合 vX.Y.Z）"),
            ));
        }
    }

    let status_path = cfg.state_path(STATUS_FILE);
    let trigger_path = cfg.state_path(TRIGGER_FILE);
    let existing: Option<Value> = read_json_file(&status_path);
    if is_update_in_progress(&existing, &trigger_path) {
        return Err((
            StatusCode::CONFLICT,
            "已有升级任务正在执行或排队中，请等待完成后重试".to_string(),
        ));
    }

    let now = now_unix();
    let trigger = json!({
        "target_version": clean_target,
        "force": force,
        "requested_at": now,
        "requested_by": requested_by,
    });

    // 先写 status="queued" 避免前端首轮轮询仍看到旧状态
    let mut next_status = match existing {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    let console_ver = env!("CARGO_PKG_VERSION");
    next_status
        .entry("current_version".to_string())
        .or_insert_with(|| json!(format!("v{console_ver}")));
    next_status.insert("state".to_string(), json!("queued"));
    next_status.insert("target_version".to_string(), json!(clean_target.unwrap_or("")));
    next_status.insert("progress".to_string(), json!(5));
    next_status.insert("error".to_string(), json!(""));
    let (settings, _) = crate::settings::load_effective_settings(cfg);
    next_status.insert("updated_at".to_string(), json!(now));
    next_status.insert("update_repo".to_string(), json!(settings.project.update_repo));
    next_status.insert("console_version".to_string(), json!(console_ver));
    next_status.insert(
        "message".to_string(),
        json!("已提交升级触发信号，等待系统特权更新器启动..."),
    );

    atomic_write_json(&status_path, &Value::Object(next_status.clone()), 0o644)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("写入更新状态失败: {e}")))?;

    if let Err(e) = atomic_write_json(&trigger_path, &trigger, 0o600) {
        next_status.insert("state".to_string(), json!("failed"));
        next_status.insert("error".to_string(), json!(format!("写入触发文件失败: {e}")));
        next_status.insert("message".to_string(), json!("写入升级触发文件失败"));
        let _ = atomic_write_json(&status_path, &Value::Object(next_status), 0o644);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("写入升级触发文件失败: {e}"),
        ));
    }

    next_status.insert("in_progress".to_string(), json!(true));
    Ok(Value::Object(next_status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_version_tag_strictly() {
        assert!(is_valid_version_tag("v1.3.7"));
        assert!(is_valid_version_tag("v0.0.1-alpha.1"));
        assert!(is_valid_version_tag("v2.10.3-rc1"));
        assert!(!is_valid_version_tag("1.3.7"));
        assert!(!is_valid_version_tag("v1.3"));
        assert!(!is_valid_version_tag("v10.0.0.1"));
        assert!(!is_valid_version_tag("v1.3.7-"));
        assert!(!is_valid_version_tag("v1.3.7;rm -rf /"));
        assert!(!is_valid_version_tag("../v1.3.7"));
        assert!(!is_valid_version_tag(""));
    }

    #[test]
    fn write_trigger_enforces_validation_and_concurrency() {
        let dir = format!("/tmp/kuroshio-update-unit-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();

        let bad = write_update_trigger(&cfg, Some("bad-ver"), false, "admin");
        assert_eq!(bad.unwrap_err().0, StatusCode::BAD_REQUEST);

        let ok = write_update_trigger(&cfg, Some("v1.4.0"), false, "admin").unwrap();
        assert_eq!(ok["state"], "queued");
        assert_eq!(ok["target_version"], "v1.4.0");
        assert_eq!(ok["in_progress"], true);

        let trig_raw = fs::read_to_string(cfg.state_path(TRIGGER_FILE)).unwrap();
        let trig: Value = serde_json::from_str(&trig_raw).unwrap();
        assert_eq!(trig["target_version"], "v1.4.0");
        assert_eq!(trig["requested_by"], "admin");

        let dup = write_update_trigger(&cfg, Some("v1.4.0"), false, "admin");
        assert_eq!(dup.unwrap_err().0, StatusCode::CONFLICT);

        let _ = fs::remove_dir_all(&dir);
    }
}
