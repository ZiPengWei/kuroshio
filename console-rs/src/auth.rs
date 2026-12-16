use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, read_json_file};
use crate::time_util::now_unix;
use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

pub const COOKIE_NAME: &str = "kuroshio_console_sid";
const PBKDF2_ITERS: u32 = 600_000;
const SESSION_TTL_SEC: i64 = 86_400;
const RATE_WINDOW_SEC: i64 = 300;
const MAX_IP_FAILS: usize = 10;
const MAX_GLOBAL_FAILS: usize = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAuth {
    salt_b64: String,
    hash_b64: String,
    iterations: u32,
    updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub csrf_token: String,
    pub expires_at: i64,
}

pub struct AuthManager {
    auth_file: String,
    allowed_hosts: Vec<String>,
    sessions: Mutex<HashMap<String, SessionInfo>>,
    ip_fails: Mutex<HashMap<String, Vec<i64>>>,
    global_fails: Mutex<Vec<i64>>,
}

impl AuthManager {
    pub fn new(cfg: &ConsoleRuntimeConfig) -> Self {
        Self {
            auth_file: cfg.state_path("console-auth.json"),
            allowed_hosts: cfg.allowed_hosts.clone(),
            sessions: Mutex::new(HashMap::new()),
            ip_fails: Mutex::new(HashMap::new()),
            global_fails: Mutex::new(Vec::new()),
        }
    }

    pub fn is_initialized(&self) -> bool {
        read_json_file::<StoredAuth>(&self.auth_file).is_some()
    }

    pub fn set_password(&self, password: &str) -> Result<(), String> {
        if password.len() < 8 {
            return Err("密码长度至少需要 8 位".to_string());
        }
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut dk = [0u8; 32];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, PBKDF2_ITERS, &mut dk);
        let rec = StoredAuth {
            salt_b64: B64.encode(salt),
            hash_b64: B64.encode(dk),
            iterations: PBKDF2_ITERS,
            updated_at: now_unix(),
        };
        atomic_write_json(&self.auth_file, &rec, 0o600).map_err(|e| e.to_string())?;
        // Invalidate existing sessions after password change
        if let Ok(mut s) = self.sessions.lock() {
            s.clear();
        }
        Ok(())
    }

    pub fn verify_password(&self, password: &str) -> bool {
        let Some(rec) = read_json_file::<StoredAuth>(&self.auth_file) else {
            return false;
        };
        let Ok(salt) = B64.decode(&rec.salt_b64) else {
            return false;
        };
        let Ok(expected) = B64.decode(&rec.hash_b64) else {
            return false;
        };
        let mut dk = vec![0u8; expected.len()];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, rec.iterations.max(10_000), &mut dk);
        bool::from(dk.ct_eq(&expected))
    }

    pub fn check_rate_limit(&self, ip: &str) -> Result<(), String> {
        let now = now_unix();
        let mut gf = self.global_fails.lock().unwrap();
        gf.retain(|&t| now - t < RATE_WINDOW_SEC);
        if gf.len() >= MAX_GLOBAL_FAILS {
            return Err("全局登录失败次数过多，请 5 分钟后再试".to_string());
        }
        let mut ipm = self.ip_fails.lock().unwrap();
        let entry = ipm.entry(ip.to_string()).or_default();
        entry.retain(|&t| now - t < RATE_WINDOW_SEC);
        if entry.len() >= MAX_IP_FAILS {
            return Err("当前 IP 登录尝试过于频繁，请 5 分钟后再试".to_string());
        }
        Ok(())
    }

    pub fn record_failure(&self, ip: &str) {
        let now = now_unix();
        self.global_fails.lock().unwrap().push(now);
        self.ip_fails.lock().unwrap().entry(ip.to_string()).or_default().push(now);
    }

    pub fn create_session(&self) -> (String, SessionInfo) {
        let sid = random_hex(32);
        let csrf = random_hex(24);
        let info = SessionInfo {
            csrf_token: csrf,
            expires_at: now_unix() + SESSION_TTL_SEC,
        };
        let mut map = self.sessions.lock().unwrap();
        let now = now_unix();
        map.retain(|_, v| v.expires_at > now);
        map.insert(sid.clone(), info.clone());
        (sid, info)
    }

    pub fn destroy_session(&self, headers: &HeaderMap) {
        if let Some(sid) = extract_cookie(headers, COOKIE_NAME) {
            self.sessions.lock().unwrap().remove(&sid);
        }
    }

    pub fn validate_session(&self, headers: &HeaderMap) -> Option<SessionInfo> {
        let sid = extract_cookie(headers, COOKIE_NAME)?;
        let now = now_unix();
        let mut map = self.sessions.lock().unwrap();
        if let Some(info) = map.get(&sid) {
            if info.expires_at > now {
                return Some(info.clone());
            }
        }
        map.remove(&sid);
        None
    }

    pub fn validate_csrf(&self, headers: &HeaderMap, session: &SessionInfo) -> bool {
        let Some(val) = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) else {
            return false;
        };
        bool::from(val.as_bytes().ct_eq(session.csrf_token.as_bytes()))
    }

    pub fn is_origin_allowed(&self, headers: &HeaderMap) -> bool {
        let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
            return true;
        };
        let stripped = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .unwrap_or(origin);
        let host = stripped.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_lowercase();
        if host == "localhost" || host == "127.0.0.1" {
            return true;
        }
        self.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host))
    }

    pub fn client_ip(&self, headers: &HeaderMap) -> String {
        headers
            .get("x-trusted-client-ip")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_string())
    }
}

fn random_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get("cookie")?.to_str().ok()?;
    for part in raw.split(';') {
        let kv = part.trim();
        if let Some((k, v)) = kv.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn build_session_cookie(sid: &str, max_age: i64) -> String {
    format!(
        "{}={}; Path=/console; HttpOnly; SameSite=Strict; Max-Age={}",
        COOKIE_NAME, sid, max_age
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_password_and_session_lifecycle() {
        let dir = format!("/tmp/kuroshio-auth-test-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.clone();
        let mgr = AuthManager::new(&cfg);
        assert!(!mgr.is_initialized());
        mgr.set_password("StrongPass#2026").unwrap();
        assert!(mgr.is_initialized());
        assert!(mgr.verify_password("StrongPass#2026"));
        assert!(!mgr.verify_password("WrongPass"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
