use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, read_json_file};
use crate::time_util::now_unix;
use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

pub const COOKIE_NAME: &str = "kuroshio_console_sid";
const PBKDF2_ITERS: u32 = 600_000;
const SESSION_TTL_SEC: i64 = 86_400;
const SESSION_TTL_REMEMBER_SEC: i64 = 30 * 86_400;
const MAX_SESSIONS: usize = 32;
const RATE_WINDOW_SEC: i64 = 300;
const MAX_IP_FAILS: usize = 10;
const MAX_GLOBAL_FAILS: usize = 30;

fn default_username() -> String {
    "admin".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAuth {
    #[serde(default = "default_username")]
    username: String,
    #[serde(default)]
    salt_b64: String,
    #[serde(default)]
    hash_b64: String,
    #[serde(default)]
    salt_hex: String,
    #[serde(default)]
    hash_hex: String,
    #[serde(default)]
    iterations: u32,
    #[serde(default)]
    updated_at: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    #[serde(default = "default_username")]
    pub username: String,
    pub csrf_token: String,
    pub expires_at: i64,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub remember: bool,
}

pub struct AuthManager {
    auth_file: String,
    sessions_file: String,
    allowed_hosts: Vec<String>,
    sessions: Mutex<HashMap<String, SessionInfo>>,
    ip_fails: Mutex<HashMap<String, Vec<i64>>>,
    global_fails: Mutex<Vec<i64>>,
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if t.is_empty() || t.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    let bytes = t.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        out.push(u8::from_str_radix(pair, 16).ok()?);
    }
    Some(out)
}

fn sid_digest(raw_sid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_sid.as_bytes());
    hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn is_valid_username(u: &str) -> bool {
    let t = u.trim();
    (3..=32).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

impl AuthManager {
    pub fn new(cfg: &ConsoleRuntimeConfig) -> Self {
        let sessions_file = cfg.state_path("console-sessions.json");
        let now = now_unix();
        let mut loaded: HashMap<String, SessionInfo> = read_json_file(&sessions_file).unwrap_or_default();
        loaded.retain(|_, v| v.expires_at > now);
        Self {
            auth_file: cfg.state_path("console-auth.json"),
            sessions_file,
            allowed_hosts: cfg.allowed_hosts.clone(),
            sessions: Mutex::new(loaded),
            ip_fails: Mutex::new(HashMap::new()),
            global_fails: Mutex::new(Vec::new()),
        }
    }

    fn persist_sessions_locked(&self, map: &HashMap<String, SessionInfo>) {
        let _ = atomic_write_json(&self.sessions_file, map, 0o600);
    }

    fn load_auth(&self) -> Option<StoredAuth> {
        let rec: StoredAuth = read_json_file(&self.auth_file)?;
        let has_b64 = !rec.salt_b64.is_empty() && !rec.hash_b64.is_empty();
        let has_hex = !rec.salt_hex.is_empty() && !rec.hash_hex.is_empty();
        if has_b64 || has_hex {
            Some(rec)
        } else {
            None
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.load_auth().is_some()
    }

    pub fn get_username(&self) -> String {
        self.load_auth()
            .map(|r| if r.username.trim().is_empty() { default_username() } else { r.username })
            .unwrap_or_else(default_username)
    }

    #[allow(dead_code)]
    pub fn set_password(&self, password: &str) -> Result<(), String> {
        let cur_user = self.get_username();
        self.update_credentials(Some(&cur_user), password, None)?;
        Ok(())
    }

    pub fn update_credentials(
        &self,
        new_username: Option<&str>,
        new_password: &str,
        keep_raw_sid: Option<&str>,
    ) -> Result<String, String> {
        if new_password.len() < 8 {
            return Err("密码长度至少需要 8 位".to_string());
        }
        let username = match new_username.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => {
                if !is_valid_username(u) {
                    return Err("管理员账号需为 3-32 位字母、数字或 _ . -".to_string());
                }
                u.to_string()
            }
            None => self.get_username(),
        };

        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut dk = [0u8; 32];
        pbkdf2_hmac::<Sha256>(new_password.as_bytes(), &salt, PBKDF2_ITERS, &mut dk);
        let rec = StoredAuth {
            username: username.clone(),
            salt_b64: B64.encode(salt),
            hash_b64: B64.encode(dk),
            salt_hex: String::new(),
            hash_hex: String::new(),
            iterations: PBKDF2_ITERS,
            updated_at: serde_json::json!(now_unix()),
        };
        atomic_write_json(&self.auth_file, &rec, 0o600).map_err(|e| e.to_string())?;

        let keep_key = keep_raw_sid.map(sid_digest);
        let mut new_csrf = String::new();
        if let Ok(mut s) = self.sessions.lock() {
            if let Some(ref kk) = keep_key {
                s.retain(|k, _| k == kk);
                if let Some(info) = s.get_mut(kk) {
                    info.username = username.clone();
                    info.csrf_token = random_hex(24);
                    new_csrf = info.csrf_token.clone();
                }
            } else {
                s.clear();
            }
            self.persist_sessions_locked(&s);
        }
        Ok(new_csrf)
    }

    pub fn verify_credentials(&self, username: Option<&str>, password: &str) -> bool {
        let Some(rec) = self.load_auth() else {
            return false;
        };
        if let Some(u) = username.map(str::trim).filter(|s| !s.is_empty()) {
            let stored_u = if rec.username.trim().is_empty() { "admin" } else { rec.username.trim() };
            if !bool::from(u.as_bytes().ct_eq(stored_u.as_bytes())) {
                return false;
            }
        }
        let (salt, expected) = if !rec.salt_b64.is_empty() && !rec.hash_b64.is_empty() {
            match (B64.decode(&rec.salt_b64), B64.decode(&rec.hash_b64)) {
                (Ok(s), Ok(h)) => (s, h),
                _ => return false,
            }
        } else {
            match (hex_decode(&rec.salt_hex), hex_decode(&rec.hash_hex)) {
                (Some(s), Some(h)) => (s, h),
                _ => return false,
            }
        };
        if expected.is_empty() {
            return false;
        }
        let mut dk = vec![0u8; expected.len()];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, rec.iterations.max(10_000), &mut dk);
        bool::from(dk.ct_eq(&expected))
    }

    pub fn verify_password(&self, password: &str) -> bool {
        self.verify_credentials(None, password)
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

    pub fn create_session(&self, remember: bool) -> (String, SessionInfo, i64) {
        let raw_sid = random_hex(32);
        let key = sid_digest(&raw_sid);
        let csrf = random_hex(24);
        let now = now_unix();
        let ttl = if remember { SESSION_TTL_REMEMBER_SEC } else { SESSION_TTL_SEC };
        let info = SessionInfo {
            username: self.get_username(),
            csrf_token: csrf,
            created_at: now,
            expires_at: now + ttl,
            remember,
        };
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, v| v.expires_at > now);
        while map.len() >= MAX_SESSIONS {
            if let Some(oldest_k) = map
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_k);
            } else {
                break;
            }
        }
        map.insert(key, info.clone());
        self.persist_sessions_locked(&map);
        (raw_sid, info, ttl)
    }

    pub fn destroy_session(&self, headers: &HeaderMap) {
        if let Some(sid) = extract_cookie(headers, COOKIE_NAME) {
            let mut map = self.sessions.lock().unwrap();
            let removed = map.remove(&sid_digest(&sid)).is_some() || map.remove(&sid).is_some();
            if removed {
                self.persist_sessions_locked(&map);
            }
        }
    }

    pub fn validate_session(&self, headers: &HeaderMap) -> Option<SessionInfo> {
        let sid = extract_cookie(headers, COOKIE_NAME)?;
        let key = sid_digest(&sid);
        let now = now_unix();
        let mut map = self.sessions.lock().unwrap();
        if let Some(info) = map.get(&key) {
            if info.expires_at > now {
                return Some(info.clone());
            }
            map.remove(&key);
            self.persist_sessions_locked(&map);
            return None;
        }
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
        assert!(mgr.verify_credentials(Some("admin"), "StrongPass#2026"));
        assert!(!mgr.verify_credentials(Some("other"), "StrongPass#2026"));
        assert!(!mgr.verify_password("WrongPass"));
        let (sid, _info, ttl) = mgr.create_session(true);
        assert_eq!(ttl, SESSION_TTL_REMEMBER_SEC);
        // Reload from disk and verify persisted session survives restart
        let mgr2 = AuthManager::new(&cfg);
        let mut hdr = HeaderMap::new();
        hdr.insert("cookie", format!("{}={}", COOKIE_NAME, sid).parse().unwrap());
        assert!(mgr2.validate_session(&hdr).is_some());
        // Update username + password while keeping current session
        let new_csrf = mgr2.update_credentials(Some("opsadmin"), "NewStrong#2027", Some(&sid)).unwrap();
        assert!(!new_csrf.is_empty());
        assert_eq!(mgr2.get_username(), "opsadmin");
        assert!(mgr2.validate_session(&hdr).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
