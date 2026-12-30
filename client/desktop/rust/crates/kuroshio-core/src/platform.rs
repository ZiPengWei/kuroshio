//! 跨平台基础能力封装（macOS + Windows，零 libc 硬耦合）。

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;

/// 应用独立数据目录（可通过环境变量 KUROSHIO_DESKTOP_DATA_DIR 覆写用于隔离单测）。
pub fn app_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("KUROSHIO_DESKTOP_DATA_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            return home
                .join("Library")
                .join("Application Support")
                .join("io.kuroshio.desktop");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = dirs::config_dir() {
            return dir.join("KuroshioDesktop");
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("kuroshio-desktop")
}

pub fn profiles_dir() -> PathBuf {
    app_data_dir().join("profiles")
}

pub fn mihomo_work_dir() -> PathBuf {
    app_data_dir().join("mihomo")
}

pub fn config_file_path() -> PathBuf {
    app_data_dir().join("config.json")
}

/// 原子写入文件（临时文件 + sync + rename），Unix 下支持收紧权限至 0600。
pub fn atomic_write_bytes(path: &Path, bytes: &[u8], restrict_perms: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    if restrict_perms {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = restrict_perms;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// 跨平台配置 TCP Keepalive（15s 空闲 + 10s 探测间隔），替代手写 libc::setsockopt。
pub fn configure_tcp_keepalive(stream: &TcpStream) {
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(10));
    let sock = SockRef::from(stream);
    let _ = sock.set_tcp_keepalive(&keepalive);
    let _ = stream.set_nodelay(true);
}

/// 检测本机回环首选端口是否可用，不可用时由内核自动分配空闲端口。
pub fn find_available_loopback_port(preferred: u16) -> std::io::Result<u16> {
    if preferred > 0 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", preferred)) {
            return Ok(listener.local_addr()?.port());
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

pub fn expand_home_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_and_port_probe_work() {
        let dir = std::env::temp_dir().join(format!(
            "kuroshio-core-platform-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
        ));
        let p = dir.join("nested").join("sample.json");
        atomic_write_bytes(&p, br#"{"ok":true}"#, true).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), r#"{"ok":true}"#);
        let port = find_available_loopback_port(0).unwrap();
        assert!(port > 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
