//! 内置 Mihomo sidecar 生命周期管理器（随机 Secret、`-t` 预检、热重载与防孤儿退出）。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::process::{Child, Command};

use crate::platform::{atomic_write_bytes, find_available_loopback_port, mihomo_work_dir};
use crate::service_client::{start_mihomo_via_service, stop_mihomo_via_service};
use crate::updater::kernel_binary_path;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MihomoStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub version: String,
    pub channel: String,
    pub controller_port: u16,
    pub mixed_port: u16,
    pub binary_path: String,
    pub binary_source: String,
    pub service_managed: bool,
    pub last_error: Option<String>,
}

struct Inner {
    child: Option<Child>,
    service_managed: bool,
    service_pid: Option<u32>,
    secret: String,
    controller_port: u16,
    mixed_port: u16,
    channel: String,
    version: String,
    binary_path: Option<PathBuf>,
    binary_source: String,
    last_error: Option<String>,
}

pub struct MihomoManager {
    inner: Arc<Mutex<Inner>>,
    http: reqwest::Client,
}

impl Default for MihomoManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MihomoManager {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            inner: Arc::new(Mutex::new(Inner {
                child: None,
                service_managed: false,
                service_pid: None,
                secret: generate_secret_hex(),
                controller_port: 0,
                mixed_port: 0,
                channel: "stable".to_string(),
                version: String::new(),
                binary_path: None,
                binary_source: String::new(),
                last_error: None,
            })),
            http,
        }
    }

    pub fn credentials(&self) -> (u16, String) {
        let g = self.inner.lock();
        (g.controller_port, g.secret.clone())
    }

    pub fn status(&self) -> MihomoStatus {
        let mut g = self.inner.lock();
        let mut running = false;
        let mut pid = None;
        if g.service_managed {
            running = g.service_pid.is_some();
            pid = g.service_pid;
        } else if let Some(ref mut ch) = g.child {
            match ch.try_wait() {
                Ok(None) => {
                    running = true;
                    pid = ch.id();
                }
                _ => {
                    g.child = None;
                }
            }
        }
        MihomoStatus {
            running,
            pid,
            version: g.version.clone(),
            channel: g.channel.clone(),
            controller_port: g.controller_port,
            mixed_port: g.mixed_port,
            binary_path: g
                .binary_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            binary_source: g.binary_source.clone(),
            service_managed: g.service_managed,
            last_error: g.last_error.clone(),
        }
    }

    /// 查找 Mihomo 二进制及其来源（环境变量 > 在线更新目录 > 应用内置侧车）。
    pub fn locate_binary_with_source(channel: &str) -> Option<(PathBuf, &'static str)> {
        if let Ok(custom) = std::env::var("KUROSHIO_MIHOMO_BIN") {
            let p = PathBuf::from(custom.trim());
            if p.is_file() {
                return Some((p, "env"));
            }
        }
        let updated = kernel_binary_path(channel);
        if updated.is_file() {
            return Some((updated, "updated"));
        }
        let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
        let mut candidates: Vec<PathBuf> = Vec::new();
        let suffix = if channel == "alpha" { "-alpha" } else { "" };

        #[cfg(target_os = "macos")]
        {
            candidates.push(exe_dir.join(format!("mihomo{}", suffix)));
            candidates.push(exe_dir.join(format!("mihomo{}-aarch64-apple-darwin", suffix)));
            candidates.push(exe_dir.join(format!("mihomo{}-x86_64-apple-darwin", suffix)));
            if let Some(res_dir) = exe_dir.parent().map(|p| p.join("Resources")) {
                candidates.push(res_dir.join(format!("mihomo{}", suffix)));
            }
        }
        #[cfg(target_os = "windows")]
        {
            candidates.push(exe_dir.join(format!("mihomo{}.exe", suffix)));
            candidates.push(exe_dir.join(format!("mihomo{}-x86_64-pc-windows-msvc.exe", suffix)));
        }
        candidates
            .into_iter()
            .find(|p| p.is_file())
            .map(|p| (p, "bundled"))
    }

    pub fn locate_binary(channel: &str) -> Option<PathBuf> {
        Self::locate_binary_with_source(channel).map(|(p, _)| p)
    }

    /// 将随包内置的 Geo 数据库（及 Windows 下 wintun.dll）在首次启动时补齐至工作目录（不覆盖已有文件）。
    pub fn ensure_bundled_resources_in_workdir(work_dir: &Path) {
        let mut candidates = Vec::new();
        if let Ok(custom) = std::env::var("KUROSHIO_BUNDLED_RESOURCES_DIR") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed));
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                candidates.push(exe_dir.join("resources"));
                if let Some(parent) = exe_dir.parent() {
                    candidates.push(parent.join("Resources").join("resources"));
                    candidates.push(parent.join("Resources"));
                    candidates.push(parent.join("resources"));
                }
            }
        }
        for src in candidates {
            if src.is_dir() {
                copy_missing_resources(&src, work_dir);
            }
        }
    }

    /// 执行 `mihomo -t` 预检配置合法性，返回 Err 时附带内核报错摘要。
    pub async fn validate_config_file(
        binary: &Path,
        work_dir: &Path,
        config_path: &Path,
    ) -> Result<(), String> {
        fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
        let out = Command::new(binary)
            .args(["-t", "-d"])
            .arg(work_dir)
            .arg("-f")
            .arg(config_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| format!("无法执行 Mihomo 校验: {}", e))?;
        if out.status.success() {
            return Ok(());
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = format!("{}\n{}", stderr.trim(), stdout.trim());
        Err(format!(
            "Mihomo 配置校验失败: {}",
            msg.trim().chars().take(600).collect::<String>()
        ))
    }

    /// 预检并启动（或重启）内置 Mihomo 内核；`use_service=true` 时经特权守护服务托管以启用 TUN。
    pub async fn start_with_yaml(
        &self,
        channel: &str,
        preferred_controller_port: u16,
        mixed_port: u16,
        use_service: bool,
        yaml_builder: impl FnOnce(u16, &str) -> Result<String, String>,
    ) -> Result<MihomoStatus, String> {
        let Some((binary, source)) = Self::locate_binary_with_source(channel) else {
            let err = format!(
                "未找到内置 Mihomo 内核（channel={}），请先运行 scripts/fetch-sidecars.sh 或设置 KUROSHIO_MIHOMO_BIN",
                channel
            );
            self.inner.lock().last_error = Some(err.clone());
            return Err(err);
        };

        self.stop().await;

        let ctrl_port = find_available_loopback_port(preferred_controller_port)
            .map_err(|e| format!("分配控制器端口失败: {}", e))?;
        let secret = generate_secret_hex();
        let runtime_yaml = yaml_builder(ctrl_port, &secret)?;

        let work_dir = mihomo_work_dir();
        Self::ensure_bundled_resources_in_workdir(&work_dir);
        let cfg_path = work_dir.join("runtime.yaml");
        atomic_write_bytes(&cfg_path, runtime_yaml.as_bytes(), true)
            .map_err(|e| format!("写入 runtime.yaml 失败: {}", e))?;

        if let Err(err) = Self::validate_config_file(&binary, &work_dir, &cfg_path).await {
            self.inner.lock().last_error = Some(err.clone());
            return Err(err);
        }

        if use_service {
            let svc_pid = match start_mihomo_via_service(&binary, &work_dir, &cfg_path).await {
                Ok(pid) => pid,
                Err(err) => {
                    self.inner.lock().last_error = Some(err.clone());
                    return Err(err);
                }
            };
            let mut g = self.inner.lock();
            g.child = None;
            g.service_managed = true;
            g.service_pid = svc_pid;
            g.secret = secret.clone();
            g.controller_port = ctrl_port;
            g.mixed_port = mixed_port;
            g.channel = channel.to_string();
            g.binary_path = Some(binary);
            g.binary_source = source.to_string();
            g.last_error = None;
        } else {
            let child = Command::new(&binary)
                .arg("-d")
                .arg(&work_dir)
                .arg("-f")
                .arg(&cfg_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| format!("启动 Mihomo 失败: {}", e))?;

            let mut g = self.inner.lock();
            g.child = Some(child);
            g.service_managed = false;
            g.service_pid = None;
            g.secret = secret.clone();
            g.controller_port = ctrl_port;
            g.mixed_port = mixed_port;
            g.channel = channel.to_string();
            g.binary_path = Some(binary);
            g.binary_source = source.to_string();
            g.last_error = None;
        }

        // 轮询 /version 等待就绪（最长 8s）
        let version_url = format!("http://127.0.0.1:{}/version", ctrl_port);
        let mut ver = String::new();
        for _ in 0..40 {
            if let Ok(resp) = self
                .http
                .get(&version_url)
                .bearer_auth(&secret)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(v) = resp.json::<serde_json::Value>().await {
                        ver = v
                            .get("version")
                            .and_then(|s| s.as_str())
                            .unwrap_or("unknown")
                            .to_string();
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        if ver.is_empty() {
            self.stop().await;
            let err = "Mihomo 启动超时，未在 8s 内响应 /version".to_string();
            self.inner.lock().last_error = Some(err.clone());
            return Err(err);
        }

        self.inner.lock().version = ver;
        self.ensure_mixed_port_bound(ctrl_port, &secret, mixed_port)
            .await;
        Ok(self.status())
    }

    /// 校验 Mihomo 运行态 `mixed-port` 是否成功绑定；若因旧进程释放端口竞态退化为 0，自动重试 PATCH 补救。
    async fn ensure_mixed_port_bound(&self, ctrl_port: u16, secret: &str, expected: u16) {
        if ctrl_port == 0 || expected == 0 {
            return;
        }
        let cfg_url = format!("http://127.0.0.1:{}/configs", ctrl_port);
        for attempt in 0..6 {
            let cur = match self.http.get(&cfg_url).bearer_auth(secret).send().await {
                Ok(resp) if resp.status().is_success() => resp
                    .json::<serde_json::Value>()
                    .await
                    .ok()
                    .and_then(|v| v.get("mixed-port").and_then(|x| x.as_u64()))
                    .unwrap_or(0) as u16,
                _ => 0,
            };
            if cur == expected {
                return;
            }
            let _ = self
                .http
                .patch(&cfg_url)
                .bearer_auth(secret)
                .json(&serde_json::json!({ "mixed-port": expected }))
                .send()
                .await;
            if attempt < 5 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }

    /// 预检后热重载配置（`PUT /configs?force=true`），不中断进程。
    pub async fn reload_yaml(&self, runtime_yaml: &str) -> Result<(), String> {
        let (ctrl_port, secret, binary, mixed_port) = {
            let g = self.inner.lock();
            (
                g.controller_port,
                g.secret.clone(),
                g.binary_path.clone(),
                g.mixed_port,
            )
        };
        let Some(binary) = binary else {
            return Err("Mihomo 尚未启动".to_string());
        };
        let work_dir = mihomo_work_dir();
        let tmp_cfg = work_dir.join("runtime.check.yaml");
        atomic_write_bytes(&tmp_cfg, runtime_yaml.as_bytes(), true).map_err(|e| e.to_string())?;
        let check = Self::validate_config_file(&binary, &work_dir, &tmp_cfg).await;
        if let Err(err) = check {
            let _ = fs::remove_file(&tmp_cfg);
            return Err(err);
        }
        let cfg_path = work_dir.join("runtime.yaml");
        atomic_write_bytes(&cfg_path, runtime_yaml.as_bytes(), true).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&tmp_cfg);

        let url = format!("http://127.0.0.1:{}/configs?force=true", ctrl_port);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(&secret)
            .json(&serde_json::json!({ "path": cfg_path.display().to_string() }))
            .send()
            .await
            .map_err(|e| format!("热重载请求失败: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!("热重载返回异常状态码: {}", resp.status()));
        }
        self.ensure_mixed_port_bound(ctrl_port, &secret, mixed_port)
            .await;
        Ok(())
    }

    /// 优雅停止内置 Mihomo 子进程（或通知特权守护服务停止）。
    pub async fn stop(&self) {
        let (child_opt, was_service) = {
            let mut g = self.inner.lock();
            let c = g.child.take();
            let s = g.service_managed;
            g.service_managed = false;
            g.service_pid = None;
            (c, s)
        };
        if was_service {
            let _ = stop_mihomo_via_service().await;
        }
        if let Some(mut child) = child_opt {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
        }
    }
}

impl Drop for MihomoManager {
    fn drop(&mut self) {
        if let Some(mut child) = self.inner.lock().child.take() {
            let _ = child.start_kill();
        }
    }
}

fn copy_missing_resources(src_dir: &Path, dst_dir: &Path) {
    let _ = fs::create_dir_all(dst_dir);
    #[cfg(target_os = "windows")]
    let files: &[&str] = &[
        "geoip.dat",
        "geosite.dat",
        "ASN.mmdb",
        "Country.mmdb",
        "wintun.dll",
    ];
    #[cfg(not(target_os = "windows"))]
    let files: &[&str] = &["geoip.dat", "geosite.dat", "ASN.mmdb", "Country.mmdb"];

    for name in files {
        let src = src_dir.join(name);
        let dst = dst_dir.join(name);
        if src.is_file() && !dst.is_file() {
            let _ = fs::copy(&src, &dst);
        }
    }
}

fn generate_secret_hex() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_missing_resources_copies_missing_and_preserves_existing() {
        let base = std::env::temp_dir().join(format!(
            "kuroshio-res-copy-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
        ));
        let src = base.join("src");
        let dst = base.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("geoip.dat"), b"bundled-geoip").unwrap();
        fs::write(src.join("geosite.dat"), b"bundled-geosite").unwrap();
        fs::write(dst.join("geoip.dat"), b"existing-updated-geoip").unwrap();

        copy_missing_resources(&src, &dst);
        assert_eq!(fs::read(dst.join("geoip.dat")).unwrap(), b"existing-updated-geoip");
        assert_eq!(fs::read(dst.join("geosite.dat")).unwrap(), b"bundled-geosite");

        let _ = fs::remove_dir_all(&base);
    }
}
