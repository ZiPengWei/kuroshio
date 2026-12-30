//! 跨平台特权守护服务客户端（对接 kuroshio-service 的 Unix Socket / Windows Named Pipe）。

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[cfg(unix)]
pub const DEFAULT_SERVICE_ENDPOINT: &str = "/var/run/kuroshio-service.sock";
#[cfg(windows)]
pub const DEFAULT_SERVICE_ENDPOINT: &str = r"\\.\pipe\kuroshio-service-ipc";

#[cfg(target_os = "macos")]
const MACOS_PLIST_PATH: &str = "/Library/LaunchDaemons/io.kuroshio.service.plist";
#[cfg(target_os = "macos")]
const MACOS_HELPER_BIN: &str = "/Library/PrivilegedHelperTools/kuroshio-service";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub installed: bool,
    pub reachable: bool,
    pub version: String,
    pub running_mihomo: bool,
    pub mihomo_pid: Option<u32>,
    pub platform: String,
    pub endpoint: String,
    pub detail: String,
}

pub fn default_endpoint() -> String {
    if let Ok(custom) = std::env::var("KUROSHIO_SERVICE_ENDPOINT") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    DEFAULT_SERVICE_ENDPOINT.to_string()
}

fn current_platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unix"
    }
}

fn is_service_installed_on_disk() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new(MACOS_PLIST_PATH).is_file() && Path::new(MACOS_HELPER_BIN).is_file()
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("sc.exe")
            .args(["query", "KuroshioService"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Path::new(&default_endpoint()).exists()
    }
}

/// 查找随应用打包或开发构建的 `kuroshio-service` 可执行文件。
pub fn locate_service_binary() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("KUROSHIO_SERVICE_BIN") {
        let p = PathBuf::from(custom.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let mut candidates = Vec::new();
    #[cfg(target_os = "macos")]
    {
        candidates.push(exe_dir.join("kuroshio-service"));
        candidates.push(exe_dir.join("kuroshio-service-aarch64-apple-darwin"));
        candidates.push(exe_dir.join("kuroshio-service-x86_64-apple-darwin"));
    }
    #[cfg(target_os = "windows")]
    {
        candidates.push(exe_dir.join("kuroshio-service.exe"));
        candidates.push(exe_dir.join("kuroshio-service-x86_64-pc-windows-msvc.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// 发送单行 JSON 请求至 `kuroshio-service`（3s 超时）。
pub async fn send_request(req: Value) -> Result<Value, String> {
    let endpoint = default_endpoint();
    let mut line = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    line.push(b'\n');

    tokio::time::timeout(Duration::from_secs(6), async move {
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(&endpoint)
                .await
                .map_err(|e| format!("无法连接特权服务 ({}): {}", endpoint, e))?;
            let (r, mut w) = stream.into_split();
            w.write_all(&line).await.map_err(|e| e.to_string())?;
            w.flush().await.map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(r);
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).await.map_err(|e| e.to_string())?;
            serde_json::from_str::<Value>(resp_line.trim())
                .map_err(|e| format!("特权服务响应 JSON 无效: {}", e))
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ClientOptions;
            let client = ClientOptions::new()
                .open(&endpoint)
                .map_err(|e| format!("无法连接特权服务管道 ({}): {}", endpoint, e))?;
            let (r, mut w) = tokio::io::split(client);
            w.write_all(&line).await.map_err(|e| e.to_string())?;
            w.flush().await.map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(r);
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).await.map_err(|e| e.to_string())?;
            serde_json::from_str::<Value>(resp_line.trim())
                .map_err(|e| format!("特权服务响应 JSON 无效: {}", e))
        }
    })
    .await
    .map_err(|_| "连接特权服务超时".to_string())?
}

pub async fn query_service_status() -> ServiceStatus {
    let endpoint = default_endpoint();
    let installed = is_service_installed_on_disk();
    match send_request(json!({ "cmd": "ping" })).await {
        Ok(val) if val.get("ok").and_then(|v| v.as_bool()) == Some(true) => ServiceStatus {
            installed: true,
            reachable: true,
            version: val
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            running_mihomo: val
                .get("running")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            mihomo_pid: val.get("pid").and_then(|v| v.as_u64()).map(|n| n as u32),
            platform: current_platform_name().to_string(),
            endpoint,
            detail: "特权守护服务运行正常，可免密开启 TUN".to_string(),
        },
        Ok(val) => ServiceStatus {
            installed,
            reachable: false,
            version: String::new(),
            running_mihomo: false,
            mihomo_pid: None,
            platform: current_platform_name().to_string(),
            endpoint,
            detail: val
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("特权服务返回异常")
                .to_string(),
        },
        Err(_) => ServiceStatus {
            installed,
            reachable: false,
            version: String::new(),
            running_mihomo: false,
            mihomo_pid: None,
            platform: current_platform_name().to_string(),
            endpoint,
            detail: if installed {
                "检测到服务文件但 IPC 未响应，可尝试重新安装或重启系统服务".to_string()
            } else {
                "尚未安装特权守护服务；安装一次后即可无感开关 TUN".to_string()
            },
        },
    }
}

pub async fn start_mihomo_via_service(
    binary_path: &Path,
    work_dir: &Path,
    config_path: &Path,
) -> Result<Option<u32>, String> {
    let resp = send_request(json!({
        "cmd": "start",
        "binary_path": binary_path.display().to_string(),
        "work_dir": work_dir.display().to_string(),
        "config_path": config_path.display().to_string(),
    }))
    .await?;
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("特权服务拒绝启动 Mihomo")
            .to_string());
    }
    Ok(resp.get("pid").and_then(|v| v.as_u64()).map(|n| n as u32))
}

pub async fn stop_mihomo_via_service() -> Result<(), String> {
    let resp = send_request(json!({ "cmd": "stop" })).await?;
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("特权服务停止 Mihomo 失败")
            .to_string());
    }
    Ok(())
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// 生成 macOS LaunchDaemon plist（纯函数，防 XML 注入）。
pub fn generate_macos_launchd_plist(helper_bin: &str) -> String {
    let escaped = xml_escape(helper_bin);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.kuroshio.service</string>
  <key>ProgramArguments</key>
  <array>
    <string>{escaped}</string>
    <string>--foreground</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/var/log/kuroshio-service.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/kuroshio-service.err.log</string>
</dict>
</plist>
"#
    )
}

#[cfg(target_os = "macos")]
fn run_macos_admin_shell(script: &str) -> Result<(), String> {
    let escaped = script.replace('\\', "\\\\").replace('"', "\\\"");
    let out = std::process::Command::new("osascript")
        .args([
            "-e",
            &format!("do shell script \"{}\" with administrator privileges", escaped),
        ])
        .output()
        .map_err(|e| format!("无法拉起管理员授权弹窗: {}", e))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "管理员授权已取消或失败".to_string()
        } else {
            format!("特权操作失败: {}", err)
        });
    }
    Ok(())
}

/// 安装并启动系统级特权守护服务（仅用户主动点击时调用一次）。
pub async fn install_privileged_service() -> Result<ServiceStatus, String> {
    let Some(bin) = locate_service_binary() else {
        return Err(
            "未找到 kuroshio-service 守护二进制，请先执行完整打包或设置 KUROSHIO_SERVICE_BIN"
                .to_string(),
        );
    };

    #[cfg(target_os = "macos")]
    {
        let plist_xml = generate_macos_launchd_plist(MACOS_HELPER_BIN);
        let tmp_plist = std::env::temp_dir().join(format!(
            "io.kuroshio.service.{}.plist",
            std::process::id()
        ));
        std::fs::write(&tmp_plist, plist_xml.as_bytes()).map_err(|e| e.to_string())?;
        let cmd = format!(
            "mkdir -p /Library/PrivilegedHelperTools && cp -f '{}' '{}' && chown root:wheel '{}' && chmod 755 '{}' && cp -f '{}' '{}' && chown root:wheel '{}' && chmod 644 '{}' && launchctl bootout system '{}' >/dev/null 2>&1 || true; launchctl bootstrap system '{}'",
            bin.display(),
            MACOS_HELPER_BIN,
            MACOS_HELPER_BIN,
            MACOS_HELPER_BIN,
            tmp_plist.display(),
            MACOS_PLIST_PATH,
            MACOS_PLIST_PATH,
            MACOS_PLIST_PATH,
            MACOS_PLIST_PATH,
            MACOS_PLIST_PATH
        );
        let res = run_macos_admin_shell(&cmd);
        let _ = std::fs::remove_file(&tmp_plist);
        res?;
        tokio::time::sleep(Duration::from_millis(600)).await;
        return Ok(query_service_status().await);
    }

    #[cfg(target_os = "windows")]
    {
        let ps = format!(
            "Start-Process -Verb RunAs -Wait -FilePath 'cmd.exe' -ArgumentList '/c sc stop KuroshioService & sc delete KuroshioService & sc create KuroshioService binPath= \"\\\"{}\\\"\" start= auto & sc start KuroshioService'",
            bin.display()
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .output()
            .map_err(|e| format!("无法拉起 Windows UAC 提权: {}", e))?;
        if !out.status.success() {
            return Err("安装 Windows Service 失败或已取消 UAC 授权".to_string());
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        return Ok(query_service_status().await);
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = bin;
        Err("当前平台暂未实现自动安装系统特权服务".to_string())
    }
}

pub async fn uninstall_privileged_service() -> Result<ServiceStatus, String> {
    #[cfg(target_os = "macos")]
    {
        let cmd = format!(
            "launchctl bootout system '{}' >/dev/null 2>&1 || true; rm -f '{}' '{}' /var/run/kuroshio-service.sock",
            MACOS_PLIST_PATH, MACOS_PLIST_PATH, MACOS_HELPER_BIN
        );
        run_macos_admin_shell(&cmd)?;
        return Ok(query_service_status().await);
    }

    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Start-Process -Verb RunAs -Wait -FilePath 'cmd.exe' -ArgumentList '/c sc stop KuroshioService & sc delete KuroshioService'",
            ])
            .output()
            .map_err(|e| format!("无法卸载 Windows Service: {}", e))?;
        if !out.status.success() {
            return Err("卸载 Windows Service 失败或已取消 UAC 授权".to_string());
        }
        return Ok(query_service_status().await);
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err("当前平台暂未实现自动卸载系统特权服务".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_safe_macos_launchd_plist() {
        let xml = generate_macos_launchd_plist("/Library/PrivilegedHelperTools/kuroshio-service");
        assert!(xml.contains("<string>io.kuroshio.service</string>"));
        assert!(xml.contains("<string>/Library/PrivilegedHelperTools/kuroshio-service</string>"));
        assert!(xml.contains("<string>--foreground</string>"));
        let escaped = generate_macos_launchd_plist("/tmp/a&<b>");
        assert!(escaped.contains("/tmp/a&amp;&lt;b&gt;"));
        assert!(!escaped.contains("<b>"));
    }
}
