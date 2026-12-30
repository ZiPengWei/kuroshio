//! Kuroshio 跨平台 TUN 特权守护服务。
//!
//! - macOS：通过 LaunchDaemon 以 root 运行，监听 `/var/run/kuroshio-service.sock`（支持 `--socket` 覆写用于隔离测试）。
//! - Windows：通过 Windows Service 运行，监听命名管道 `\\.\pipe\kuroshio-service-ipc`（支持 `--pipe` 覆写）。
//! - 安全护栏：所有 `start` 请求必须命中严格二进制文件名白名单、允许根目录前缀与 `.yaml` 配置校验，
//!   并在启动前通过 `-t` 预检，绝不经 shell 拼接执行。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

const MAX_REQUEST_BYTES: usize = 16 * 1024;

#[cfg(unix)]
const DEFAULT_SOCKET_PATH: &str = "/var/run/kuroshio-service.sock";
#[cfg(windows)]
const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\kuroshio-service-ipc";

const ALLOWED_BINARY_NAMES: &[&str] = &[
    "mihomo",
    "mihomo-alpha",
    "mihomo-aarch64-apple-darwin",
    "mihomo-x86_64-apple-darwin",
    "mihomo.exe",
    "mihomo-alpha.exe",
    "mihomo-x86_64-pc-windows-msvc.exe",
];

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ServiceRequest {
    Ping,
    Status,
    Start {
        binary_path: String,
        work_dir: String,
        config_path: String,
    },
    Stop,
}

#[derive(Debug, Clone, Serialize)]
struct StatusPayload {
    ok: bool,
    service: &'static str,
    version: &'static str,
    running: bool,
    pid: Option<u32>,
    uptime_sec: u64,
    binary_path: String,
    config_path: String,
    last_error: Option<String>,
}

struct DaemonState {
    started_at: Instant,
    child: Option<Child>,
    binary_path: String,
    config_path: String,
    last_error: Option<String>,
    extra_allow_roots: Vec<PathBuf>,
}

impl DaemonState {
    fn new(extra_allow_roots: Vec<PathBuf>) -> Self {
        Self {
            started_at: Instant::now(),
            child: None,
            binary_path: String::new(),
            config_path: String::new(),
            last_error: None,
            extra_allow_roots,
        }
    }

    fn refresh_and_status(&mut self) -> StatusPayload {
        let mut running = false;
        let mut pid = None;
        if let Some(ref mut ch) = self.child {
            match ch.try_wait() {
                Ok(None) => {
                    running = true;
                    pid = ch.id();
                }
                _ => {
                    self.child = None;
                }
            }
        }
        StatusPayload {
            ok: true,
            service: "kuroshio-service",
            version: env!("CARGO_PKG_VERSION"),
            running,
            pid,
            uptime_sec: self.started_at.elapsed().as_secs(),
            binary_path: self.binary_path.clone(),
            config_path: self.config_path.clone(),
            last_error: self.last_error.clone(),
        }
    }

    async fn stop_child(&mut self) {
        if let Some(mut ch) = self.child.take() {
            let _ = ch.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(3), ch.wait()).await;
        }
    }
}

fn has_control_or_nul(s: &str) -> bool {
    s.is_empty() || s.chars().any(|c| c == '\0' || c.is_control())
}

fn is_under_allowed_root(canon: &Path, extra_roots: &[PathBuf]) -> bool {
    for root in extra_roots {
        if let Ok(canon_root) = fs::canonicalize(root) {
            if canon.starts_with(&canon_root) {
                return true;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if canon.starts_with("/Applications/Kuroshio.app/")
            || canon.starts_with("/Library/PrivilegedHelperTools/")
        {
            return true;
        }
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix("/Users/") {
            if let Some((_, tail)) = rest.split_once('/') {
                if tail.starts_with("Library/Application Support/io.kuroshio.desktop/")
                    || tail == "Library/Application Support/io.kuroshio.desktop"
                {
                    return true;
                }
            }
        }
        // macOS /private/var symlink compatibility for system dirs
        if canon.starts_with("/private/Library/PrivilegedHelperTools/") {
            return true;
        }
    }

    #[cfg(target_os = "windows")]
    {
        let lower = canon.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
        let lower = lower.strip_prefix(r"\\?\").unwrap_or(&lower);
        if lower.starts_with(r"c:\program files\kuroshio\") {
            return true;
        }
        for env_key in ["LOCALAPPDATA", "APPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                if let Ok(cb) = fs::canonicalize(PathBuf::from(base).join("KuroshioDesktop")) {
                    let cs = cb.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
                    let cs = cs.strip_prefix(r"\\?\").unwrap_or(&cs);
                    if lower.starts_with(cs) {
                        return true;
                    }
                }
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if canon.starts_with("/opt/kuroshio/") {
            return true;
        }
    }

    false
}

/// 严格校验 `start` 请求参数，阻止任意命令执行、路径穿越或符号链接逃逸。
pub fn validate_start_request(
    binary_path: &str,
    work_dir: &str,
    config_path: &str,
    extra_roots: &[PathBuf],
) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    if has_control_or_nul(binary_path)
        || has_control_or_nul(work_dir)
        || has_control_or_nul(config_path)
    {
        return Err("路径参数为空或包含非法控制字符".to_string());
    }

    let bin_canon = fs::canonicalize(binary_path)
        .map_err(|e| format!("内核路径无效或不存在: {}", e))?;
    let work_canon = fs::canonicalize(work_dir)
        .map_err(|e| format!("工作目录无效或不存在: {}", e))?;
    let cfg_canon = fs::canonicalize(config_path)
        .map_err(|e| format!("配置文件无效或不存在: {}", e))?;

    if !bin_canon.is_file() {
        return Err("内核路径不是普通文件".to_string());
    }
    if !work_canon.is_dir() {
        return Err("工作目录不是有效目录".to_string());
    }
    if !cfg_canon.is_file() {
        return Err("配置文件不是普通文件".to_string());
    }

    let bin_name = bin_canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !ALLOWED_BINARY_NAMES
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&bin_name))
    {
        return Err(format!("拒绝启动非白名单二进制: {}", bin_name));
    }

    let ext = cfg_canon
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext != "yaml" {
        return Err("配置文件后缀必须为 .yaml".to_string());
    }

    if !is_under_allowed_root(&bin_canon, extra_roots) {
        return Err("内核路径不在受信任白名单目录内".to_string());
    }
    if !is_under_allowed_root(&work_canon, extra_roots) {
        return Err("工作目录不在受信任白名单目录内".to_string());
    }
    if !is_under_allowed_root(&cfg_canon, extra_roots) {
        return Err("配置文件不在受信任白名单目录内".to_string());
    }

    Ok((bin_canon, work_canon, cfg_canon))
}

async fn handle_request_line(state: &Arc<Mutex<DaemonState>>, line: &str) -> serde_json::Value {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return json!({ "ok": false, "error": "空请求" });
    }
    let req: ServiceRequest = match serde_json::from_str(trimmed) {
        Ok(r) => r,
        Err(e) => return json!({ "ok": false, "error": format!("请求 JSON 无效: {}", e) }),
    };

    match req {
        ServiceRequest::Ping | ServiceRequest::Status => {
            let mut st = state.lock().await;
            serde_json::to_value(st.refresh_and_status())
                .unwrap_or_else(|e| json!({ "ok": false, "error": e.to_string() }))
        }
        ServiceRequest::Stop => {
            let mut st = state.lock().await;
            st.stop_child().await;
            st.last_error = None;
            json!({ "ok": true, "running": false })
        }
        ServiceRequest::Start {
            binary_path,
            work_dir,
            config_path,
        } => {
            let extra_roots = state.lock().await.extra_allow_roots.clone();
            let (bin, work, cfg) = match validate_start_request(
                &binary_path,
                &work_dir,
                &config_path,
                &extra_roots,
            ) {
                Ok(v) => v,
                Err(e) => {
                    state.lock().await.last_error = Some(e.clone());
                    return json!({ "ok": false, "error": e });
                }
            };

            // 预检配置（无 shell，固定参数数组）
            let check = Command::new(&bin)
                .args(["-t", "-d"])
                .arg(&work)
                .arg("-f")
                .arg(&cfg)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .await;
            match check {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    let msg = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&out.stderr).trim(),
                        String::from_utf8_lossy(&out.stdout).trim()
                    );
                    let err = format!(
                        "Mihomo 配置预检失败: {}",
                        msg.trim().chars().take(500).collect::<String>()
                    );
                    state.lock().await.last_error = Some(err.clone());
                    return json!({ "ok": false, "error": err });
                }
                Err(e) => {
                    let err = format!("无法执行 Mihomo 预检: {}", e);
                    state.lock().await.last_error = Some(err.clone());
                    return json!({ "ok": false, "error": err });
                }
            }

            let mut st = state.lock().await;
            st.stop_child().await;
            let child = match Command::new(&bin)
                .arg("-d")
                .arg(&work)
                .arg("-f")
                .arg(&cfg)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    let err = format!("启动 Mihomo 失败: {}", e);
                    st.last_error = Some(err.clone());
                    return json!({ "ok": false, "error": err });
                }
            };
            let pid = child.id();
            st.child = Some(child);
            st.binary_path = bin.display().to_string();
            st.config_path = cfg.display().to_string();
            st.last_error = None;
            json!({ "ok": true, "running": true, "pid": pid })
        }
    }
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(256);
    let mut total = 0usize;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = chunk.iter().position(|b| *b == b'\n') {
            let take = pos + 1;
            if total + take > MAX_REQUEST_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "请求行超出 16 KiB 上限",
                ));
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            break;
        }
        let len = chunk.len();
        if total + len > MAX_REQUEST_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "请求行超出 16 KiB 上限",
            ));
        }
        buf.extend_from_slice(chunk);
        total += len;
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

async fn handle_stream<S>(stream: S, state: Arc<Mutex<DaemonState>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    match read_bounded_line(&mut reader).await {
        Ok(Some(line)) => {
            let resp = handle_request_line(&state, &line).await;
            let mut out = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
            out.push(b'\n');
            let _ = w.write_all(&out).await;
            let _ = w.flush().await;
        }
        Ok(None) => {}
        Err(e) => {
            let mut out =
                serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() })).unwrap();
            out.push(b'\n');
            let _ = w.write_all(&out).await;
            let _ = w.flush().await;
        }
    }
}

#[cfg(unix)]
async fn run_unix_server(
    socket_path: PathBuf,
    state: Arc<Mutex<DaemonState>>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建 socket 父目录失败: {}", e))?;
    }
    let _ = fs::remove_file(&socket_path);
    let listener = tokio::net::UnixListener::bind(&socket_path)
        .map_err(|e| format!("绑定 Unix Socket 失败 ({}): {}", socket_path.display(), e))?;
    {
        use std::os::unix::fs::PermissionsExt;
        // 允许桌面端普通用户连接；所有启动动作均受白名单与 `-t` 预检保护
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666));
    }

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_stream(stream, st).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("[kuroshio-service] accept 错误: {}", e);
                    }
                }
            }
        }
    }

    state.lock().await.stop_child().await;
    let _ = fs::remove_file(&socket_path);
    Ok(())
}

#[cfg(windows)]
async fn run_windows_pipe_server(
    pipe_name: String,
    state: Arc<Mutex<DaemonState>>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let mut first = true;
    loop {
        let server = ServerOptions::new()
            .first_pipe_instance(first)
            .create(&pipe_name)
            .map_err(|e| format!("创建命名管道失败 ({}): {}", pipe_name, e))?;
        first = false;
        tokio::select! {
            _ = shutdown_rx.changed() => {
                break;
            }
            res = server.connect() => {
                if let Ok(()) = res {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        handle_stream(server, st).await;
                    });
                }
            }
        }
    }
    state.lock().await.stop_child().await;
    Ok(())
}

struct CliArgs {
    version: bool,
    foreground: bool,
    socket_path: PathBuf,
    pipe_name: String,
    allow_roots: Vec<PathBuf>,
}

fn parse_args() -> CliArgs {
    let args: Vec<String> = std::env::args().collect();
    let mut out = CliArgs {
        version: false,
        foreground: false,
        #[cfg(unix)]
        socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
        #[cfg(not(unix))]
        socket_path: PathBuf::new(),
        #[cfg(windows)]
        pipe_name: DEFAULT_PIPE_NAME.to_string(),
        #[cfg(not(windows))]
        pipe_name: String::new(),
        allow_roots: Vec::new(),
    };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => out.version = true,
            "--foreground" => out.foreground = true,
            "--socket" => {
                if let Some(v) = args.get(i + 1) {
                    out.socket_path = PathBuf::from(v);
                    i += 1;
                }
            }
            "--pipe" => {
                if let Some(v) = args.get(i + 1) {
                    out.pipe_name = v.clone();
                    i += 1;
                }
            }
            "--allow-root" => {
                if let Some(v) = args.get(i + 1) {
                    out.allow_roots.push(PathBuf::from(v));
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

async fn run_foreground(cli: CliArgs) -> Result<(), String> {
    let state = Arc::new(Mutex::new(DaemonState::new(cli.allow_roots)));
    let (tx, rx) = tokio::sync::watch::channel(false);

    let sig_tx = tx.clone();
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

    #[cfg(unix)]
    {
        run_unix_server(cli.socket_path, state, rx).await
    }
    #[cfg(windows)]
    {
        run_windows_pipe_server(cli.pipe_name, state, rx).await
    }
}

#[cfg(windows)]
mod win_svc {
    use std::ffi::OsString;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::Mutex;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    use super::{run_windows_pipe_server, DaemonState, DEFAULT_PIPE_NAME};

    define_windows_service!(ffi_service_main, my_service_main);

    pub fn dispatch() -> Result<(), String> {
        service_dispatcher::start("KuroshioService", ffi_service_main)
            .map_err(|e| format!("启动 Windows Service 失败（控制台调试请加 --foreground）: {}", e))
    }

    fn my_service_main(_args: Vec<OsString>) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let Ok(status_handle) =
            service_control_handler::register("KuroshioService", event_handler)
        else {
            return;
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let rt = tokio::runtime::Runtime::new();
        if let Ok(rt) = rt {
            let state = Arc::new(Mutex::new(DaemonState::new(Vec::new())));
            let _ = rt.block_on(run_windows_pipe_server(
                DEFAULT_PIPE_NAME.to_string(),
                state,
                rx,
            ));
        }

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }
}

fn main() {
    let cli = parse_args();
    if cli.version {
        println!("kuroshio-service {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    #[cfg(windows)]
    if !cli.foreground {
        if let Err(e) = win_svc::dispatch() {
            eprintln!("{}", e);
            std::process::exit(1);
        }
        return;
    }

    let rt = tokio::runtime::Runtime::new().expect("创建 Tokio 运行时失败");
    if let Err(e) = rt.block_on(run_foreground(cli)) {
        eprintln!("[kuroshio-service] {}", e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_start_request_enforces_binary_ext_and_allow_root() {
        let base = std::env::temp_dir().join(format!(
            "kuroshio-svc-guard-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();
        let bin = base.join("mihomo");
        fs::write(&bin, b"synthetic").unwrap();
        let cfg = work.join("runtime.yaml");
        fs::write(&cfg, b"mode: rule\n").unwrap();
        let bad_cfg = work.join("runtime.txt");
        fs::write(&bad_cfg, b"mode: rule\n").unwrap();

        let roots = vec![base.clone()];
        assert!(validate_start_request(
            bin.to_str().unwrap(),
            work.to_str().unwrap(),
            cfg.to_str().unwrap(),
            &roots
        )
        .is_ok());

        // 非白名单二进制（如 /bin/sh）
        assert!(validate_start_request(
            "/bin/sh",
            work.to_str().unwrap(),
            cfg.to_str().unwrap(),
            &roots
        )
        .is_err());

        // 非 .yaml 配置
        assert!(validate_start_request(
            bin.to_str().unwrap(),
            work.to_str().unwrap(),
            bad_cfg.to_str().unwrap(),
            &roots
        )
        .is_err());

        // 白名单外目录拒绝
        assert!(validate_start_request(
            bin.to_str().unwrap(),
            work.to_str().unwrap(),
            cfg.to_str().unwrap(),
            &[]
        )
        .is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
